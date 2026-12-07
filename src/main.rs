mod cas;
mod config;
mod resources;
mod server;
mod store;
#[cfg(test)]
mod tests;

use axum::{
    body::{to_bytes, Body, Bytes},
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    Json, Router,
};
use base64::{engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}, Engine as _};
use config::Config;
use hyper::body::Body as _;
use serde::Serialize;
#[cfg(test)]
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::{hash_map::Entry, HashMap},
    error::Error,
    io::{BufRead, BufReader, Write},
    net::{SocketAddr, TcpStream},
    sync::Arc,
    time::Duration,
};
use store::Store;
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use url::Url;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Failure {
    code: &'static str,
    status: StatusCode,
}

impl Failure {
    const fn new(code: &'static str, status: StatusCode) -> Self {
        Self { code, status }
    }

    const fn bad(code: &'static str) -> Self {
        Self::new(code, StatusCode::BAD_REQUEST)
    }

    const fn busy() -> Self {
        Self::new("bridge_busy", StatusCode::SERVICE_UNAVAILABLE)
    }

    const fn unavailable() -> Self {
        Self::new("cas_bridge_unavailable", StatusCode::BAD_GATEWAY)
    }

    const fn invalid_xml() -> Self {
        Self::new("invalid_cas_response", StatusCode::BAD_GATEWAY)
    }

    const fn invalid_client() -> Self {
        Self::new("invalid_client", StatusCode::UNAUTHORIZED)
    }

    const fn invalid_token() -> Self {
        Self::new("invalid_token", StatusCode::UNAUTHORIZED)
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let mut response = json_response(self.status, ErrorResponse { error: self.code });
        if self.status == StatusCode::UNAUTHORIZED {
            let challenge = if self.code == "invalid_client" {
                "Basic realm=\"cas-bridge\""
            } else {
                "Bearer error=\"invalid_token\""
            };
            response.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static(challenge));
        }
        response
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct Profile {
    id: String,
    username: String,
    #[serde(rename = "displayName")]
    display_name: String,
    email: String,
    affiliation: String,
    email_verified: bool,
}

struct Flow {
    callback: usize,
    state: String,
    service_nonce: Option<String>,
    challenge: Option<[u8; 32]>,
}

struct Grant {
    callback: usize,
    profile: Bytes,
    challenge: Option<[u8; 32]>,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: &'static str,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    mode: &'static str,
    configured: bool,
}

#[derive(Serialize)]
struct TokenResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
}

pub(crate) struct AppState {
    config: Config,
    http: reqwest::Client,
    validation_slots: Arc<Semaphore>,
    request_slots: Semaphore,
    validate_url: Url,
    static_validate_url: Url,
    login_location: HeaderValue,
    cookie_suffix: String,
    clear_cookie_suffix: String,
    clear_cookie: HeaderValue,
    health_body: Bytes,
    flows: Store<Flow>,
    codes: Store<Grant>,
    tokens: Store<Bytes>,
}

impl AppState {
    fn new(config: Config) -> Result<Self, Box<dyn Error>> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(config.connect_timeout_seconds))
            .timeout(Duration::from_secs(config.upstream_timeout_seconds))
            .pool_idle_timeout(Duration::from_secs(config.pool_idle_timeout_seconds))
            .pool_max_idle_per_host(config.pool_max_idle_per_host)
            .build()?;
        let validate_url = Url::parse(&config.validate_url)?;
        let mut static_validate_url = validate_url.clone();
        static_validate_url.query_pairs_mut().append_pair("service", &config.service_url);
        let login_location = HeaderValue::from_str(&with_query(&config.login_url, &[("service", &config.service_url)]))?;
        let cookie_suffix = format!("; Path={}; HttpOnly; Secure; SameSite=Lax; Max-Age={}", config.cookie_path, config.flow_ttl_seconds);
        let clear_cookie_suffix = format!("; Path={}; HttpOnly; Secure; SameSite=Lax; Max-Age=0", config.cookie_path);
        let clear_cookie = HeaderValue::from_str(&format!("{}={clear_cookie_suffix}", config.flow_cookie))?;
        let health_body = Bytes::from(serde_json::to_vec(&HealthResponse {
            status: "up", mode: "CAS bridge", configured: config.secret_digest.is_some(),
        })?);
        Ok(Self {
            validation_slots: Arc::new(Semaphore::new(config.validation_limit)),
            request_slots: Semaphore::new(config.request_limit),
            flows: Store::new(Duration::from_secs(config.flow_ttl_seconds), config.flow_store_capacity, config.flow_store_max_bytes, config.store_shards, Failure::bad("invalid_or_expired_flows")),
            codes: Store::new(Duration::from_secs(config.code_ttl_seconds), config.code_store_capacity, config.code_store_max_bytes, config.store_shards, Failure::bad("invalid_or_expired_codes")),
            tokens: Store::new(Duration::from_secs(config.token_ttl_seconds), config.token_store_capacity, config.token_store_max_bytes, config.store_shards,
                Failure::new("invalid_or_expired_tokens", StatusCode::UNAUTHORIZED)),
            config,
            http,
            validate_url,
            static_validate_url,
            login_location,
            cookie_suffix,
            clear_cookie_suffix,
            clear_cookie,
            health_body,
        })
    }

    async fn expire(&self) {
        tokio::join!(self.flows.expire(), self.codes.expire(), self.tokens.expire());
    }

    fn cookie_name<'a>(&'a self, nonce: Option<&str>) -> Cow<'a, str> {
        match nonce {
            Some(nonce) => Cow::Owned(format!("{}-{nonce}", self.config.flow_cookie)),
            None => Cow::Borrowed(&self.config.flow_cookie),
        }
    }

    fn session_cookie(&self, name: &str, token: &str) -> Result<HeaderValue, Failure> {
        let mut cookie = String::with_capacity(name.len() + 1 + token.len() + self.cookie_suffix.len());
        cookie.push_str(name);
        cookie.push('=');
        cookie.push_str(token);
        cookie.push_str(&self.cookie_suffix);
        HeaderValue::from_str(&cookie).map_err(|_| Failure::unavailable())
    }

    fn clear_session_cookie(&self, name: &str, bound: bool) -> Result<HeaderValue, Failure> {
        if bound {
            HeaderValue::from_str(&format!("{name}={}", self.clear_cookie_suffix))
                .map_err(|_| Failure::unavailable())
        } else {
            Ok(self.clear_cookie.clone())
        }
    }
}

type Params<'a> = HashMap<Cow<'a, str>, Cow<'a, str>>;

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_component(input: &[u8]) -> Result<Cow<'_, str>, Failure> {
    let invalid = Failure::bad("invalid_request");
    if !input.iter().any(|b| matches!(*b, b'%' | b'+')) {
        return std::str::from_utf8(input).map(Cow::Borrowed).map_err(|_| invalid);
    }
    let mut output = Vec::with_capacity(input.len());
    let mut bytes = input.iter().copied();
    while let Some(byte) = bytes.next() {
        match byte {
            b'+' => output.push(b' '),
            b'%' => {
                let high = bytes.next().and_then(hex_digit).ok_or(invalid)?;
                let low = bytes.next().and_then(hex_digit).ok_or(invalid)?;
                output.push((high << 4) | low);
            }
            _ => output.push(byte),
        }
    }
    String::from_utf8(output).map(Cow::Owned).map_err(|_| invalid)
}

fn parse_params(input: &[u8], max_bytes: usize, max_parameters: usize) -> Result<Params<'_>, Failure> {
    let invalid = Failure::bad("invalid_request");
    if input.len() > max_bytes {
        return Err(invalid);
    }
    let mut result = HashMap::new();
    for pair in input.split(|b| *b == b'&').filter(|pair| !pair.is_empty()) {
        if result.len() >= max_parameters {
            return Err(invalid);
        }
        let mut fields = pair.splitn(2, |b| *b == b'=');
        let key = decode_component(fields.next().unwrap_or_default())?;
        let value = decode_component(fields.next().unwrap_or_default())?;
        if key.is_empty() {
            return Err(invalid);
        }
        match result.entry(key) {
            Entry::Vacant(entry) => { entry.insert(value); }
            Entry::Occupied(_) => return Err(invalid),
        }
    }
    Ok(result)
}

fn param<'a>(params: &'a Params<'_>, name: &str) -> &'a str {
    params.get(name).map(|s| s.as_ref()).unwrap_or("")
}

fn auth_header(headers: &HeaderMap, error: Failure) -> Result<Option<&str>, Failure> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next().map(|v| v.to_str().map_err(|_| error)).transpose()?;
    if values.next().is_some() {
        return Err(error);
    }
    Ok(value)
}

fn authenticate(config: &Config, form: &Params<'_>, headers: &HeaderMap) -> Result<(), Failure> {
    let error = Failure::invalid_client();
    if let Some(value) = auth_header(headers, error)? {
        let (scheme, encoded) = value.split_once(' ').ok_or(error)?;
        let encoded = encoded.trim_start_matches(' ');
        if !scheme.eq_ignore_ascii_case("Basic") {
            return Err(error);
        }
        let bytes = STANDARD.decode(encoded).map_err(|_| error)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| error)?;
        let (id, secret) = text.split_once(':').ok_or(error)?;
        let client = decode_component(id.as_bytes()).map_err(|_| error)?;
        let secret = decode_component(secret.as_bytes()).map_err(|_| error)?;
        if form.contains_key("client_secret")
            || form.get("client_id").is_some_and(|body_id| body_id.as_ref() != client.as_ref())
        {
            return Err(error);
        }
        check_credentials(config, &client, &secret)
    } else {
        check_credentials(config, param(form, "client_id"), param(form, "client_secret"))
    }
}

fn check_credentials(config: &Config, client: &str, secret: &str) -> Result<(), Failure> {
    let digest = Sha256::digest(secret.as_bytes());
    if client != config.expected_client_id || secret.is_empty()
        || !config.secret_digest.as_ref().is_some_and(|expected| {
            bool::from(digest.as_slice().ct_eq(expected.as_slice()))
        })
    {
        return Err(Failure::invalid_client());
    }
    Ok(())
}

fn challenge_from_request(config: &Config, query: &Params<'_>) -> Result<Option<[u8; 32]>, Failure> {
    let invalid = Failure::bad("invalid_authorization_request");
    match query.get("code_challenge") {
        Some(challenge) if param(query, "code_challenge_method") == "S256" => {
            store::decode_key(challenge).map(Some).ok_or(invalid)
        }
        None if !config.require_pkce && !query.contains_key("code_challenge_method") => Ok(None),
        _ => Err(invalid),
    }
}

fn verify_challenge(challenge: Option<&[u8; 32]>, form: &Params<'_>) -> Result<(), Failure> {
    let invalid = Failure::bad("invalid_grant");
    match (challenge, form.get("code_verifier")) {
        (None, None) => Ok(()),
        (Some(expected), Some(verifier))
            if (43..=128).contains(&verifier.len())
                && verifier.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')) =>
        {
            if bool::from(Sha256::digest(verifier.as_bytes()).as_slice().ct_eq(expected.as_slice())) {
                Ok(())
            } else {
                Err(invalid)
            }
        }
        _ => Err(invalid),
    }
}

fn new_service_nonce() -> Result<String, Failure> {
    let mut nonce = [0u8; 32];
    getrandom::getrandom(&mut nonce).map_err(|_| Failure::unavailable())?;
    Ok(URL_SAFE_NO_PAD.encode(nonce))
}

fn json_response<T: Serialize>(status: StatusCode, value: T) -> Response {
    let mut response = (status, Json(value)).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn json_bytes_response(value: Bytes) -> Response {
    let mut response = Response::new(Body::from(value));
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn with_query(base: &str, params: &[(&str, &str)]) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params.iter().copied())
        .finish();
    let separator = match base.split_once('?') {
        None => "?",
        Some((_, query)) if query.is_empty() || query.ends_with('&') => "",
        Some(_) => "&",
    };
    format!("{base}{separator}{query}")
}

fn redirect(url: HeaderValue, cookie: HeaderValue) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::FOUND;
    let headers = response.headers_mut();
    headers.insert(header::LOCATION, url);
    headers.insert(header::SET_COOKIE, cookie);
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
}

fn find_flow_cookie<'a>(headers: &'a HeaderMap, name_expected: &str) -> Result<&'a str, Failure> {
    let mut result = None;
    for value in headers.get_all(header::COOKIE) {
        let text = value.to_str().map_err(|_| Failure::bad("invalid_request"))?;
        for part in text.split(';') {
            if let Some((name, value)) = part.trim().split_once('=') {
                if name.trim() == name_expected {
                    if result.is_some() {
                        return Err(Failure::bad("invalid_request"));
                    }
                    let value = value.trim();
                    result = Some(value.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(value));
                }
            }
        }
    }
    result.ok_or(Failure::bad("missing_cas_browser_session"))
}

async fn dispatch(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let has_body = !request.body().is_end_stream();
    let token_endpoint = request.method() == Method::POST && request.uri().path() == "/token";
    if has_body && !token_endpoint {
        return close_connection(Failure::bad("invalid_request").into_response());
    }
    match dispatch_inner(&state, request).await {
        Ok(response) => response,
        Err(failure) if has_body => close_connection(failure.into_response()),
        Err(failure) => failure.into_response(),
    }
}

fn close_connection(mut response: Response) -> Response {
    response.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("close"));
    response
}

async fn dispatch_inner(state: &Arc<AppState>, request: Request) -> Result<Response, Failure> {
    if request.method() == Method::GET && request.uri().path() == "/health" {
        parse_params(request.uri().query().unwrap_or("").as_bytes(), state.config.max_form_bytes, state.config.max_parameters)?;
        return Ok(json_bytes_response(state.health_body.clone()));
    }
    let _request_permit = state.request_slots.try_acquire().map_err(|_| Failure::busy())?;
    let query = parse_params(request.uri().query().unwrap_or("").as_bytes(), state.config.max_form_bytes, state.config.max_parameters)?;
    match (request.method(), request.uri().path()) {
        (&Method::GET, "/authorize") => {
            let redirect_uri = param(&query, "redirect_uri");
            let callback = state.config.callbacks.iter().position(|s| s == redirect_uri);
            let oauth_state = param(&query, "state");
            if oauth_state.is_empty() || oauth_state.len() > state.config.max_state_bytes
                || param(&query, "response_type") != "code"
                || param(&query, "client_id") != state.config.expected_client_id
                || query.get("response_mode").is_some_and(|mode| mode.as_ref() != "query")
                || query.contains_key("request") || query.contains_key("request_uri")
            {
                return Err(Failure::bad("invalid_authorization_request"));
            }
            let callback = callback.ok_or(Failure::bad("invalid_authorization_request"))?;
            let challenge = challenge_from_request(&state.config, &query)?;
            if state.config.secret_digest.is_none() {
                return Err(Failure::new("bridge_not_configured", StatusCode::SERVICE_UNAVAILABLE));
            }
            let service_nonce = if state.config.bind_service_to_flow {
                Some(new_service_nonce()?)
            } else {
                None
            };
            let location = match service_nonce.as_deref() {
                Some(nonce) => {
                    let service = with_query(&state.config.service_url, &[("bridge_flow", nonce)]);
                    HeaderValue::from_str(&with_query(&state.config.login_url, &[("service", &service)]))
                        .map_err(|_| Failure::unavailable())?
                }
                None => state.login_location.clone(),
            };
            let weight = oauth_state.len() + service_nonce.as_ref().map_or(0, String::len)
                + challenge.as_ref().map_or(0, |value| value.len());
            let cookie_name = state.cookie_name(service_nonce.as_deref());
            let previous = if state.config.bind_service_to_flow {
                None
            } else {
                find_flow_cookie(request.headers(), &cookie_name).ok()
            };
            let flow = state.flows.insert_replacing(previous,
                Flow { callback, state: oauth_state.to_owned(), service_nonce, challenge }, weight)?;
            Ok(redirect(location, state.session_cookie(&cookie_name, &flow)?))
        }
        (&Method::GET, "/cas-callback") => {
            let nonce = query.get("bridge_flow").map(|value| value.as_ref());
            if state.config.bind_service_to_flow {
                if nonce.and_then(store::decode_key).is_none() {
                    return Err(Failure::bad("invalid_cas_flow"));
                }
            } else if nonce.is_some() {
                return Err(Failure::bad("invalid_cas_flow"));
            }
            let cookie_name = state.cookie_name(nonce);
            let cookie = find_flow_cookie(request.headers(), &cookie_name)?;
            let clear_cookie = state.clear_session_cookie(&cookie_name, nonce.is_some())?;
            let ticket = param(&query, "ticket");
            cas::check_ticket(&state.config, ticket)?;
            // An overloaded upstream must not consume a browser session.
            let permit = Arc::clone(&state.validation_slots).try_acquire_owned().map_err(|_| Failure::busy())?;
            // Reserve the largest possible authorization code payload before
            // consuming the session or sending the single-use ticket upstream.
            // Lock ordering is flows -> codes -> tokens, never reversed.
            let (Flow { callback, state: oauth_state, service_nonce, challenge }, code_slot) =
                state.flows.consume_with(cookie, |flow| {
                    if flow.service_nonce.as_deref() != nonce {
                        return Err(Failure::bad("invalid_cas_flow"));
                    }
                    let budget = state.config.max_profile_bytes
                        + flow.challenge.as_ref().map_or(0, |value| value.len());
                    state.codes.reserve_entry(budget)
                })?;
            let service = service_nonce.as_deref().map(|nonce| with_query(&state.config.service_url, &[("bridge_flow", nonce)]));
            let profile = cas::validate_ticket(state, ticket, service.as_deref(), permit).await?;
            let weight = profile.len() + challenge.as_ref().map_or(0, |value| value.len());
            let code = code_slot.commit(Grant { callback, profile, challenge }, weight)?;
            let location = HeaderValue::from_str(&with_query(&state.config.callbacks[callback], &[("code", &code), ("state", &oauth_state)]))
                .map_err(|_| Failure::unavailable())?;
            Ok(redirect(location, clear_cookie))
        }
        (&Method::POST, "/token") => {
            // The request URI is no longer needed before moving the request body.
            drop(query);
            token(state, request).await
        }
        (&Method::GET, "/userinfo") => {
            let error = Failure::invalid_token();
            let auth = auth_header(request.headers(), error)?.ok_or(error)?;
            let (scheme, token) = auth.split_once(' ').ok_or(error)?;
            let token = token.trim_start_matches(' ');
            if !scheme.eq_ignore_ascii_case("Bearer") {
                return Err(error);
            }
            Ok(json_bytes_response(state.tokens.get(token)?))
        }
        _ => Err(Failure::new("not_found", StatusCode::NOT_FOUND)),
    }
}

async fn token(state: &AppState, request: Request) -> Result<Response, Failure> {
    let (parts, body) = request.into_parts();
    let mut content_types = parts.headers.get_all(header::CONTENT_TYPE).iter();
    let media_type = content_types.next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .unwrap_or("");
    if content_types.next().is_some() {
        return Err(Failure::bad("invalid_request"));
    }
    if !media_type.trim().eq_ignore_ascii_case("application/x-www-form-urlencoded") {
        return Err(Failure::new("unsupported_media_type", StatusCode::UNSUPPORTED_MEDIA_TYPE));
    }
    let body = tokio::time::timeout(Duration::from_secs(state.config.body_timeout_seconds), to_bytes(body, state.config.max_form_bytes))
        .await.map_err(|_| Failure::bad("invalid_request"))?
        .map_err(|_| Failure::bad("invalid_request"))?;
    if body.is_empty() {
        return Err(Failure::bad("invalid_request"));
    }
    let form = parse_params(&body, state.config.max_form_bytes, state.config.max_parameters)?;
    authenticate(&state.config, &form, &parts.headers)?;
    if param(&form, "grant_type") != "authorization_code" {
        return Err(Failure::bad("unsupported_grant_type"));
    }
    // Lock ordering is authorization code -> access token; the reverse order is never used.
    let (_, token) = state.codes.consume_with(param(&form, "code"), |grant| {
        if state.config.callbacks[grant.callback] != param(&form, "redirect_uri") {
            return Err(Failure::bad("invalid_grant"));
        }
        verify_challenge(grant.challenge.as_ref(), &form)?;
        state.tokens.insert(grant.profile.clone(), grant.profile.len())
    })?;
    let mut response = json_response(StatusCode::OK, TokenResponse {
        access_token: token, token_type: "Bearer", expires_in: state.config.token_ttl_seconds,
    });
    response.headers_mut().insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    Ok(response)
}

fn router(state: Arc<AppState>) -> Router {
    Router::new().fallback(dispatch).with_state(state)
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = sigterm.recv() => {},
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn healthcheck(address: &str) -> Result<(), Box<dyn Error>> {
    let address: SocketAddr = address.parse()?;
    let timeout = Duration::from_secs(2);
    let mut stream = TcpStream::connect_timeout(&address, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut status = String::new();
    BufReader::new(stream).read_line(&mut status)?;
    if status.split_whitespace().nth(1) != Some("200") {
        return Err("health endpoint returned a non-200 status".into());
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    if let Some(command) = args.next() {
        if command == "--healthcheck" {
            let address = args.next().ok_or("--healthcheck requires a socket address")?;
            if args.next().is_some() {
                return Err("unexpected argument".into());
            }
            return healthcheck(&address);
        }
        return Err("unknown command".into());
    }
    let config = Config::load()?;
    let pids = config.resources.pids_available.map_or_else(|| "unlimited".to_owned(), |n| n.to_string());
    eprintln!("Resources: detected_cpus={} detected_memory_bytes={} detected_pids_available={} worker_threads={} blocking_threads={} request_limit={} connection_limit={} validation_limit={} store_shards={} flow_store_capacity={} code_store_capacity={} token_store_capacity={} flow_store_max_bytes={} code_store_max_bytes={} token_store_max_bytes={}",
        config.resources.cpus, config.resources.memory_bytes, pids, config.worker_threads, config.blocking_threads,
        config.request_limit, config.connection_limit, config.validation_limit, config.store_shards, config.flow_store_capacity,
        config.code_store_capacity, config.token_store_capacity, config.flow_store_max_bytes,
        config.code_store_max_bytes, config.token_store_max_bytes);
    let mut runtime = if config.worker_threads == 1 {
        tokio::runtime::Builder::new_current_thread()
    } else {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.worker_threads(config.worker_threads);
        builder
    };
    runtime.enable_all()
        .max_blocking_threads(config.blocking_threads)
        .thread_keep_alive(Duration::from_secs(config.blocking_thread_keep_alive_seconds));
    let runtime = runtime.build()?;
    let result = runtime.block_on(serve(config));
    runtime.shutdown_background();
    result
}

async fn serve(config: Config) -> Result<(), Box<dyn Error>> {
    let listen_addr = config.listen_addr;
    let state = Arc::new(AppState::new(config)?);
    let cleanup_state = Arc::clone(&state);
    let cleanup = tokio::spawn(async move { cleanup_state.expire().await });
    let listener = tokio::net::TcpListener::bind(listen_addr).await?;
    eprintln!("CAS bridge listening on {}", listener.local_addr()?);
    let limits = server::Limits::from_config(&state.config);
    let result = server::serve(listener, router(state), limits, shutdown_signal()).await;
    cleanup.abort();
    result?;
    Ok(())
}
