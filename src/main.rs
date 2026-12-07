mod cas;
mod config;
mod resources;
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
use base64::{engine::general_purpose::STANDARD, Engine as _};
use percent_encoding::percent_decode_str;
use config::Config;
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
}

struct Grant {
    callback: usize,
    profile: Bytes,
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
    login_location: HeaderValue,
    cookie_suffix: String,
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
            .connect_timeout(Duration::from_secs(config.connect_timeout_seconds))
            .timeout(Duration::from_secs(config.upstream_timeout_seconds))
            .pool_idle_timeout(Duration::from_secs(config.pool_idle_timeout_seconds))
            .pool_max_idle_per_host(config.pool_max_idle_per_host)
            .build()?;
        let mut validate_url = Url::parse(&config.validate_url)?;
        validate_url.query_pairs_mut().append_pair("service", &config.service_url);
        let login_location = HeaderValue::from_str(&with_query(&config.login_url, &[("service", &config.service_url)]))?;
        let cookie_suffix = format!("; Path={}; HttpOnly; Secure; SameSite=Lax; Max-Age={}", config.cookie_path, config.flow_ttl_seconds);
        let clear_cookie = HeaderValue::from_str(&format!("{}=; Path={}; HttpOnly; Secure; SameSite=Lax; Max-Age=0", config.flow_cookie, config.cookie_path))?;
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
            login_location,
            cookie_suffix,
            clear_cookie,
            health_body,
        })
    }

    async fn expire(&self) {
        tokio::join!(self.flows.expire(), self.codes.expire(), self.tokens.expire());
    }

    fn session_cookie(&self, token: &str) -> Result<HeaderValue, Failure> {
        let mut cookie = String::with_capacity(self.config.flow_cookie.len() + 1 + token.len() + self.cookie_suffix.len());
        cookie.push_str(&self.config.flow_cookie);
        cookie.push('=');
        cookie.push_str(token);
        cookie.push_str(&self.cookie_suffix);
        HeaderValue::from_str(&cookie).map_err(|_| Failure::unavailable())
    }
}

type Params<'a> = HashMap<Cow<'a, str>, Cow<'a, str>>;

fn parse_params(input: &[u8], max_bytes: usize) -> Result<Params<'_>, Failure> {
    if input.len() > max_bytes || std::str::from_utf8(input).is_err() {
        return Err(Failure::bad("invalid_request"));
    }
    let mut result = HashMap::new();
    for (key, value) in url::form_urlencoded::parse(input) {
        match result.entry(key) {
            Entry::Vacant(entry) => { entry.insert(value); }
            Entry::Occupied(_) => return Err(Failure::bad("invalid_request")),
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

fn decode_basic_component(value: &str) -> Cow<'_, str> {
    if value.contains('+') {
        let replaced = value.replace('+', " ");
        Cow::Owned(percent_decode_str(&replaced).decode_utf8_lossy().into_owned())
    } else {
        percent_decode_str(value).decode_utf8_lossy()
    }
}

fn authenticate(config: &Config, form: &Params<'_>, headers: &HeaderMap) -> Result<(), Failure> {
    let error = Failure::invalid_client();
    if let Some(value) = auth_header(headers, error)? {
        let (scheme, encoded) = value.split_once(' ').ok_or(error)?;
        if !scheme.eq_ignore_ascii_case("Basic") {
            return Err(error);
        }
        let bytes = STANDARD.decode(encoded).map_err(|_| error)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| error)?;
        let (id, secret) = text.split_once(':').ok_or(error)?;
        let client = decode_basic_component(id);
        let secret = decode_basic_component(secret);
        check_credentials(config, &client, &secret)
    } else {
        check_credentials(config, param(form, "client_id"), param(form, "client_secret"))
    }
}

fn check_credentials(config: &Config, client: &str, secret: &str) -> Result<(), Failure> {
    let digest = Sha256::digest(secret.as_bytes());
    if client != config.expected_client_id
        || !config.secret_digest.as_ref().is_some_and(|expected| {
            bool::from(digest.as_slice().ct_eq(expected.as_slice()))
        })
    {
        return Err(Failure::invalid_client());
    }
    Ok(())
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
    let separator = if base.ends_with('?') || (base.ends_with('&') && base.contains('?')) {
        ""
    } else if base.contains('?') {
        "&"
    } else {
        "?"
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

async fn dispatch(State(state): State<Arc<AppState>>, request: Request) -> Result<Response, Failure> {
    if request.method() == Method::GET && request.uri().path() == "/health" {
        parse_params(request.uri().query().unwrap_or("").as_bytes(), state.config.max_form_bytes)?;
        return Ok(json_bytes_response(state.health_body.clone()));
    }
    let _request_permit = state.request_slots.try_acquire().map_err(|_| Failure::busy())?;
    let query = parse_params(request.uri().query().unwrap_or("").as_bytes(), state.config.max_form_bytes)?;
    match (request.method(), request.uri().path()) {
        (&Method::GET, "/authorize") => {
            let redirect_uri = param(&query, "redirect_uri");
            let callback = state.config.callbacks.iter().position(|s| s == redirect_uri);
            let oauth_state = param(&query, "state");
            if oauth_state.is_empty() || oauth_state.len() > state.config.max_state_bytes
                || param(&query, "response_type") != "code"
                || param(&query, "client_id") != state.config.expected_client_id
            {
                return Err(Failure::bad("invalid_authorization_request"));
            }
            let callback = callback.ok_or(Failure::bad("invalid_authorization_request"))?;
            let flow = state.flows.insert(Flow { callback, state: oauth_state.to_owned() }, oauth_state.len())?;
            Ok(redirect(state.login_location.clone(), state.session_cookie(&flow)?))
        }
        (&Method::GET, "/cas-callback") => {
            let cookie = find_flow_cookie(request.headers(), &state.config.flow_cookie)?;
            let ticket = param(&query, "ticket");
            cas::check_ticket(&state.config, ticket)?;
            // An overloaded upstream must not consume a browser session.
            let permit = Arc::clone(&state.validation_slots).try_acquire_owned().map_err(|_| Failure::busy())?;
            let Flow { callback, state: oauth_state } = state.flows.take(cookie)?;
            let profile = cas::validate_ticket(&state, ticket, permit).await?;
            let weight = profile.len();
            let code = state.codes.insert(Grant { callback, profile }, weight)?;
            let location = HeaderValue::from_str(&with_query(&state.config.callbacks[callback], &[("code", &code), ("state", &oauth_state)]))
                .map_err(|_| Failure::unavailable())?;
            Ok(redirect(location, state.clear_cookie.clone()))
        }
        (&Method::POST, "/token") => {
            // The request URI is no longer needed before moving the request body.
            drop(query);
            token(&state, request).await
        }
        (&Method::GET, "/userinfo") => {
            let error = Failure::invalid_token();
            let auth = auth_header(request.headers(), error)?.ok_or(error)?;
            let (scheme, token) = auth.split_once(' ').ok_or(error)?;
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
    let media_type = parts.headers.get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .unwrap_or("");
    if !media_type.trim().eq_ignore_ascii_case("application/x-www-form-urlencoded") {
        return Err(Failure::new("unsupported_media_type", StatusCode::UNSUPPORTED_MEDIA_TYPE));
    }
    let body = tokio::time::timeout(Duration::from_secs(state.config.body_timeout_seconds), to_bytes(body, state.config.max_form_bytes))
        .await.map_err(|_| Failure::bad("invalid_request"))?
        .map_err(|_| Failure::bad("invalid_request"))?;
    if body.is_empty() {
        return Err(Failure::bad("invalid_request"));
    }
    let form = parse_params(&body, state.config.max_form_bytes)?;
    authenticate(&state.config, &form, &parts.headers)?;
    if param(&form, "grant_type") != "authorization_code" {
        return Err(Failure::bad("unsupported_grant_type"));
    }
    let grant = state.codes.take(param(&form, "code"))?;
    if state.config.callbacks[grant.callback] != param(&form, "redirect_uri") {
        return Err(Failure::bad("invalid_grant"));
    }
    let weight = grant.profile.len();
    let token = state.tokens.insert(grant.profile, weight)?;
    Ok(json_response(StatusCode::OK, TokenResponse {
        access_token: token, token_type: "Bearer", expires_in: state.config.token_ttl_seconds,
    }))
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
    eprintln!("Resources: detected_cpus={} detected_memory_bytes={} worker_threads={} blocking_threads={} request_limit={} validation_limit={} store_shards={} flow_store_capacity={} code_store_capacity={} token_store_capacity={} flow_store_max_bytes={} code_store_max_bytes={} token_store_max_bytes={}",
        config.resources.cpus, config.resources.memory_bytes, config.worker_threads, config.blocking_threads,
        config.request_limit, config.validation_limit, config.store_shards, config.flow_store_capacity,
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
    runtime.build()?.block_on(serve(config))
}

async fn serve(config: Config) -> Result<(), Box<dyn Error>> {
    let listen_addr = config.listen_addr;
    let state = Arc::new(AppState::new(config)?);
    let cleanup_state = Arc::clone(&state);
    let cleanup = tokio::spawn(async move { cleanup_state.expire().await });
    let listener = tokio::net::TcpListener::bind(listen_addr).await?;
    eprintln!("CAS bridge listening on {}", listener.local_addr()?);
    let result = axum::serve(listener, router(state)).with_graceful_shutdown(shutdown_signal()).await;
    cleanup.abort();
    result?;
    Ok(())
}
