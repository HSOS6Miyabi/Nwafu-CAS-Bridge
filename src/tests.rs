use super::*;
use axum::{extract::Query, routing::get};
use tower::ServiceExt;
use url::Url;

const SECRET: &str = "a+b:secret";
const CLIENT: &str = "example-client";
const XML: &str = r#"<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas"><cas:authenticationSuccess><cas:user>123</cas:user><cas:attributes><cas:userName>测试用户</cas:userName><cas:email>student@example.org</cas:email></cas:attributes></cas:authenticationSuccess></cas:serviceResponse>"#;

fn config_values() -> serde_json::Value {
    let mut value: serde_json::Value = serde_json::from_str(include_str!("../config.example.json")).unwrap();
    value["expected_client_id"] = json!(CLIENT);
    value["expected_client_secret_sha256"] = json!(hex::encode(Sha256::digest(SECRET.as_bytes())));
    value["service_url"] = json!("https://bridge.example.org/cas/callback");
    value["login_url"] = json!("https://login.example.org/login?locale=en");
    value["callbacks"] = json!(["https://client.example.org/callback?source=cas", "https://other.example.org/callback"]);
    value["flow_cookie"] = json!("test_cas_flow");
    value["cookie_path"] = json!("/cas/");
    value["flow_ttl_seconds"] = json!(180);
    value["token_ttl_seconds"] = json!(240);
    value["xml_blocking_threshold_bytes"] = json!(128);
    value["token_store_capacity"] = json!(8192);
    value["token_store_max_bytes"] = json!(8 * 1024 * 1024);
    value
}

fn config() -> Config {
    Config::from_value(config_values()).unwrap()
}

async fn make_app_for(config: Config) -> (Router, Arc<AppState>, tokio::task::JoinHandle<()>) {
    let expected_service = config.service_url.clone();
    let bound = config.bind_service_to_flow;
    let mock = Router::new().route("/validate", get(move |Query(q): Query<HashMap<String, String>>| {
        let expected_service = expected_service.clone();
        async move {
            let Some(service) = q.get("service") else { return (StatusCode::BAD_REQUEST, "missing service") };
            let Some(ticket) = q.get("ticket") else { return (StatusCode::BAD_REQUEST, "missing ticket") };
            let accepted = if bound {
                let Ok(url) = Url::parse(service) else { return (StatusCode::BAD_REQUEST, "invalid service") };
                url.query_pairs().find(|(name, _)| name == "bridge_flow").is_some_and(|(_, nonce)| {
                    *service == with_query(&expected_service, &[("bridge_flow", nonce.as_ref())])
                        && *ticket == format!("ST-{nonce}")
                })
            } else {
                *service == expected_service && ticket == "ST-test"
            };
            if accepted {
                (StatusCode::OK, XML)
            } else {
                (StatusCode::OK, r#"<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas"><cas:authenticationFailure code="INVALID_TICKET"/></cas:serviceResponse>"#)
            }
        }
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, mock).await.unwrap(); });
    let state = Arc::new(AppState::new(config.with_test_upstream(format!("http://{address}/validate"))).unwrap());
    (router(Arc::clone(&state)), state, server)
}

async fn make_app_with_state() -> (Router, Arc<AppState>, tokio::task::JoinHandle<()>) {
    make_app_for(config()).await
}

async fn make_app() -> (Router, tokio::task::JoinHandle<()>) {
    let (app, _, server) = make_app_with_state().await;
    (app, server)
}

async fn send(app: &Router, request: Request) -> Response {
    app.clone().oneshot(request).await.unwrap()
}

async fn body(response: Response) -> serde_json::Value {
    serde_json::from_slice(&to_bytes(response.into_body(), 65_536).await.unwrap()).unwrap()
}

fn get_request(uri: &str) -> Request {
    Request::builder().uri(uri).body(Body::empty()).unwrap()
}

fn auth_uri(callback: &str) -> String {
    with_query("/authorize", &[
        ("client_id", CLIENT), ("redirect_uri", callback), ("response_type", "code"), ("state", "测试 & +"),
    ])
}

async fn authorize(app: &Router) -> String {
    let response = send(app, get_request(&auth_uri(&config().callbacks[0]))).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(response.headers()[header::LOCATION], with_query(&config().login_url, &[("service", &config().service_url)]));
    let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(cookie.starts_with("test_cas_flow="));
    assert!(cookie.contains("Path=/cas/; HttpOnly; Secure; SameSite=Lax; Max-Age=180"));
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    cookie.split(';').next().unwrap().to_owned()
}

fn callback_request(cookie: &str, ticket: &str) -> Request {
    Request::builder().uri(with_query("/cas-callback", &[("ticket", ticket)]))
        .header(header::COOKIE, cookie).body(Body::empty()).unwrap()
}

fn token_request(code: &str, callback: &str, basic: bool) -> Request {
    token_request_with_verifier(code, callback, basic, None)
}

fn token_request_with_verifier(code: &str, callback: &str, basic: bool, verifier: Option<&str>) -> Request {
    let mut pairs = vec![("grant_type", "authorization_code"), ("code", code), ("redirect_uri", callback)];
    if let Some(verifier) = verifier {
        pairs.push(("code_verifier", verifier));
    }
    let mut builder = Request::builder().method(Method::POST).uri("/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded; charset=utf-8");
    if basic {
        builder = builder.header(header::AUTHORIZATION, format!("Basic {}", STANDARD.encode("example-client:a%2Bb%3Asecret")));
    } else {
        pairs.extend([("client_id", CLIENT), ("client_secret", SECRET)]);
    }
    let form = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs).finish();
    builder.body(Body::from(form)).unwrap()
}

#[tokio::test]
async fn end_to_end_and_single_use() {
    let (app, server) = make_app().await;
    let health = send(&app, get_request("/health")).await;
    assert_eq!(body(health).await["configured"], true);
    let cookie = authorize(&app).await;
    let callback = send(&app, callback_request(&cookie, "ST-test")).await;
    assert_eq!(callback.status(), StatusCode::FOUND);
    assert!(callback.headers()[header::SET_COOKIE].to_str().unwrap().ends_with("Max-Age=0"));
    let location = Url::parse(callback.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    let query: HashMap<_, _> = location.query_pairs().into_owned().collect();
    assert_eq!(query["state"], "测试 & +");
    assert_eq!(query["source"], "cas");
    let code = &query["code"];
    assert_eq!(send(&app, callback_request(&cookie, "ST-test")).await.status(), StatusCode::BAD_REQUEST);

    let response = send(&app, token_request(code, &config().callbacks[0], true)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let token = body(response).await;
    assert_eq!(token["expires_in"], config().token_ttl_seconds);
    assert_eq!(token["token_type"], "Bearer");
    let access = token["access_token"].as_str().unwrap();
    assert_eq!(access.len(), 43);
    for _ in 0..2 {
        let request = Request::builder().uri("/userinfo")
            .header(header::AUTHORIZATION, format!("Bearer {access}"))
            .body(Body::empty()).unwrap();
        let response = send(&app, request).await;
        assert_eq!(response.status(), StatusCode::OK);
        let profile = body(response).await;
        assert_eq!(profile["id"], "123");
        assert_eq!(profile["username"], "123");
        assert_eq!(profile["displayName"], "测试用户");
        assert_eq!(profile["email_verified"], false);
    }
    assert_eq!(send(&app, token_request(code, &config().callbacks[0], false)).await.status(), StatusCode::BAD_REQUEST);
    server.abort();
}

#[tokio::test]
async fn rejects_invalid_requests_and_redirects() {
    let (app, server) = make_app().await;
    assert_eq!(send(&app, get_request(&auth_uri("https://example.org/callback"))).await.status(), StatusCode::BAD_REQUEST);
    assert_eq!(send(&app, get_request("/health?a=1&a=2")).await.status(), StatusCode::BAD_REQUEST);
    assert_eq!(send(&app, get_request("/cas-callback?ticket=ST-test")).await.status(), StatusCode::BAD_REQUEST);
    let cookie = authorize(&app).await;
    let response = send(&app, callback_request(&cookie, "ST-invalid")).await;
    assert_eq!(body(response).await["error"], "cas_INVALID_TICKET");
    assert_eq!(send(&app, get_request("/userinfo")).await.status(), StatusCode::UNAUTHORIZED);
    let request = Request::builder().uri("/userinfo").header(header::AUTHORIZATION, "Bearer invalid")
        .body(Body::empty()).unwrap();
    assert_eq!(send(&app, request).await.status(), StatusCode::UNAUTHORIZED);
    let request = Request::builder().method(Method::POST).uri("/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("client_id=wrong&client_secret=bad")).unwrap();
    assert_eq!(send(&app, request).await.status(), StatusCode::UNAUTHORIZED);
    let request = Request::builder().method(Method::POST).uri("/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(vec![b'x'; config().max_form_bytes + 1])).unwrap();
    assert_eq!(send(&app, request).await.status(), StatusCode::BAD_REQUEST);
    let request = Request::builder().method(Method::POST).uri("/token")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}")).unwrap();
    assert_eq!(send(&app, request).await.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    server.abort();
}

#[tokio::test]
async fn authorization_code_is_bound_to_redirect() {
    let (app, server) = make_app().await;
    let cookie = authorize(&app).await;
    let response = send(&app, callback_request(&cookie, "ST-test")).await;
    let location = Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    let code = location.query_pairs().find(|(k, _)| k == "code").unwrap().1.into_owned();
    let response = send(&app, token_request(&code, &config().callbacks[1], false)).await;
    assert_eq!(body(response).await["error"], "invalid_grant");
    let response = send(&app, token_request(&code, &config().callbacks[0], false)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = send(&app, token_request(&code, &config().callbacks[0], false)).await;
    assert_eq!(body(response).await["error"], "invalid_or_expired_codes");
    server.abort();
}

#[test]
fn form_and_basic_auth() {
    assert!(parse_params(b"a=1&%61=2", config().max_form_bytes, config().max_parameters).is_err());
    assert!(parse_params(b"a=1&a=", config().max_form_bytes, config().max_parameters).is_err());
    assert!(parse_params(&[0xff], config().max_form_bytes, config().max_parameters).is_err());
    for malformed in [b"a=%FF".as_slice(), b"a=%", b"a=%G0", b"a=%C0%AF", b"=empty"] {
        assert!(parse_params(malformed, 1024, 64).is_err());
    }
    assert!(parse_params(b"a=1&b=2", 1024, 1).is_err());
    let params = parse_params(b"state=%E6%B5%8B%E8%AF%95+%2B%26", 1024, 64).unwrap();
    assert_eq!(param(&params, "state"), "测试 +&");
    let form = parse_params(b"client_id=example-client&client_secret=a%2Bb%3Asecret", config().max_form_bytes, config().max_parameters).unwrap();
    assert!(authenticate(&config(), &form, &HeaderMap::new()).is_ok());
    let mut headers = HeaderMap::new();
    headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic !!!"));
    assert!(authenticate(&config(), &form, &headers).is_err());
    headers.insert(header::AUTHORIZATION, HeaderValue::from_str(&format!("Basic {}", STANDARD.encode("example-client:a%2Bb%3Asecret"))).unwrap());
    assert!(authenticate(&config(), &form, &headers).is_err());
    let form = parse_params(b"client_id=wrong", 1024, 64).unwrap();
    assert!(authenticate(&config(), &form, &headers).is_err());
    let empty = parse_params(b"", 1024, 64).unwrap();
    assert!(authenticate(&config(), &empty, &headers).is_ok());
    headers.insert(header::AUTHORIZATION, HeaderValue::from_str(&format!("Basic   {}", STANDARD.encode("example-client:a%2Bb%3Asecret"))).unwrap());
    assert!(authenticate(&config(), &empty, &headers).is_ok());
    headers.insert(header::AUTHORIZATION, HeaderValue::from_str(&format!("Basic {}", STANDARD.encode("example-client:%FF"))).unwrap());
    assert!(authenticate(&config(), &empty, &headers).is_err());
}

#[test]
fn redirect_query_delimiters_preserve_existing_values() {
    assert_eq!(with_query("https://example.invalid/callback?x=?", &[("code", "a")]),
        "https://example.invalid/callback?x=?&code=a");
    assert_eq!(with_query("https://example.invalid/callback?", &[("code", "a")]),
        "https://example.invalid/callback?code=a");
}

fn code_from_response(response: Response) -> String {
    assert_eq!(response.status(), StatusCode::FOUND);
    Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap()
        .query_pairs().find(|(k, _)| k == "code").unwrap().1.into_owned()
}

#[tokio::test]
async fn pkce_s256_and_downgrade_protection() {
    let mut values = config_values();
    values["require_pkce"] = json!(true);
    let (app, _, server) = make_app_for(Config::from_value(values).unwrap()).await;
    let callback = config().callbacks[0].clone();
    let base = auth_uri(&callback);
    assert_eq!(send(&app, get_request(&base)).await.status(), StatusCode::BAD_REQUEST);
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let invalid = format!("{base}&code_challenge={challenge}&code_challenge_method=plain");
    assert_eq!(send(&app, get_request(&invalid)).await.status(), StatusCode::BAD_REQUEST);
    let invalid = format!("{base}&code_challenge=x&code_challenge_method=S256");
    assert_eq!(send(&app, get_request(&invalid)).await.status(), StatusCode::BAD_REQUEST);
    let uri = format!("{base}&code_challenge={challenge}&code_challenge_method=S256");
    let response = send(&app, get_request(&uri)).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_owned();
    let code = code_from_response(send(&app, callback_request(&cookie, "ST-test")).await);
    assert_eq!(body(send(&app, token_request(&code, &callback, true)).await).await["error"], "invalid_grant");
    let wrong = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let request = token_request_with_verifier(&code, &callback, true, Some(wrong));
    assert_eq!(body(send(&app, request).await).await["error"], "invalid_grant");
    let request = token_request_with_verifier(&code, &callback, true, Some(verifier));
    let response = send(&app, request).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::PRAGMA], "no-cache");
    let request = token_request_with_verifier(&code, &callback, true, Some(verifier));
    assert_eq!(send(&app, request).await.status(), StatusCode::BAD_REQUEST);
    server.abort();

    let (app, server) = make_app().await;
    let cookie = authorize(&app).await;
    let code = code_from_response(send(&app, callback_request(&cookie, "ST-test")).await);
    let request = token_request_with_verifier(&code, &callback, true, Some(verifier));
    assert_eq!(body(send(&app, request).await).await["error"], "invalid_grant");
    assert_eq!(send(&app, token_request(&code, &callback, true)).await.status(), StatusCode::OK);
    server.abort();
}

async fn bound_authorize(app: &Router, callback: &str) -> (String, String) {
    let response = send(app, get_request(&auth_uri(callback))).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_owned();
    let location = Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    let service = location.query_pairs().find(|(name, _)| name == "service").unwrap().1;
    let service = Url::parse(service.as_ref()).unwrap();
    let nonce = service.query_pairs().find(|(name, _)| name == "bridge_flow").unwrap().1.into_owned();
    (cookie, nonce)
}

fn bound_callback(cookie: &str, ticket: &str, nonce: &str) -> Request {
    Request::builder().uri(with_query("/cas-callback", &[("ticket", ticket), ("bridge_flow", nonce)]))
        .header(header::COOKIE, cookie).body(Body::empty()).unwrap()
}

#[tokio::test]
async fn cas_service_binding_prevents_cross_flow_ticket_use() {
    let mut values = config_values();
    values["bind_service_to_flow"] = json!(true);
    let (app, _, server) = make_app_for(Config::from_value(values).unwrap()).await;
    let callback = config().callbacks[0].clone();
    let (cookie_a, nonce_a) = bound_authorize(&app, &callback).await;
    let (cookie_b, nonce_b) = bound_authorize(&app, &callback).await;
    assert_ne!(nonce_a, nonce_b);
    assert!(!cookie_a.ends_with(&nonce_a));
    let ticket_a = format!("ST-{nonce_a}");
    let response = send(&app, bound_callback(&cookie_b, &ticket_a, &nonce_a)).await;
    assert_eq!(body(response).await["error"], "missing_cas_browser_session");
    let response = send(&app, bound_callback(&cookie_b, &ticket_a, &nonce_b)).await;
    assert_eq!(body(response).await["error"], "cas_INVALID_TICKET");
    let response = send(&app, bound_callback(&cookie_a, &ticket_a, &nonce_a)).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    server.abort();
}

#[tokio::test]
async fn bound_parallel_logins_keep_separate_cookies_and_callbacks() {
    let mut values = config_values();
    values["bind_service_to_flow"] = json!(true);
    let (app, _, server) = make_app_for(Config::from_value(values).unwrap()).await;
    let callbacks = config().callbacks.clone();
    let (cookie_a, nonce_a) = bound_authorize(&app, &callbacks[0]).await;
    let (cookie_b, nonce_b) = bound_authorize(&app, &callbacks[1]).await;
    let name_a = cookie_a.split_once('=').unwrap().0;
    let name_b = cookie_b.split_once('=').unwrap().0;
    assert_ne!(name_a, name_b);
    assert_eq!(name_a, format!("test_cas_flow-{nonce_a}"));
    assert_eq!(name_b, format!("test_cas_flow-{nonce_b}"));
    let browser_cookies = format!("{cookie_a}; {cookie_b}");
    for (nonce, name, callback) in [
        (&nonce_b, name_b, &callbacks[1]), (&nonce_a, name_a, &callbacks[0]),
    ] {
        let response = send(&app, bound_callback(&browser_cookies, &format!("ST-{nonce}"), nonce)).await;
        assert_eq!(response.status(), StatusCode::FOUND);
        let clear = response.headers()[header::SET_COOKIE].to_str().unwrap();
        assert!(clear.starts_with(&format!("{name}=")));
        assert!(clear.ends_with("Max-Age=0"));
        let location = response.headers()[header::LOCATION].to_str().unwrap();
        assert!(location.starts_with(callback));
        let code = code_from_response(response);
        assert_eq!(send(&app, token_request(&code, callback, true)).await.status(), StatusCode::OK);
    }
    server.abort();
}

#[tokio::test]
async fn fixed_address_replaces_superseded_session() {
    let mut values = config_values();
    values["flow_store_capacity"] = json!(1);
    let (app, _, server) = make_app_for(Config::from_value(values).unwrap()).await;
    let previous = authorize(&app).await;
    let request = Request::builder().uri(auth_uri(&config().callbacks[0]))
        .header(header::COOKIE, &previous).body(Body::empty()).unwrap();
    let response = send(&app, request).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let replacement = response.headers()[header::SET_COOKIE].to_str().unwrap()
        .split(';').next().unwrap().to_owned();
    assert_ne!(replacement, previous);
    let response = send(&app, callback_request(&previous, "ST-test")).await;
    assert_eq!(body(response).await["error"], "invalid_or_expired_flows");
    assert_eq!(send(&app, callback_request(&replacement, "ST-test")).await.status(), StatusCode::FOUND);
    server.abort();
}

#[tokio::test]
async fn rejects_unsupported_authorization_modes_and_ambiguous_content_type() {
    let (app, server) = make_app().await;
    let base = auth_uri(&config().callbacks[0]);
    for extra in ["response_mode=form_post", "response_mode=fragment", "request=example", "request_uri=https%3A%2F%2Fexample.invalid"] {
        let response = send(&app, get_request(&format!("{base}&{extra}"))).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    assert_eq!(send(&app, get_request(&format!("{base}&response_mode=query"))).await.status(), StatusCode::FOUND);
    let request = Request::builder().method(Method::POST).uri("/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("grant_type=authorization_code")).unwrap();
    let response = send(&app, request).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(response.headers()[header::CONNECTION], "close");
    let request = Request::builder().uri("/health").body(Body::from("unexpected")).unwrap();
    let response = send(&app, request).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(response.headers()[header::CONNECTION], "close");
    server.abort();
}

#[tokio::test]
async fn full_code_store_preserves_cas_session_until_retry() {
    let mut values = config_values();
    values["code_store_capacity"] = json!(1);
    let (app, state, server) = make_app_for(Config::from_value(values).unwrap()).await;
    let previous_code = state.codes.insert(Grant {
        callback: 0, profile: Bytes::from_static(b"existing"), challenge: None,
    }, 8).unwrap();
    let cookie = authorize(&app).await;
    let response = send(&app, callback_request(&cookie, "ST-test")).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    state.codes.take(&previous_code).unwrap();
    let code = code_from_response(send(&app, callback_request(&cookie, "ST-test")).await);
    assert_eq!(send(&app, token_request(&code, &config().callbacks[0], true)).await.status(), StatusCode::OK);
    server.abort();
}

#[tokio::test]
async fn cas_failure_releases_reserved_code_budget() {
    let mut values = config_values();
    values["code_store_capacity"] = json!(1);
    let (app, _, server) = make_app_for(Config::from_value(values).unwrap()).await;
    let cookie = authorize(&app).await;
    let response = send(&app, callback_request(&cookie, "ST-invalid")).await;
    assert_eq!(body(response).await["error"], "cas_INVALID_TICKET");
    let cookie = authorize(&app).await;
    let code = code_from_response(send(&app, callback_request(&cookie, "ST-test")).await);
    assert_eq!(send(&app, token_request(&code, &config().callbacks[0], true)).await.status(), StatusCode::OK);
    server.abort();
}

#[tokio::test]
async fn full_token_store_preserves_code_until_retry() {
    let mut values = config_values();
    values["token_store_capacity"] = json!(1);
    let (app, state, server) = make_app_for(Config::from_value(values).unwrap()).await;
    let existing = state.tokens.insert(Bytes::from_static(b"existing"), 8).unwrap();
    let cookie = authorize(&app).await;
    let code = code_from_response(send(&app, callback_request(&cookie, "ST-test")).await);
    let callback = config().callbacks[0].clone();
    let response = send(&app, token_request(&code, &callback, true)).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    state.tokens.take(&existing).unwrap();
    let response = send(&app, token_request(&code, &callback, true)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(send(&app, token_request(&code, &callback, true)).await.status(), StatusCode::BAD_REQUEST);
    server.abort();
}

#[tokio::test]
async fn missing_secret_does_not_start_login() {
    let mut values = config_values();
    values["expected_client_secret_sha256"] = json!("");
    let (app, _, server) = make_app_for(Config::from_value(values).unwrap()).await;
    let response = send(&app, get_request(&auth_uri(&config().callbacks[0]))).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body(response).await["error"], "bridge_not_configured");
    server.abort();
}

#[tokio::test]
async fn overload_preserves_browser_session_and_health() {
    let (app, state, server) = make_app_with_state().await;
    let cookie = authorize(&app).await;
    let all_validation = state.validation_slots.acquire_many(state.config.validation_limit as u32).await.unwrap();
    let response = send(&app, callback_request(&cookie, "ST-test")).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    drop(all_validation);
    let all_requests = state.request_slots.acquire_many(state.config.request_limit as u32).await.unwrap();
    assert_eq!(send(&app, get_request("/health")).await.status(), StatusCode::OK);
    assert_eq!(send(&app, callback_request(&cookie, "ST-test")).await.status(), StatusCode::SERVICE_UNAVAILABLE);
    drop(all_requests);
    assert_eq!(send(&app, callback_request(&cookie, "ST-test")).await.status(), StatusCode::FOUND);
    server.abort();
}

#[tokio::test]
async fn real_http_server_bounds_connections_and_header_reads() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(AppState::new(config()).unwrap());
    let limits = server::Limits {
        connections: 1,
        header_timeout: Duration::from_millis(700),
        write_timeout: Duration::from_secs(1),
        header_bytes: 8192,
        shutdown_timeout: Duration::from_secs(2),
    };
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(server::serve(listener, router(state), limits, async {
        let _ = stopped.await;
    }));
    let mut stalled = TcpStream::connect(addr).await.unwrap();
    stalled.write_all(b"GET /health HTTP/1.1\r\nHost: localhost").await.unwrap();

    let mut next = TcpStream::connect(addr).await.unwrap();
    next.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut first_byte = [0u8; 1];
    assert!(tokio::time::timeout(Duration::from_millis(50), next.read(&mut first_byte)).await.is_err());
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(4), next.read_to_end(&mut response)).await.unwrap().unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200"));
    drop(stalled);

    let mut oversized = TcpStream::connect(addr).await.unwrap();
    let mut header = b"GET /health HTTP/1.1\r\nHost: localhost\r\nX-Large: ".to_vec();
    header.extend(std::iter::repeat_n(b'x', 16_384));
    header.extend_from_slice(b"\r\n\r\n");
    oversized.write_all(&header).await.unwrap();
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(4), oversized.read_to_end(&mut response)).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 431"));

    for request in [
        b"GET /health HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1024\r\n\r\n".as_slice(),
        b"POST /token HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 1024\r\n\r\n".as_slice(),
    ] {
        let mut socket = TcpStream::connect(addr).await.unwrap();
        socket.write_all(request).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), socket.read_to_end(&mut response)).await.unwrap().unwrap();
        let head = String::from_utf8_lossy(&response).to_ascii_lowercase();
        assert!(head.starts_with("http/1.1 400") || head.starts_with("http/1.1 415"));
        assert!(head.contains("connection: close\r\n"));
    }

    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(4), task).await.unwrap().unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "optimized in-process performance measurement"]
async fn benchmark_userinfo() {
    let state = Arc::new(AppState::new(config()).unwrap());
    let payload = Bytes::from_static(br#"{"id":"123","username":"123","displayName":"User","email":"","affiliation":"","email_verified":false}"#);
    let tokens: Vec<_> = (0..4096)
        .map(|_| state.tokens.insert(payload.clone(), payload.len()).unwrap())
        .collect();
    let auth = Arc::new(tokens.into_iter().map(|t| HeaderValue::from_str(&format!("Bearer {t}")).unwrap()).collect::<Vec<_>>());
    let app = router(state);
    let start = std::time::Instant::now();
    let mut workers = Vec::new();
    let requests_per_worker = 10_000;
    for worker in 0..8 {
        let app = app.clone();
        let auth = Arc::clone(&auth);
        let payload = payload.clone();
        workers.push(tokio::spawn(async move {
            let mut latencies = Vec::with_capacity(requests_per_worker);
            for n in 0..requests_per_worker {
                let before = std::time::Instant::now();
                let req = Request::builder().uri("/userinfo")
                    .header(header::AUTHORIZATION, auth[(worker * requests_per_worker + n) % auth.len()].clone())
                    .body(Body::empty()).unwrap();
                let response = send(&app, req).await;
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(to_bytes(response.into_body(), 1024).await.unwrap(), payload);
                latencies.push(before.elapsed().as_nanos());
            }
            latencies
        }));
    }
    let mut latencies = Vec::with_capacity(requests_per_worker * 8);
    for worker in workers {
        latencies.extend(worker.await.unwrap());
    }
    let elapsed = start.elapsed().as_secs_f64();
    latencies.sort_unstable();
    let p99 = latencies[(latencies.len() - 1) * 99 / 100] as f64 / 1000.0;
    println!("userinfo in-process: requests={} concurrency=8 throughput={:.0} req/s p99={:.2} us", latencies.len(), latencies.len() as f64 / elapsed, p99);
}
