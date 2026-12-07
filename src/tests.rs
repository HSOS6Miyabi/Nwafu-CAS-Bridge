use super::*;
use axum::{extract::Query, routing::get};
use tower::ServiceExt;
use url::Url;

const SECRET: &str = "a+b:secret";
const CLIENT: &str = "example-client";
const XML: &str = r#"<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas"><cas:authenticationSuccess><cas:user>123</cas:user><cas:attributes><cas:userName>测试用户</cas:userName><cas:email>student@example.org</cas:email></cas:attributes></cas:authenticationSuccess></cas:serviceResponse>"#;

fn config() -> Config {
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
    Config::from_value(value).unwrap()
}

async fn make_app_with_state() -> (Router, Arc<AppState>, tokio::task::JoinHandle<()>) {
    let mock = Router::new().route("/validate", get(|Query(q): Query<HashMap<String, String>>| async move {
        if q.get("service").map(String::as_str) != Some(config().service_url.as_str()) {
            return (StatusCode::BAD_REQUEST, "invalid service");
        }
        match q.get("ticket").map(String::as_str) {
            Some("ST-test") => (StatusCode::OK, XML),
            _ => (StatusCode::OK, r#"<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas"><cas:authenticationFailure code="INVALID_TICKET"/></cas:serviceResponse>"#),
        }
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, mock).await.unwrap(); });
    let state = Arc::new(AppState::new(config().with_test_upstream(format!("http://{address}/validate"))).unwrap());
    (router(Arc::clone(&state)), state, server)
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
    let mut pairs = vec![("grant_type", "authorization_code"), ("code", code), ("redirect_uri", callback)];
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
    assert_eq!(body(response).await["error"], "invalid_or_expired_codes");
    server.abort();
}

#[test]
fn form_and_basic_auth() {
    assert!(parse_params(b"a=1&%61=2", config().max_form_bytes).is_err());
    assert!(parse_params(b"a=1&a=", config().max_form_bytes).is_err());
    assert!(parse_params(&[0xff], config().max_form_bytes).is_err());
    let form = parse_params(b"client_id=example-client&client_secret=a%2Bb%3Asecret", config().max_form_bytes).unwrap();
    assert!(authenticate(&config(), &form, &HeaderMap::new()).is_ok());
    let mut headers = HeaderMap::new();
    headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic !!!"));
    assert!(authenticate(&config(), &form, &headers).is_err());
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
