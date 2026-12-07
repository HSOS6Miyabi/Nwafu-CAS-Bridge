use crate::resources::{self, Resources};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use serde_json::{Map, Value};
use std::{env, error::Error, io::ErrorKind, net::SocketAddr, ops::Deref, path::PathBuf};
use url::Url;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    pub listen_addr: SocketAddr,
    pub service_url: String,
    pub login_url: String,
    pub validate_url: String,
    pub callbacks: Vec<String>,
    pub expected_client_id: String,
    #[serde(default)]
    expected_client_secret_sha256: String,
    pub flow_cookie: String,
    pub cookie_path: String,
    pub flow_ttl_seconds: u64,
    pub code_ttl_seconds: u64,
    pub token_ttl_seconds: u64,
    pub flow_store_capacity: usize,
    pub code_store_capacity: usize,
    pub token_store_capacity: usize,
    pub flow_store_max_bytes: usize,
    pub code_store_max_bytes: usize,
    pub token_store_max_bytes: usize,
    pub store_shards: usize,
    pub request_limit: usize,
    pub worker_threads: usize,
    pub blocking_threads: usize,
    pub blocking_thread_keep_alive_seconds: u64,
    pub pool_idle_timeout_seconds: u64,
    pub xml_blocking_threshold_bytes: usize,
    pub validation_limit: usize,
    pub connect_timeout_seconds: u64,
    pub upstream_timeout_seconds: u64,
    pub body_timeout_seconds: u64,
    pub pool_max_idle_per_host: usize,
    pub max_form_bytes: usize,
    pub max_state_bytes: usize,
    pub max_ticket_bytes: usize,
    pub max_xml_bytes: usize,
    pub max_xml_nodes: u32,
    pub max_profile_bytes: usize,
    #[serde(default)]
    pub require_pkce: bool,
    #[serde(default)]
    pub bind_service_to_flow: bool,
    pub connection_limit: usize,
    #[serde(default = "default_header_timeout")]
    pub header_timeout_seconds: u64,
    #[serde(default = "default_header_timeout")]
    pub write_timeout_seconds: u64,
    #[serde(default = "default_header_bytes")]
    pub max_header_bytes: usize,
    #[serde(default = "default_shutdown_timeout")]
    pub shutdown_timeout_seconds: u64,
    #[serde(default = "default_max_parameters")]
    pub max_parameters: usize,
    #[serde(default)]
    pub capture_cas_user: Option<String>,
    #[serde(default)]
    pub capture_directory: Option<PathBuf>,
}

fn default_header_timeout() -> u64 { 15 }
fn default_header_bytes() -> usize { 65_536 }
fn default_shutdown_timeout() -> u64 { 15 }
fn default_max_parameters() -> usize { 64 }

pub(crate) struct Config {
    settings: Settings,
    pub secret_digest: Option<[u8; 32]>,
    pub resources: Resources,
}

impl Deref for Config {
    type Target = Settings;

    fn deref(&self) -> &Settings {
        &self.settings
    }
}

const TEXT_FIELDS: &[&str] = &[
    "listen_addr", "service_url", "login_url", "validate_url", "expected_client_id",
    "expected_client_secret_sha256", "flow_cookie", "cookie_path", "capture_cas_user",
    "capture_directory",
];
const NUMBER_FIELDS: &[&str] = &[
    "flow_ttl_seconds", "code_ttl_seconds", "token_ttl_seconds",
    "flow_store_capacity",
    "code_store_capacity",
    "token_store_capacity",
    "flow_store_max_bytes",
    "code_store_max_bytes",
    "token_store_max_bytes",
    "store_shards",
    "request_limit",
    "worker_threads",
    "blocking_threads",
    "blocking_thread_keep_alive_seconds",
    "pool_idle_timeout_seconds",
    "xml_blocking_threshold_bytes",
    "validation_limit", "connect_timeout_seconds", "upstream_timeout_seconds",
    "body_timeout_seconds", "pool_max_idle_per_host",
    "max_form_bytes", "max_state_bytes", "max_ticket_bytes", "max_xml_bytes",
    "max_xml_nodes", "max_profile_bytes", "connection_limit", "header_timeout_seconds",
    "max_header_bytes", "shutdown_timeout_seconds", "max_parameters", "write_timeout_seconds",
];

fn environment_value(key: &str) -> Result<Option<String>, Box<dyn Error>> {
    let name = format!("CAS_BRIDGE_{}", key.to_ascii_uppercase());
    match env::var(&name) {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(_) => Err(format!("{name} must contain valid UTF-8").into()),
    }
}

fn apply_environment(values: &mut Map<String, Value>) -> Result<(), Box<dyn Error>> {
    for &key in TEXT_FIELDS {
        if let Some(value) = environment_value(key)? {
            values.insert(key.to_owned(), Value::String(value));
        }
    }
    for &key in NUMBER_FIELDS {
        if let Some(value) = environment_value(key)? {
            if value == "auto" && resources::supports_auto(key) {
                values.insert(key.to_owned(), Value::String(value));
            } else {
                let number: u64 = value.parse().map_err(|_| format!("CAS_BRIDGE_{} must be an unsigned integer{}", key.to_ascii_uppercase(),
                    if resources::supports_auto(key) { " or auto" } else { "" }))?;
                values.insert(key.to_owned(), Value::from(number));
            }
        }
    }
    for key in ["require_pkce", "bind_service_to_flow"] {
        if let Some(value) = environment_value(key)? {
            let flag: bool = value.parse().map_err(|_| format!("CAS_BRIDGE_{} must be true or false", key.to_ascii_uppercase()))?;
            values.insert(key.to_owned(), Value::Bool(flag));
        }
    }
    if let Some(value) = environment_value("callbacks")? {
        let callbacks: Vec<String> = serde_json::from_str(&value)
            .map_err(|_| "CAS_BRIDGE_CALLBACKS must be a JSON array of strings")?;
        values.insert("callbacks".to_owned(), serde_json::to_value(callbacks)?);
    }
    Ok(())
}

fn valid_url(field: &str, value: &str, reserved: &[&str]) -> Result<(), Box<dyn Error>> {
    let url = Url::parse(value).map_err(|_| format!("{field} must be an absolute HTTPS URL"))?;
    let valid_bytes = value.bytes().all(|b| b.is_ascii_graphic() && b != b'\\' && b != b'"' && b != b'<' && b != b'>');
    let valid_percent = value.as_bytes().iter().enumerate().all(|(i, b)| {
        *b != b'%' || value.as_bytes().get(i + 1..i + 3)
            .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
    });
    let valid_query = url.query().is_none_or(|query| {
        crate::parse_params(query.as_bytes(), 16 * 1024 * 1024, 4096).is_ok()
    });
    if url.scheme() != "https" || url.host_str().is_none() || !url.username().is_empty()
        || url.password().is_some() || url.fragment().is_some()
        || !value.starts_with("https://") || !valid_bytes || !valid_percent || !valid_query
        || http_authority_has_userinfo(value)
        || url.query_pairs().any(|(k, _)| reserved.contains(&k.as_ref()))
    {
        return Err(format!("{field} must be an absolute HTTPS URL without credentials, fragments or reserved query parameters").into());
    }
    Ok(())
}

fn http_authority_has_userinfo(value: &str) -> bool {
    value.strip_prefix("https://").and_then(|rest| rest.split(['/', '?', '#']).next())
        .is_some_and(|authority| authority.contains('@') || authority.is_empty())
}

fn bounded(name: &str, value: u64, max: u64) -> Result<(), Box<dyn Error>> {
    if value == 0 || value > max {
        return Err(format!("{name} must be between 1 and {max}").into());
    }
    Ok(())
}

impl Config {
    pub(crate) fn load() -> Result<Self, Box<dyn Error>> {
        let explicit = env::var_os("CAS_BRIDGE_CONFIG");
        let path = match &explicit {
            Some(path) => PathBuf::from(path),
            None => env::current_exe()?.with_file_name("config.json"),
        };
        let mut values: Map<String, Value> = match std::fs::read(&path) {
            Ok(data) => serde_json::from_slice(&data)?,
            Err(err) if explicit.is_none() && err.kind() == ErrorKind::NotFound => Map::new(),
            Err(err) => return Err(err.into()),
        };
        apply_environment(&mut values)?;
        if values.get("capture_directory").map_or(true, Value::is_null) {
            if let Some(dir) = env::var_os("STATE_DIRECTORY") {
                values.insert("capture_directory".to_owned(), serde_json::to_value(PathBuf::from(dir))?);
            }
        }
        Self::from_value(Value::Object(values))
    }

    pub(crate) fn from_value(value: Value) -> Result<Self, Box<dyn Error>> {
        let detected = Resources::detect();
        Self::with_resources(value, detected)
    }

    fn with_resources(value: Value, detected: Resources) -> Result<Self, Box<dyn Error>> {
        let mut values = value.as_object().ok_or("configuration must be a JSON object")?.clone();
        resources::resolve(&mut values, detected);
        let mut settings: Settings = serde_json::from_value(Value::Object(values))?;
        valid_url("service_url", &settings.service_url, &["ticket", "bridge_flow"])?;
        valid_url("login_url", &settings.login_url, &["service"])?;
        valid_url("validate_url", &settings.validate_url, &["service", "ticket"])?;
        if settings.callbacks.is_empty() || settings.callbacks.len() > 256 {
            return Err("callbacks must contain between 1 and 256 URLs".into());
        }
        let mut seen = std::collections::HashSet::new();
        for callback in &settings.callbacks {
            valid_url("callbacks", callback, &["code", "state", "error", "error_description"])?;
            if !seen.insert(callback.as_str()) {
                return Err("callbacks must not contain duplicate URLs".into());
            }
        }
        if settings.expected_client_id.is_empty() || settings.expected_client_id.len() > 4096 {
            return Err("expected_client_id must contain between 1 and 4096 bytes".into());
        }
        if settings.flow_cookie.is_empty() || settings.flow_cookie.len() > 128
            || !settings.flow_cookie.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_|~".contains(&b) || b == 0x60)
        {
            return Err("flow_cookie must be a valid HTTP cookie name".into());
        }
        if !settings.cookie_path.starts_with('/') || settings.cookie_path.len() > 1024
            || !settings.cookie_path.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b';')
        {
            return Err("cookie_path must be an absolute cookie path without control characters or semicolons".into());
        }
        let service = Url::parse(&settings.service_url)?;
        let service_query = service.query().unwrap_or_default();
        let service_params = crate::parse_params(service_query.as_bytes(), settings.max_form_bytes, settings.max_parameters)
            .map_err(|_| "service_url contains invalid or excessive query parameters")?;
        let generated_params = if settings.bind_service_to_flow { 2 } else { 1 };
        if service_params.len().saturating_add(generated_params) > settings.max_parameters {
            return Err("service_url query must leave room for the CAS ticket and flow parameter".into());
        }
        let path = service.path();
        let cookie = settings.cookie_path.as_str();
        if !(path == cookie || path.strip_prefix(cookie).is_some_and(|rest| cookie.ends_with('/') || rest.starts_with('/'))) {
            return Err("cookie_path must cover the CAS service callback path".into());
        }
        if settings.flow_cookie.starts_with("__Host-") && cookie != "/" {
            return Err("__Host- cookie names require cookie_path=/".into());
        }
        for (name, value) in [
            ("flow_ttl_seconds", settings.flow_ttl_seconds),
            ("code_ttl_seconds", settings.code_ttl_seconds),
            ("token_ttl_seconds", settings.token_ttl_seconds),
        ] {
            bounded(name, value, 604_800)?;
        }
        for (name, value) in [
            ("connect_timeout_seconds", settings.connect_timeout_seconds),
            ("upstream_timeout_seconds", settings.upstream_timeout_seconds),
            ("body_timeout_seconds", settings.body_timeout_seconds),
            ("blocking_thread_keep_alive_seconds", settings.blocking_thread_keep_alive_seconds),
            ("pool_idle_timeout_seconds", settings.pool_idle_timeout_seconds),
            ("header_timeout_seconds", settings.header_timeout_seconds),
            ("write_timeout_seconds", settings.write_timeout_seconds),
            ("shutdown_timeout_seconds", settings.shutdown_timeout_seconds),
        ] {
            bounded(name, value, 3600)?;
        }
        for (name, value, max) in [
            ("flow_store_capacity", settings.flow_store_capacity, 1_000_000),
            ("code_store_capacity", settings.code_store_capacity, 1_000_000),
            ("token_store_capacity", settings.token_store_capacity, 1_000_000),
            ("flow_store_max_bytes", settings.flow_store_max_bytes, 1_073_741_824),
            ("code_store_max_bytes", settings.code_store_max_bytes, 1_073_741_824),
            ("token_store_max_bytes", settings.token_store_max_bytes, 1_073_741_824),
            ("store_shards", settings.store_shards, 256),
            ("request_limit", settings.request_limit, 65_536),
            ("connection_limit", settings.connection_limit, 65_536),
            ("max_header_bytes", settings.max_header_bytes, 1_048_576),
            ("max_parameters", settings.max_parameters, 4096),
            ("worker_threads", settings.worker_threads, 256),
            ("blocking_threads", settings.blocking_threads, 256),
            ("xml_blocking_threshold_bytes", settings.xml_blocking_threshold_bytes, settings.max_xml_bytes),
            ("validation_limit", settings.validation_limit, 4096),
            ("max_form_bytes", settings.max_form_bytes, 16 * 1024 * 1024),
            ("max_state_bytes", settings.max_state_bytes, settings.max_form_bytes),
            ("max_ticket_bytes", settings.max_ticket_bytes, settings.max_form_bytes),
            ("max_xml_bytes", settings.max_xml_bytes, 64 * 1024 * 1024),
            ("max_xml_nodes", settings.max_xml_nodes as usize, 1_000_000),
            ("max_profile_bytes", settings.max_profile_bytes, settings.max_xml_bytes),
        ] {
            bounded(name, value as u64, max as u64)?;
        }
        if settings.max_header_bytes < 8192 {
            return Err("max_header_bytes must be at least 8192".into());
        }
        if settings.max_parameters < 6 {
            return Err("max_parameters must be at least 6".into());
        }
        if !settings.store_shards.is_power_of_two() {
            return Err("store_shards must be a power of two".into());
        }
        if settings.validation_limit > settings.request_limit {
            return Err("validation_limit must not exceed request_limit".into());
        }
        if let Some(available) = detected.pids_available {
            let workers = if settings.worker_threads == 1 { 0 } else { settings.worker_threads };
            if workers.saturating_add(settings.blocking_threads).saturating_add(1) > available {
                return Err("worker and blocking thread limits exceed available cgroup task slots; reserve one slot for health checks".into());
            }
        }
        let flow_overhead = 32 + if settings.bind_service_to_flow { 43 } else { 0 };
        if settings.max_state_bytes.saturating_add(flow_overhead) > settings.flow_store_max_bytes
            || settings.max_profile_bytes.saturating_add(32) > settings.code_store_max_bytes
            || settings.max_profile_bytes > settings.token_store_max_bytes
        {
            return Err("store byte budgets must accommodate one maximum-size record".into());
        }
        if settings.pool_max_idle_per_host > 4096 {
            return Err("pool_max_idle_per_host must not exceed 4096".into());
        }
        if settings.connect_timeout_seconds > settings.upstream_timeout_seconds {
            return Err("connect_timeout_seconds must not exceed upstream_timeout_seconds".into());
        }

        let digest = std::mem::take(&mut settings.expected_client_secret_sha256);
        let secret_digest = if digest.is_empty() {
            None
        } else {
            let mut bytes = [0u8; 32];
            hex::decode_to_slice(digest, &mut bytes)
                .map_err(|_| "expected_client_secret_sha256 must contain 64 hexadecimal characters")?;
            if bytes.as_slice() == Sha256::digest(b"").as_slice() {
                return Err("the OAuth client secret must not be empty".into());
            }
            Some(bytes)
        };
        settings.capture_cas_user = settings.capture_cas_user.filter(|s| !s.is_empty());
        settings.capture_directory = settings.capture_directory.filter(|p| !p.as_os_str().is_empty());
        if settings.capture_cas_user.is_some() && settings.capture_directory.is_none() {
            return Err("capture_directory is required when capture_cas_user is set".into());
        }
        Ok(Self { settings, secret_digest, resources: detected })
    }

    #[cfg(test)]
    pub(crate) fn with_test_upstream(mut self, url: String) -> Self {
        self.settings.validate_url = url;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> Value {
        serde_json::from_str(include_str!("../config.example.json")).unwrap()
    }

    #[test]
    fn valid_configuration() {
        let config = Config::from_value(example()).unwrap();
        assert_eq!(config.callbacks.len(), 2);
        assert_eq!(config.flow_ttl_seconds, 600);
        assert!(config.secret_digest.is_none());
    }

    #[test]
    fn automatic_configuration_on_small_host() {
        let config = Config::with_resources(example(), Resources { cpus: 1, memory_bytes: 64 * 1024 * 1024, pids_available: None }).unwrap();
        assert_eq!(config.worker_threads, 1);
        assert_eq!(config.validation_limit, 1);
        assert!(config.request_limit > 0);
        assert_eq!(config.token_store_max_bytes, 8 * 1024 * 1024);
    }

    #[test]
    fn task_limit_rejects_explicit_thread_overcommit() {
        let mut values = example();
        values["worker_threads"] = Value::from(4);
        values["blocking_threads"] = Value::from(4);
        assert!(Config::with_resources(values, Resources {
            cpus: 8, memory_bytes: 1024 * 1024 * 1024, pids_available: Some(4),
        }).is_err());
        assert!(Config::with_resources(example(), Resources {
            cpus: 8, memory_bytes: 1024 * 1024 * 1024, pids_available: Some(1),
        }).is_err());
    }

    #[test]
    fn rejects_invalid_settings() {
        for (key, value) in [
            ("service_url", Value::from("http://example.org")),
            ("service_url", Value::from("https://example.invalid/cas/callback?ticket=bad")),
            ("service_url", Value::from("https://example.invalid/cas/callback?bridge_flow=bad")),
            ("service_url", Value::from("https://example.invalid/cas/callback?x=%GG")),
            ("service_url", Value::from("https://example.invalid/cas/callback?x=%FF")),
            ("service_url", Value::from("https://example.invalid/cas/callback?x=1&%78=2")),
            ("login_url", Value::from("https://@example.invalid/login")),
            ("cookie_path", Value::from("/unrelated")),
            ("max_header_bytes", Value::from(4096)),
            ("connection_limit", Value::from(0)),
            ("expected_client_secret_sha256", Value::from(hex::encode(Sha256::digest(b"")))),
            ("callbacks", serde_json::json!(["https://example.org/?code=bad"])),
            ("flow_cookie", Value::from("bad;cookie")),
            ("cookie_path", Value::from("/bad;path")),
            ("flow_store_capacity", Value::from(0)),
            ("store_shards", Value::from(3)),
            ("request_limit", Value::from(0)),
            ("token_store_max_bytes", Value::from(1)),
            ("expected_client_secret_sha256", Value::from("not-a-digest")),
        ] {
            let mut config = example();
            config[key] = value;
            assert!(Config::from_value(config).is_err(), "{key}");
        }
    }
}
