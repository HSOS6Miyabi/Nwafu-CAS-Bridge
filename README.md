# Nwafu CAS Bridge

An asynchronous Rust CAS client exposing an OAuth 2.0 authorization-code bridge for Casdoor. The runtime image contains a statically linked executable and CA certificates. Deployment-specific URLs, credentials and resource settings are supplied at runtime.

## Docker Compose

Use the published Docker Hub image, `kenvix/cas-bridge:latest`, or pin a versioned tag. Supply the deployment-specific CAS service, login and validation URLs, exact OAuth callback allowlist, client ID, and SHA-256 digest of the client secret. Compute the digest from the secret without a trailing newline. An empty digest disables token exchange.

Keep private configuration in the shell environment or in an untracked `compose.local.yaml` override. The following commands use that override file:

```sh
chmod 600 compose.local.yaml
docker compose -f compose.yaml -f compose.local.yaml config --quiet
docker compose -f compose.yaml -f compose.local.yaml pull
docker compose -f compose.yaml -f compose.local.yaml up -d
docker compose -f compose.yaml -f compose.local.yaml ps
curl -fsS http://127.0.0.1:18084/health
```

Compose runs the static executable as a non-root user in a scratch image with a read-only root filesystem and a named diagnostic volume. The health check uses the executable directly. The default host port is exposed only on loopback; the reverse proxy terminates HTTPS.

Change `CAS_BRIDGE_PUBLISH_ADDRESS`, `CAS_BRIDGE_HOST_PORT` and `CAS_BRIDGE_CONTAINER_PORT` to customize networking. Set `CAS_BRIDGE_HEALTH_INTERVAL` to change the health check interval. Optional Compose `cpus` and `mem_limit` settings are recognized automatically at startup; neither is required. The startup log reports detected resources and effective concurrency and storage limits without displaying credentials or endpoint URLs.

## Native build and configuration

```sh
cargo test --all-targets
cargo build --release
cp config.example.json config.json
chmod 600 config.json
CAS_BRIDGE_CONFIG="$PWD/config.json" ./target/release/nwafu-cas-bridge
```

The executable reads `CAS_BRIDGE_CONFIG` if specified, otherwise it reads `config.json` next to the executable when present. All JSON fields can be overridden using `CAS_BRIDGE_<UPPERCASE_FIELD_NAME>`; the program can also be configured entirely using environment variables. `CAS_BRIDGE_CALLBACKS` is a JSON array of strings. Numeric values are unsigned integers; resource settings listed as automatic also accept the string `auto` or can be omitted in JSON. Configuration is loaded once at startup and validated before the server starts. All configured CAS and callback URLs must be absolute HTTPS URLs, without credentials, fragments or conflicting reserved query parameters.

### Resource configuration

Automatic sizing reads the process CPU affinity and Linux cgroup v1/v2 CPU quotas and memory limits, including accessible ancestor cgroups, and falls back to host resources when limits are absent. It runs once at startup. Restart the container after changing its limits.

| JSON field | Default | Purpose |
| --- | --- | --- |
| worker_threads | auto | Tokio workers; 1 uses the current-thread runtime |
| blocking_threads | auto | Maximum blocking workers |
| blocking_thread_keep_alive_seconds | 5 | Idle blocking worker lifetime |
| request_limit | auto | Concurrent request handlers, excluding health |
| validation_limit | auto | Concurrent upstream CAS validations |
| pool_max_idle_per_host | auto | Maximum idle HTTP connections per upstream |
| pool_idle_timeout_seconds | 30 | Idle pooled connection lifetime |
| store_shards | auto | Hash shards per credential store (power of two) |
| flow_store_capacity | auto | Concurrent browser sessions |
| code_store_capacity | auto | Outstanding authorization codes |
| token_store_capacity | auto | Outstanding access tokens |
| flow_store_max_bytes | auto | Browser session state payload budget |
| code_store_max_bytes | auto | Authorization code profile payload budget |
| token_store_max_bytes | auto | Access token profile payload budget |
| flow_ttl_seconds / code_ttl_seconds / token_ttl_seconds | 600 / 60 / 600 | Credential lifetimes |
| xml_blocking_threshold_bytes | 32768 | XML size at which parsing moves to the blocking pool |

The automatic policy bounds worker counts, estimates transient request and XML parsing costs, and sizes retained payload budgets to fractions of detected memory. Explicit numeric values override the corresponding automatic settings and must satisfy configuration validation. Payload budgets exclude metadata, socket buffers, allocator overhead and other processes; they are not a hard RSS guarantee. Use a suitable container memory limit to enforce a hard process-group budget.

## HTTP API

| Method | Local path | Purpose |
| --- | --- | --- |
| GET | /health | Service status and client configuration |
| GET | /authorize | Start the authorization-code flow |
| GET | /cas-callback | Validate a CAS service ticket |
| POST | /token | Exchange a single-use code for a bearer token |
| GET | /userinfo | Retrieve the authenticated user profile |

Configure the reverse proxy to forward the public CAS service URL to local `/cas-callback`. Forward public OAuth endpoints to the corresponding local paths. Preserve the query string and Authorization header. Set the cookie path to cover the public authorize and CAS callback paths. Cookies use Secure, HttpOnly and SameSite=Lax.

Token exchange accepts HTTP Basic authentication with form-encoded credentials or form body credentials. The user profile contains `id`, `username`, `displayName`, `email`, `affiliation` and `email_verified`.

## Performance and security

- Tokio and Axum serve concurrent requests using asynchronous I/O. One pooled reqwest HTTPS client validates upstream certificates using rustls; upstream redirects and proxies are disabled.
- Three independently sharded in-memory stores use random 256-bit identifiers and enforce entry and payload limits across shards. Authorization codes are consumed atomically. Expiration tasks sleep until the next deadline or a state change, and wait indefinitely when their stores are empty. Cleanup processes bounded batches; large empty hash tables release their retained capacity.
- Admission controls bound concurrent request bodies and CAS requests. A CAS concurrency rejection leaves the browser session valid for retry. Invalid bearer tokens return HTTP 401. XML has configurable size and node limits, disallows DTD and entity declarations, and is parsed off async worker threads when large.
- Login redirect headers and fixed cookie attributes are prepared at startup. User profiles are serialized once and reused as shared immutable bytes. JSON and redirect responses prohibit caching.
- All state is process-local. Restarting invalidates sessions, authorization codes and access tokens. Use one replica unless shared storage is implemented.
- Optional diagnostic capture: configure `capture_cas_user` and a private `capture_directory`. On Unix the first matching CAS response is written to `last-cas-response.xml` with mode 0600; existing files are never overwritten. The file can contain personal information. Keep capture disabled unless required.

## Tests and release

```sh
cargo test --all-targets
cargo test --release -- --ignored --nocapture
python3 scripts/measure.py  # with Compose running
```

The optimized in-process benchmark measures concurrent userinfo requests. The container benchmark reports uncompressed image size, local HTTP health throughput and latency, and idle process CPU usage, RSS and thread count. Measurements depend on the host and workload.

GitHub Actions tests the code and the scratch image under actual CPU and memory limits, records performance measurements, and publishes the verified Linux amd64 image to Docker Hub with versioned and latest tags. GitHub releases include the Linux x86-64 executable, configuration example, and SHA-256 checksum.
