//! `nexusq-server` — authenticated HTTP service for NEXUS-Q.

mod tls;

use std::{
    env, fs,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    result::Result as StdResult,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, State},
    http::{Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use nexusq_core::{
    Metrics,
    crypto::sign::Signature,
    prelude::*,
    vault::{DestructionConfirmation, RevokeReason},
};
use serde::Serialize;
use tokio::sync::Mutex;
use tower::ServiceBuilder;
use zeroize::Zeroizing;

const DEFAULT_ADDR: &str = "127.0.0.1:8443";
const DEFAULT_RATE_LIMIT: u32 = 60;
const SESSION_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;
const MIN_SERVER_TOKEN_BYTES: usize = 32;
const MAX_SERVER_TOKEN_FILE_BYTES: u64 = 8192;

#[derive(Clone)]
struct AppState {
    vault: Arc<Mutex<ServerVault>>,
    auth: Arc<AuthConfig>,
    limiter: Arc<RateLimiter>,
    max_request_body_bytes: usize,
    metrics: Metrics,
    trusted_proxy_ips: Arc<std::collections::HashSet<IpAddr>>,
    enforce_trusted_peer_allowlist: bool,
    tls_info: tls::TlsInfo,
}

struct ServerVault {
    vault: Vault,
    session: Option<Session>,
    last_activity: Option<Instant>,
}

struct AuthConfig {
    bearer_token: String,
}

struct ServerConfig {
    vault_path: PathBuf,
    server_token: String,
    addr: SocketAddr,
    rate_limit: u32,
    max_request_body_bytes: usize,
    trusted_tls_termination: bool,
    trusted_proxy_ips: std::collections::HashSet<IpAddr>,
    tls_cert_file: Option<PathBuf>,
    tls_key_file: Option<PathBuf>,
    tls_pq_cert_file: Option<PathBuf>,
    tls_pq_key_file: Option<PathBuf>,
    tls_cert_mode: tls::CertificateMode,
}

impl ServerConfig {
    fn tls_enabled(&self) -> bool {
        self.tls_cert_file.is_some() && self.tls_key_file.is_some()
    }

    fn from_env() -> StdResult<Self, Box<dyn std::error::Error>> {
        let vault_path = env::var_os("NEXUSQ_VAULT_PATH")
            .map(PathBuf::from)
            .ok_or_else(|| std::io::Error::other("NEXUSQ_VAULT_PATH is required"))?;

        let server_token = load_server_token(
            env::var_os("NEXUSQ_SERVER_TOKEN"),
            env::var_os("NEXUSQ_SERVER_TOKEN_FILE").map(PathBuf::from),
        )?;

        let addr = env::var("NEXUSQ_SERVER_ADDR")
            .unwrap_or_else(|_| DEFAULT_ADDR.into())
            .parse::<SocketAddr>()
            .map_err(|_| {
                std::io::Error::other("NEXUSQ_SERVER_ADDR must be a valid socket address")
            })?;

        let rate_limit = parse_positive_u32("NEXUSQ_SERVER_RATE_LIMIT", DEFAULT_RATE_LIMIT)?;
        let max_request_body_bytes =
            parse_positive_usize("NEXUSQ_SERVER_MAX_BODY_BYTES", MAX_REQUEST_BODY_BYTES)?;
        let trusted_tls_termination = env::var("NEXUSQ_TRUSTED_TLS_TERMINATION")
            .map(|value| value == "1")
            .unwrap_or(false);
        let trusted_proxy_ips = parse_trusted_proxy_ips()?;

        let tls_cert_file = env::var_os("NEXUSQ_TLS_CERT_FILE").map(PathBuf::from);
        let tls_key_file = env::var_os("NEXUSQ_TLS_KEY_FILE").map(PathBuf::from);
        let tls_configured = tls_pair_configured(&tls_cert_file, &tls_key_file)?;
        let tls_pq_cert_file = env::var_os("NEXUSQ_TLS_PQ_CERT_FILE").map(PathBuf::from);
        let tls_pq_key_file = env::var_os("NEXUSQ_TLS_PQ_KEY_FILE").map(PathBuf::from);
        let pq_configured =
            tls_pair_configured(&tls_pq_cert_file, &tls_pq_key_file).map_err(|_| {
                std::io::Error::other(
                    "NEXUSQ_TLS_PQ_CERT_FILE and NEXUSQ_TLS_PQ_KEY_FILE must be set together",
                )
            })?;
        let tls_cert_mode = match env::var("NEXUSQ_TLS_CERT_MODE") {
            Ok(value) => tls::CertificateMode::parse(&value).ok_or_else(|| {
                std::io::Error::other(
                    "NEXUSQ_TLS_CERT_MODE must be classical, dual-prefer-pq or dual-pq-only",
                )
            })?,
            Err(_) if pq_configured => tls::CertificateMode::DualPreferPq,
            Err(_) => tls::CertificateMode::Classical,
        };
        if tls_cert_mode != tls::CertificateMode::Classical && !pq_configured {
            return Err(std::io::Error::other(
                "dual certificate mode requires NEXUSQ_TLS_PQ_CERT_FILE and NEXUSQ_TLS_PQ_KEY_FILE",
            )
            .into());
        }
        if pq_configured && !tls_configured {
            return Err(std::io::Error::other(
                "post-quantum TLS certificate requires the classical NEXUSQ_TLS_CERT_FILE pair",
            )
            .into());
        }
        check_bind_guard(
            addr,
            tls_configured,
            trusted_tls_termination,
            &trusted_proxy_ips,
        )?;

        Ok(Self {
            vault_path,
            server_token,
            addr,
            rate_limit,
            max_request_body_bytes,
            trusted_tls_termination,
            trusted_proxy_ips,
            tls_cert_file,
            tls_key_file,
            tls_pq_cert_file,
            tls_pq_key_file,
            tls_cert_mode,
        })
    }
}

/// Load the bearer token from exactly one source.
///
/// `NEXUSQ_SERVER_TOKEN_FILE` is the preferred deployment mechanism
/// (Docker/Kubernetes secrets, systemd credentials, ...): the token never
/// appears in the process environment. The legacy environment variable
/// remains supported, but setting both is ambiguous and refused.
fn load_server_token(
    token_env: Option<std::ffi::OsString>,
    token_file: Option<PathBuf>,
) -> StdResult<String, Box<dyn std::error::Error>> {
    let token = match (token_env, token_file) {
        (Some(_), Some(_)) => {
            return Err(std::io::Error::other(
                "set only one of NEXUSQ_SERVER_TOKEN and NEXUSQ_SERVER_TOKEN_FILE",
            )
            .into());
        }
        (Some(value), None) => value
            .into_string()
            .map_err(|_| std::io::Error::other("NEXUSQ_SERVER_TOKEN must be valid UTF-8"))?,
        (None, Some(path)) => read_secret_file(&path, "NEXUSQ_SERVER_TOKEN_FILE")?,
        (None, None) => {
            return Err(std::io::Error::other(
                "NEXUSQ_SERVER_TOKEN or NEXUSQ_SERVER_TOKEN_FILE is required; server refuses unauthenticated startup",
            )
            .into());
        }
    };
    validate_server_token(token)
}

fn validate_server_token(token: String) -> StdResult<String, Box<dyn std::error::Error>> {
    if token.len() < MIN_SERVER_TOKEN_BYTES {
        return Err(std::io::Error::other("server token must be at least 32 bytes").into());
    }
    if token
        .bytes()
        .any(|byte| byte == 0 || byte == b'\n' || byte == b'\r')
    {
        return Err(std::io::Error::other(
            "server token must not contain NUL or newline characters",
        )
        .into());
    }
    Ok(token)
}

/// Read a secret file without ever including its contents in errors/logs.
/// One trailing LF/CRLF is stripped so `printf %s "$token" > file` and
/// editor-created files behave the same. On Unix the file must be mode
/// 0400 or 0600, matching the TLS private-key rule.
fn read_secret_file(
    path: &std::path::Path,
    variable: &str,
) -> StdResult<String, Box<dyn std::error::Error>> {
    let metadata = fs::metadata(path)
        .map_err(|_| std::io::Error::other(format!("{variable} file cannot be read")))?;
    if !metadata.is_file() || metadata.len() > MAX_SERVER_TOKEN_FILE_BYTES {
        return Err(std::io::Error::other(format!(
            "{variable} must be a regular file of at most {MAX_SERVER_TOKEN_FILE_BYTES} bytes"
        ))
        .into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode != 0o400 && mode != 0o600 {
            return Err(std::io::Error::other(format!(
                "{variable} file must have mode 0400 or 0600"
            ))
            .into());
        }
    }
    let mut contents = Zeroizing::new(
        fs::read(path)
            .map_err(|_| std::io::Error::other(format!("{variable} file cannot be read")))?,
    );
    if contents.last() == Some(&b'\n') {
        contents.pop();
        if contents.last() == Some(&b'\r') {
            contents.pop();
        }
    }
    String::from_utf8(contents.to_vec()).map_err(|_| {
        std::io::Error::other(format!("{variable} file must contain valid UTF-8")).into()
    })
}

/// Validate the TLS certificate/key pair of environment variables.
/// Returns `Ok(true)` when both are set (TLS on), `Ok(false)` when
/// neither is set (TLS off), and `Err` when exactly one is set.
fn tls_pair_configured(
    cert: &Option<PathBuf>,
    key: &Option<PathBuf>,
) -> StdResult<bool, Box<dyn std::error::Error>> {
    match (cert, key) {
        (Some(_), Some(_)) => Ok(true),
        (None, None) => Ok(false),
        _ => Err(std::io::Error::other(
            "NEXUSQ_TLS_CERT_FILE and NEXUSQ_TLS_KEY_FILE must be set together",
        )
        .into()),
    }
}

/// The startup bind guard: a non-loopback bind needs either native TLS
/// termination in this server or a trusted TLS-terminating proxy.
fn check_bind_guard(
    addr: SocketAddr,
    tls_configured: bool,
    trusted_tls_termination: bool,
    trusted_proxy_ips: &std::collections::HashSet<IpAddr>,
) -> StdResult<(), Box<dyn std::error::Error>> {
    if !addr.ip().is_loopback() && !trusted_tls_termination && !tls_configured {
        return Err(std::io::Error::other(
            "non-loopback TCP requires TLS (NEXUSQ_TLS_CERT_FILE + NEXUSQ_TLS_KEY_FILE) or NEXUSQ_TRUSTED_TLS_TERMINATION=1; plaintext remote exposure is refused",
        )
        .into());
    }

    if trusted_tls_termination && !addr.ip().is_loopback() && trusted_proxy_ips.is_empty() {
        return Err(std::io::Error::other(
            "non-loopback trusted proxy mode requires NEXUSQ_TRUSTED_PROXY_IPS",
        )
        .into());
    }

    Ok(())
}

fn parse_positive_u32_value(value: &str) -> StdResult<u32, Box<dyn std::error::Error>> {
    let parsed = value
        .parse::<u32>()
        .map_err(|_| std::io::Error::other("value must be a positive integer"))?;
    if parsed == 0 {
        return Err(std::io::Error::other("value must be greater than zero").into());
    }
    Ok(parsed)
}

fn parse_positive_u32(name: &str, default: u32) -> StdResult<u32, Box<dyn std::error::Error>> {
    match env::var(name) {
        Ok(value) => parse_positive_u32_value(&value).map_err(|_| {
            std::io::Error::other(format!("{name} must be a positive integer")).into()
        }),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(env::VarError::NotUnicode(_)) => {
            Err(std::io::Error::other(format!("{name} must be valid UTF-8")).into())
        }
    }
}

fn parse_positive_usize_value(value: &str) -> StdResult<usize, Box<dyn std::error::Error>> {
    let parsed = value
        .parse::<usize>()
        .map_err(|_| std::io::Error::other("value must be a positive integer"))?;
    if parsed == 0 {
        return Err(std::io::Error::other("value must be greater than zero").into());
    }
    Ok(parsed)
}

fn parse_positive_usize(
    name: &str,
    default: usize,
) -> StdResult<usize, Box<dyn std::error::Error>> {
    match env::var(name) {
        Ok(value) => parse_positive_usize_value(&value).map_err(|_| {
            std::io::Error::other(format!("{name} must be a positive integer")).into()
        }),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(env::VarError::NotUnicode(_)) => {
            Err(std::io::Error::other(format!("{name} must be valid UTF-8")).into())
        }
    }
}

fn parse_trusted_proxy_ips()
-> StdResult<std::collections::HashSet<IpAddr>, Box<dyn std::error::Error>> {
    let mut ips = std::collections::HashSet::new();
    match env::var("NEXUSQ_TRUSTED_PROXY_IPS") {
        Ok(value) => {
            for raw in value.split(',').map(str::trim).filter(|v| !v.is_empty()) {
                let ip = raw.parse::<IpAddr>().map_err(|_| {
                    std::io::Error::other(format!("invalid trusted proxy IP: {raw}"))
                })?;
                ips.insert(ip);
            }
        }
        Err(env::VarError::NotPresent) => {}
        Err(env::VarError::NotUnicode(_)) => {
            return Err(
                std::io::Error::other("NEXUSQ_TRUSTED_PROXY_IPS must be valid UTF-8").into(),
            );
        }
    }
    Ok(ips)
}

struct RateLimiter {
    window: Duration,
    max_requests: u32,
    entries: std::sync::Mutex<std::collections::HashMap<String, (Instant, u32)>>,
}

#[derive(Serialize)]
struct StatusResponse {
    state: &'static str,
    path: String,
}

#[derive(Serialize)]
struct VersionResponse {
    version: &'static str,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    pqc_backend: &'static str,
    pqc_backend_experimental: bool,
    native_pqc_backend_available: bool,
    tls: tls::TlsInfo,
}

#[derive(Serialize)]
struct ReadinessResponse {
    status: &'static str,
    vault: &'static str,
}

#[derive(serde::Deserialize)]
struct UnlockRequest {
    password: Zeroizing<String>,
}

#[derive(serde::Deserialize)]
struct EncryptRequest {
    key_id: String,
    plaintext: Zeroizing<String>,
    metadata: Option<String>,
}

#[derive(serde::Deserialize)]
struct DecryptRequest {
    envelope: String,
}

#[derive(serde::Deserialize)]
struct SignRequest {
    identity_id: String,
    message: Zeroizing<String>,
}

#[derive(serde::Deserialize)]
struct VerifyRequest {
    identity_id: String,
    message: Zeroizing<String>,
    signature: String,
}

#[derive(serde::Deserialize)]
struct CreateKeyRequest {
    algorithm: String,
    purpose: String,
}

#[derive(serde::Deserialize)]
struct RevokeKeyRequest {
    reason: Option<String>,
}

#[derive(Serialize)]
struct KeyResponse {
    key_id: String,
    algorithm: String,
    purpose: String,
    status: String,
}

#[derive(Serialize)]
struct DataResponse {
    data: String,
}

#[derive(Serialize)]
struct AuditResponse {
    verified: bool,
    current_segment_events: Vec<nexusq_core::storage::AuditEvent>,
}

#[tokio::main]
async fn main() -> StdResult<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(env::var("RUST_LOG").unwrap_or_else(|_| "nexusq_server=info".into()))
        .init();

    let config = ServerConfig::from_env()?;
    // Fail fast on TLS problems before opening the vault.
    let tls = if config.tls_enabled() {
        let cert = config
            .tls_cert_file
            .as_ref()
            .expect("TLS enabled implies cert file");
        let key = config
            .tls_key_file
            .as_ref()
            .expect("TLS enabled implies key file");
        Some(match (&config.tls_pq_cert_file, &config.tls_pq_key_file) {
            (Some(pq_cert), Some(pq_key)) => {
                tls::load_dual_tls_config(cert, key, pq_cert, pq_key, config.tls_cert_mode)?
            }
            _ => tls::load_tls_config(cert, key)?,
        })
    } else {
        None
    };
    let tls_info = tls
        .as_ref()
        .map(|(_, info)| info.clone())
        .unwrap_or_else(tls::TlsInfo::disabled);
    let vault = Vault::open(&config.vault_path)?;

    let state = AppState {
        vault: Arc::new(Mutex::new(ServerVault {
            vault,
            session: None,
            last_activity: None,
        })),
        auth: Arc::new(AuthConfig {
            bearer_token: config.server_token,
        }),
        limiter: Arc::new(RateLimiter::new(config.rate_limit, Duration::from_secs(60))),
        max_request_body_bytes: config.max_request_body_bytes,
        metrics: Metrics::default(),
        trusted_proxy_ips: Arc::new(config.trusted_proxy_ips.clone()),
        enforce_trusted_peer_allowlist: config.trusted_tls_termination
            && !config.addr.ip().is_loopback(),
        tls_info: tls_info.clone(),
    };

    let app = build_app(state);

    tracing::info!(
        addr = %config.addr,
        rate_limit = config.rate_limit,
        max_request_body_bytes = config.max_request_body_bytes,
        trusted_tls_termination = config.trusted_tls_termination,
        tls_enabled = tls_info.enabled,
        "nexusq-server listening"
    );
    if let Some((_, info)) = &tls {
        tracing::info!(
            tls_version = info.version,
            tls_cert_sha256 = info.cert_sha256.as_deref().unwrap_or(""),
            "hybrid TLS 1.3 enabled (X25519MLKEM768 first)"
        );
    }
    if let Some((server_config, _)) = tls {
        let handle = axum_server::Handle::new();
        let shutdown_handle = handle.clone();
        tokio::spawn(async move {
            shutdown_signal().await;
            shutdown_handle.graceful_shutdown(Some(Duration::from_secs(30)));
        });
        axum_server::bind_rustls(
            config.addr,
            axum_server::tls_rustls::RustlsConfig::from_config(server_config),
        )
        .handle(handle)
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await?;
    } else {
        let listener = tokio::net::TcpListener::bind(config.addr).await?;
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    }
    Ok(())
}

fn build_app(state: AppState) -> Router {
    let public = Router::new()
        .route("/health", get(health))
        .route("/readyz", get(ready))
        .route("/metrics", get(metrics))
        .route("/v1/health", get(health))
        .route("/v1/ready", get(ready))
        .route("/v1/version", get(version));

    let protected = Router::new()
        .route("/v1/vault/unlock", post(unlock))
        .route("/v1/vault/lock", post(lock))
        .route("/v1/vault/status", get(status))
        .route("/v1/keys", get(list_keys).post(create_key))
        .route("/v1/keys/{key_id}/rotate", post(rotate_key))
        .route("/v1/keys/{key_id}/revoke", post(revoke_key))
        .route("/v1/keys/{key_id}/destroy", post(destroy_key))
        .route("/v1/encrypt", post(encrypt))
        .route("/v1/decrypt", post(decrypt))
        .route("/v1/sign", post(sign))
        .route("/v1/verify", post(verify))
        .route("/v1/audit", get(audit))
        .route("/v1/audit/verify", post(verify_audit))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            session_timeout_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    public
        .merge(protected)
        .layer(DefaultBodyLimit::max(state.max_request_body_bytes))
        .layer(ServiceBuilder::new().layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit_middleware,
        )))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            trusted_peer_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            observability_middleware,
        ))
        .with_state(state)
}

impl RateLimiter {
    fn new(max_requests: u32, window: Duration) -> Self {
        Self {
            window,
            max_requests,
            entries: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn allow(&self, client: &str) -> bool {
        let now = Instant::now();
        let mut entries = self.entries.lock().expect("rate limiter mutex poisoned");
        entries.retain(|_, entry| now.duration_since(entry.0) < self.window);
        if entries.len() >= 4096
            && !entries.contains_key(client)
            && let Some(oldest) = entries
                .iter()
                .min_by_key(|(_, entry)| entry.0)
                .map(|(key, _)| key.clone())
        {
            entries.remove(&oldest);
        }
        let entry = entries.entry(client.to_owned()).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 1);
            return true;
        }
        if entry.1 >= self.max_requests {
            return false;
        }
        entry.1 += 1;
        true
    }
}

async fn observability_middleware(
    State(state): State<AppState>,
    mut request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let request_id = state.metrics.request_id();
    let operation = operation_name(request.uri().path());
    request.extensions_mut().insert(request_id.clone());
    let started = Instant::now();
    tracing::info!(request_id = %request_id, operation, "request started");

    let mut response = next.run(request).await;
    let elapsed = started.elapsed();
    let success = response.status().is_success();
    state.metrics.record_request(elapsed, success);
    state.metrics.record_operation(operation, elapsed, success);
    response.headers_mut().insert(
        axum::http::header::HeaderName::from_static("x-request-id"),
        axum::http::HeaderValue::from_str(&request_id).expect("request id is valid ASCII"),
    );
    tracing::info!(
        request_id = %request_id,
        operation,
        status = response.status().as_u16(),
        duration_ms = elapsed.as_secs_f64() * 1000.0,
        "request finished"
    );
    response
}

fn operation_name(path: &str) -> &'static str {
    match path {
        "/health" | "/v1/health" => "health.check",
        "/readyz" | "/v1/ready" => "health.ready",
        "/metrics" => "observability.metrics",
        "/v1/version" => "server.version",
        "/v1/vault/unlock" => "vault.unlock",
        "/v1/vault/lock" => "vault.lock",
        "/v1/vault/status" => "vault.status",
        "/v1/keys" => "key.list_or_create",
        "/v1/encrypt" => "crypto.encrypt",
        "/v1/decrypt" => "crypto.decrypt",
        "/v1/sign" => "identity.sign",
        "/v1/verify" => "identity.verify",
        "/v1/audit" => "vault.audit",
        "/v1/audit/verify" => "vault.audit_verify",
        path if path.contains("/rotate") => "key.rotate",
        path if path.contains("/revoke") => "key.revoke",
        path if path.contains("/destroy") => "key.destroy",
        _ => "http.other",
    }
}

async fn rate_limit_middleware(
    State(state): State<AppState>,
    request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let client = client_identity(&request, &state.trusted_proxy_ips);
    if !state.limiter.allow(&client) {
        return (StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded").into_response();
    }
    next.run(request).await
}

/// In trusted TLS-termination mode on a non-loopback bind, only the
/// configured proxy peers may reach the plaintext listener. The allowlist
/// previously only decided whose `X-Forwarded-For` header was trusted; it
/// did not stop other peers from connecting directly, bypassing the proxy
/// that is supposed to terminate TLS.
fn trusted_peer_allowed(
    enforce_allowlist: bool,
    peer: Option<IpAddr>,
    trusted_proxy_ips: &std::collections::HashSet<IpAddr>,
) -> bool {
    if !enforce_allowlist {
        return true;
    }
    // Fail closed: in enforced mode a request without a verified peer
    // address must not be treated as coming from the trusted proxy.
    peer.is_some_and(|ip| trusted_proxy_ips.contains(&ip))
}

async fn trusted_peer_middleware(
    State(state): State<AppState>,
    request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip());
    if !trusted_peer_allowed(
        state.enforce_trusted_peer_allowlist,
        peer,
        &state.trusted_proxy_ips,
    ) {
        return (StatusCode::FORBIDDEN, "untrusted peer").into_response();
    }
    next.run(request).await
}

fn client_identity(
    request: &Request<axum::body::Body>,
    trusted_proxy_ips: &std::collections::HashSet<IpAddr>,
) -> String {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip());

    if let Some(peer_ip) = peer {
        if trusted_proxy_ips.contains(&peer_ip) {
            let forwarded: Vec<IpAddr> = request
                .headers()
                .get_all("x-forwarded-for")
                .iter()
                .filter_map(|value| value.to_str().ok())
                .flat_map(|value| value.split(','))
                .filter_map(|part| part.trim().parse::<IpAddr>().ok())
                .collect();
            // Walk from the right, skipping trusted proxy hops. The first
            // non-trusted address is the only XFF value used for security.
            if let Some(client) = forwarded
                .into_iter()
                .rev()
                .find(|ip| !trusted_proxy_ips.contains(ip))
            {
                return client.to_string();
            }
        }
        return peer_ip.to_string();
    }

    // Tests and non-network invocations have no ConnectInfo. Never trust XFF
    // without a verified proxy peer.
    "unknown".to_owned()
}

async fn auth_middleware(
    State(state): State<AppState>,
    request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let authorized = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|value| is_bearer_authorized(value, &state.auth.bearer_token))
        .unwrap_or(false);
    if !authorized {
        return (StatusCode::UNAUTHORIZED, "authentication required").into_response();
    }
    next.run(request).await
}

async fn session_timeout_middleware(
    State(state): State<AppState>,
    request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    {
        let mut server_vault = state.vault.lock().await;
        if let Some(last_activity) = server_vault.last_activity
            && last_activity.elapsed() >= SESSION_TIMEOUT
        {
            if let Some(session) = server_vault.session.take() {
                match session.lock() {
                    Ok(vault) => {
                        server_vault.vault = vault;
                        server_vault.last_activity = None;
                        tracing::info!("vault session expired due to inactivity");
                    }
                    Err(err) => {
                        server_vault.session = None;
                        server_vault.last_activity = None;
                        tracing::error!(error = %err, "failed to persist expired vault session");
                        return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
                            .into_response();
                    }
                }
            } else {
                server_vault.last_activity = None;
            }
        }
    }

    let authenticated = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|value| is_bearer_authorized(value, &state.auth.bearer_token))
        .unwrap_or(false);
    let response = next.run(request).await;

    let mut server_vault = state.vault.lock().await;
    if authenticated && response.status().is_success() && server_vault.session.is_some() {
        server_vault.last_activity = Some(Instant::now());
    }
    response
}

fn is_bearer_authorized(value: &str, expected: &str) -> bool {
    let Some(token) = value.strip_prefix("Bearer ") else {
        return false;
    };
    bool::from(subtle::ConstantTimeEq::ct_eq(
        token.as_bytes(),
        expected.as_bytes(),
    ))
}

async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    let provider = nexusq_core::backend_info();
    Json(HealthResponse {
        status: "ok",
        pqc_backend: provider.name,
        pqc_backend_experimental: provider.experimental,
        native_pqc_backend_available: provider.native_available,
        tls: state.tls_info.clone(),
    })
}

async fn ready(State(state): State<AppState>) -> (StatusCode, Json<ReadinessResponse>) {
    let vault = state.vault.lock().await;
    let ready = vault.vault.path().exists();
    let response = ReadinessResponse {
        status: if ready { "ready" } else { "not_ready" },
        vault: if ready { "open" } else { "unavailable" },
    };
    (
        if ready {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        Json(response),
    )
}

async fn metrics(State(state): State<AppState>) -> Response {
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        state.metrics.prometheus(),
    )
        .into_response()
}

async fn version() -> Json<VersionResponse> {
    Json(VersionResponse {
        version: env!("CARGO_PKG_VERSION"),
    })
}

async fn status(State(state): State<AppState>) -> Json<StatusResponse> {
    let vault = state.vault.lock().await;
    let state_name = if vault.session.is_some() {
        "unlocked"
    } else {
        "locked"
    };
    let path = vault.vault.path().display().to_string();
    Json(StatusResponse {
        state: state_name,
        path,
    })
}

async fn unlock(
    State(state): State<AppState>,
    Json(input): Json<UnlockRequest>,
) -> StdResult<StatusCode, ApiError> {
    let mut vault = state.vault.lock().await;
    if vault.session.is_some() {
        return Err(ApiError::Conflict);
    }
    let session = vault
        .vault
        .unlock(input.password.as_bytes())
        .map_err(|err| ApiError::Core(err.into()))?;
    vault.session = Some(session);
    vault.last_activity = Some(Instant::now());
    Ok(StatusCode::NO_CONTENT)
}

async fn lock(State(state): State<AppState>) -> StdResult<StatusCode, ApiError> {
    let mut vault = state.vault.lock().await;
    let Some(session) = vault.session.take() else {
        return Err(ApiError::Conflict);
    };
    vault.last_activity = None;
    match session.lock() {
        Ok(locked) => {
            vault.vault = locked;
            Ok(StatusCode::NO_CONTENT)
        }
        Err(err) => {
            vault.session = None;
            Err(ApiError::Core(err.into()))
        }
    }
}

async fn list_keys(State(state): State<AppState>) -> StdResult<Json<Vec<KeyResponse>>, ApiError> {
    let vault = state.vault.lock().await;
    let Some(session) = vault.session.as_ref() else {
        return Err(ApiError::Locked);
    };
    let keys = session
        .list_keys()
        .map_err(|err| ApiError::Core(err.into()))?
        .into_iter()
        .map(|key| KeyResponse {
            key_id: key.key_id.to_string(),
            algorithm: key.algorithm.as_str().to_string(),
            purpose: key.purpose.as_str().to_string(),
            status: key.status.to_string(),
        })
        .collect();
    Ok(Json(keys))
}

async fn create_key(
    State(state): State<AppState>,
    Json(input): Json<CreateKeyRequest>,
) -> StdResult<Json<KeyResponse>, ApiError> {
    let mut vault = state.vault.lock().await;
    let Some(session) = vault.session.as_mut() else {
        return Err(ApiError::Locked);
    };
    let algorithm = input
        .algorithm
        .parse()
        .map_err(|_| ApiError::BadRequest("invalid algorithm"))?;
    let purpose = input
        .purpose
        .parse()
        .map_err(|_| ApiError::BadRequest("invalid purpose"))?;
    let key_id = session
        .generate_key(algorithm, purpose)
        .map_err(|err| ApiError::Core(err.into()))?;
    let key = session
        .find_key(&key_id)
        .map_err(|err| ApiError::Core(err.into()))?
        .ok_or(ApiError::Internal)?;
    Ok(Json(KeyResponse {
        key_id: key.key_id.to_string(),
        algorithm: key.algorithm.as_str().to_string(),
        purpose: key.purpose.as_str().to_string(),
        status: key.status.to_string(),
    }))
}

async fn rotate_key(
    State(state): State<AppState>,
    axum::extract::Path(key_id): axum::extract::Path<String>,
) -> StdResult<Json<DataResponse>, ApiError> {
    let mut vault = state.vault.lock().await;
    let Some(session) = vault.session.as_mut() else {
        return Err(ApiError::Locked);
    };
    let key_id = key_id
        .parse()
        .map_err(|_| ApiError::BadRequest("invalid key_id"))?;
    let new_id = session
        .rotate_key(&key_id)
        .map_err(|err| ApiError::Core(err.into()))?;
    Ok(Json(DataResponse {
        data: new_id.to_string(),
    }))
}

async fn revoke_key(
    State(state): State<AppState>,
    axum::extract::Path(key_id): axum::extract::Path<String>,
    Json(input): Json<RevokeKeyRequest>,
) -> StdResult<StatusCode, ApiError> {
    let mut vault = state.vault.lock().await;
    let Some(session) = vault.session.as_mut() else {
        return Err(ApiError::Locked);
    };
    let key_id = key_id
        .parse()
        .map_err(|_| ApiError::BadRequest("invalid key_id"))?;
    let reason = match input.reason.as_deref() {
        Some("compromised") => RevokeReason::Compromised,
        Some("superseded") => RevokeReason::Superseded,
        Some("owner_left") => RevokeReason::OwnerLeft,
        Some(value) => RevokeReason::Other(value.to_owned()),
        None => RevokeReason::Other("api-request".to_owned()),
    };
    session
        .revoke_key(&key_id, reason)
        .map_err(|err| ApiError::Core(err.into()))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn destroy_key(
    State(state): State<AppState>,
    axum::extract::Path(key_id): axum::extract::Path<String>,
) -> StdResult<StatusCode, ApiError> {
    let mut vault = state.vault.lock().await;
    let Some(session) = vault.session.as_mut() else {
        return Err(ApiError::Locked);
    };
    let key_id = key_id
        .parse()
        .map_err(|_| ApiError::BadRequest("invalid key_id"))?;
    session
        .destroy_key(&key_id, DestructionConfirmation::Explicit)
        .map_err(|err| ApiError::Core(err.into()))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn encrypt(
    State(state): State<AppState>,
    Json(input): Json<EncryptRequest>,
) -> StdResult<Json<DataResponse>, ApiError> {
    let vault = state.vault.lock().await;
    let Some(session) = vault.session.as_ref() else {
        return Err(ApiError::Locked);
    };
    let key_id: KeyId = input
        .key_id
        .parse()
        .map_err(|_| ApiError::BadRequest("invalid key_id"))?;
    let plaintext = Zeroizing::new(input.plaintext.as_bytes().to_vec());
    let metadata = input.metadata.unwrap_or_default().into_bytes();
    let envelope = session
        .encrypt(&key_id, &plaintext, metadata)
        .map_err(|err| ApiError::Core(err.into()))?;
    Ok(Json(DataResponse {
        data: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, envelope),
    }))
}

async fn sign(
    State(state): State<AppState>,
    Json(input): Json<SignRequest>,
) -> StdResult<Json<DataResponse>, ApiError> {
    let vault = state.vault.lock().await;
    let Some(session) = vault.session.as_ref() else {
        return Err(ApiError::Locked);
    };
    let identity_id = input
        .identity_id
        .parse()
        .map_err(|_| ApiError::BadRequest("invalid identity_id"))?;
    let signature = session
        .identity_sign(&identity_id, input.message.as_bytes())
        .map_err(|err| ApiError::Core(err.into()))?;
    Ok(Json(DataResponse {
        data: base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            signature.to_bytes().as_slice(),
        ),
    }))
}

async fn verify(
    State(state): State<AppState>,
    Json(input): Json<VerifyRequest>,
) -> StdResult<StatusCode, ApiError> {
    let vault = state.vault.lock().await;
    let Some(session) = vault.session.as_ref() else {
        return Err(ApiError::Locked);
    };
    let identity_id = input
        .identity_id
        .parse()
        .map_err(|_| ApiError::BadRequest("invalid identity_id"))?;
    let signature_bytes =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, input.signature)
            .map_err(|_| ApiError::BadRequest("invalid signature encoding"))?;
    let signature = Signature::from_bytes(&signature_bytes)
        .map_err(|_| ApiError::BadRequest("invalid signature"))?;
    session
        .identity_verify(&identity_id, input.message.as_bytes(), &signature)
        .map_err(|err| ApiError::Core(err.into()))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn audit(State(state): State<AppState>) -> StdResult<Json<AuditResponse>, ApiError> {
    let vault = state.vault.lock().await;
    let Some(session) = vault.session.as_ref() else {
        return Err(ApiError::Locked);
    };
    let events = session
        .audit_events()
        .map_err(|err| ApiError::Core(err.into()))?
        .unwrap_or_default();
    let verified = session.verify_audit().is_ok();
    Ok(Json(AuditResponse {
        verified,
        current_segment_events: events,
    }))
}

async fn verify_audit(State(state): State<AppState>) -> StdResult<StatusCode, ApiError> {
    let vault = state.vault.lock().await;
    let Some(session) = vault.session.as_ref() else {
        return Err(ApiError::Locked);
    };
    session
        .verify_audit()
        .map_err(|err| ApiError::Core(err.into()))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn decrypt(
    State(state): State<AppState>,
    Json(input): Json<DecryptRequest>,
) -> StdResult<Json<DataResponse>, ApiError> {
    let vault = state.vault.lock().await;
    let Some(session) = vault.session.as_ref() else {
        return Err(ApiError::Locked);
    };
    let envelope =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, input.envelope)
            .map_err(|_| ApiError::BadRequest("invalid envelope encoding"))?;
    let plaintext = session
        .decrypt(&envelope)
        .map_err(|err| ApiError::Core(err.into()))?;
    Ok(Json(DataResponse {
        data: base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            plaintext.as_slice(),
        ),
    }))
}

#[derive(Debug)]
enum ApiError {
    Core(nexusq_core::Error),
    Locked,
    Conflict,
    BadRequest(&'static str),
    Internal,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::Core(err) => {
                tracing::warn!(error = %err, "NEXUS-Q operation failed");
                (StatusCode::BAD_REQUEST, "operation failed")
            }
            Self::Locked => (StatusCode::LOCKED, "vault is locked"),
            Self::Conflict => (StatusCode::CONFLICT, "invalid vault state"),
            Self::BadRequest(message) => (StatusCode::BAD_REQUEST, message),
            Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal server error"),
        };
        (status, message).into_response()
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(signal) => signal,
                Err(error) => {
                    tracing::warn!(%error, "failed to install SIGTERM handler; waiting for SIGINT");
                    let _ = tokio::signal::ctrl_c().await;
                    tracing::info!("shutdown signal received");
                    return;
                }
            };

        tokio::select! {
            result = tokio::signal::ctrl_c() => {
                if let Err(error) = result {
                    tracing::warn!(%error, "failed to receive SIGINT");
                }
            }
            _ = terminate.recv() => {
                tracing::info!("SIGTERM received");
            }
        }
    }

    #[cfg(not(unix))]
    {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::warn!(%error, "failed to receive shutdown signal");
        }
    }

    tracing::info!("graceful shutdown initiated");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_token_sources_are_exclusive_and_required() {
        let token = "a".repeat(32);
        assert_eq!(
            load_server_token(Some(token.clone().into()), None).unwrap(),
            token
        );
        assert!(load_server_token(None, None).is_err());
        assert!(
            load_server_token(
                Some(token.into()),
                Some(PathBuf::from("/run/secrets/token"))
            )
            .is_err()
        );
        assert!(load_server_token(Some("too-short".into()), None).is_err());
        assert!(load_server_token(Some(format!("{}\n", "a".repeat(32)).into()), None).is_err());
    }

    #[test]
    fn server_token_file_strips_one_trailing_newline() {
        let dir = std::env::temp_dir().join(format!(
            "nexusq-server-token-file-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("token");
        std::fs::write(&path, format!("{}\r\n", "b".repeat(32))).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(
            load_server_token(None, Some(path.clone())).unwrap(),
            "b".repeat(32)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_server_token(None, Some(path)).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tls_pair_requires_both_files() {
        assert!(!tls_pair_configured(&None, &None).unwrap());
        let cert = Some(PathBuf::from("cert.pem"));
        let key = Some(PathBuf::from("key.pem"));
        assert!(tls_pair_configured(&cert, &key).unwrap());
        assert!(tls_pair_configured(&cert, &None).is_err());
        assert!(tls_pair_configured(&None, &key).is_err());
    }

    #[test]
    fn non_loopback_bind_accepts_native_tls() {
        let empty = std::collections::HashSet::new();
        let remote: SocketAddr = "192.0.2.1:8443".parse().unwrap();
        assert!(check_bind_guard(remote, true, false, &empty).is_ok());
        assert!(check_bind_guard(remote, false, false, &empty).is_err());
        let loopback: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        assert!(check_bind_guard(loopback, false, false, &empty).is_ok());
    }

    #[test]
    fn positive_integer_parsers_have_safe_defaults_and_reject_invalid_values() {
        assert_eq!(parse_positive_u32("NEXUSQ_TEST_MISSING", 60).unwrap(), 60);
        assert!(parse_positive_u32_value("0").is_err());
        assert!(parse_positive_u32_value("not-a-number").is_err());
        assert_eq!(parse_positive_u32_value("7").unwrap(), 7);

        assert_eq!(parse_positive_usize_value("1024").unwrap(), 1024);
        assert!(parse_positive_usize_value("0").is_err());
        assert!(parse_positive_usize_value("not-a-number").is_err());
    }

    #[test]
    fn server_token_minimum_is_explicit() {
        assert_eq!(MIN_SERVER_TOKEN_BYTES, 32);
    }

    #[test]
    fn bearer_auth_is_exact_and_constant_time() {
        assert!(is_bearer_authorized("Bearer abc123", "abc123"));
        assert!(!is_bearer_authorized("Bearer abc124", "abc123"));
        assert!(!is_bearer_authorized("Basic abc123", "abc123"));
        assert!(!is_bearer_authorized("Bearer ", "abc123"));
    }

    #[test]
    fn rate_limiter_enforces_window_limit() {
        let limiter = RateLimiter::new(2, Duration::from_secs(60));
        assert!(limiter.allow("client"));
        assert!(limiter.allow("client"));
        assert!(!limiter.allow("client"));
        assert!(limiter.allow("other-client"));
    }

    #[test]
    fn rate_limiter_evicts_oldest_client_at_capacity() {
        let limiter = RateLimiter::new(1, Duration::from_secs(60));
        for i in 0..4096 {
            assert!(limiter.allow(&format!("client-{i}")));
        }
        assert!(limiter.allow("new-client"));
    }

    #[test]
    fn unverified_peer_never_uses_forwarded_for() {
        let request = Request::builder()
            .header("x-forwarded-for", "198.51.100.10")
            .body(axum::body::Body::empty())
            .unwrap();
        let trusted = std::collections::HashSet::new();
        assert_eq!(client_identity(&request, &trusted), "unknown");
    }

    #[test]
    fn loopback_peer_does_not_trust_forwarded_for_without_explicit_proxy_trust() {
        let mut request = Request::builder()
            .header("x-forwarded-for", "198.51.100.10, 198.51.100.11")
            .body(axum::body::Body::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 8443))));
        let trusted = std::collections::HashSet::new();
        assert_eq!(client_identity(&request, &trusted), "127.0.0.1");
    }

    #[test]
    fn trusted_proxy_uses_rightmost_forwarded_address() {
        let mut request = Request::builder()
            .header("x-forwarded-for", "198.51.100.10, 127.0.0.1")
            .body(axum::body::Body::empty())
            .unwrap();
        let mut trusted = std::collections::HashSet::new();
        trusted.insert("127.0.0.1".parse::<IpAddr>().unwrap());
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 8443))));
        assert_eq!(client_identity(&request, &trusted), "198.51.100.10");
    }

    #[test]
    fn trusted_peer_allowlist_decision_fails_closed() {
        let mut trusted = std::collections::HashSet::new();
        trusted.insert("192.0.2.10".parse::<IpAddr>().unwrap());
        let listed: IpAddr = "192.0.2.10".parse().unwrap();
        let unlisted: IpAddr = "198.51.100.10".parse().unwrap();
        assert!(trusted_peer_allowed(false, Some(unlisted), &trusted));
        assert!(trusted_peer_allowed(false, None, &trusted));
        assert!(trusted_peer_allowed(true, Some(listed), &trusted));
        assert!(!trusted_peer_allowed(true, Some(unlisted), &trusted));
        assert!(!trusted_peer_allowed(true, None, &trusted));
    }

    #[tokio::test]
    async fn trusted_peer_middleware_rejects_unlisted_peer() {
        let dir = std::env::temp_dir().join(format!(
            "nexusq-server-trusted-peer-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("vault.nqx");
        Vault::create(&vault_path, b"test-password", Some("server-test".into())).unwrap();

        let mut state = test_state(vault_path);
        state.enforce_trusted_peer_allowlist = true;
        let mut trusted = std::collections::HashSet::new();
        trusted.insert("192.0.2.10".parse::<IpAddr>().unwrap());
        state.trusted_proxy_ips = Arc::new(trusted);
        let app = build_app(state);

        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let mut unlisted = Request::builder()
            .uri("/health")
            .body(Body::empty())
            .unwrap();
        unlisted
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([198, 51, 100, 10], 8443))));
        let response = app.clone().oneshot(unlisted).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let missing_peer = Request::builder()
            .uri("/health")
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(missing_peer).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let mut listed = Request::builder()
            .uri("/health")
            .body(Body::empty())
            .unwrap();
        listed
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 10], 8443))));
        let response = app.oneshot(listed).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn test_state(path: std::path::PathBuf) -> AppState {
        AppState {
            vault: Arc::new(Mutex::new(ServerVault {
                vault: Vault::open(path).unwrap(),
                session: None,
                last_activity: None,
            })),
            auth: Arc::new(AuthConfig {
                bearer_token: "test-token-with-at-least-32-bytes-long".to_owned(),
            }),
            limiter: Arc::new(RateLimiter::new(60, Duration::from_secs(60))),
            max_request_body_bytes: MAX_REQUEST_BODY_BYTES,
            metrics: Metrics::default(),
            trusted_proxy_ips: Arc::new(std::collections::HashSet::new()),
            enforce_trusted_peer_allowlist: false,
            tls_info: tls::TlsInfo::disabled(),
        }
    }

    #[tokio::test]
    async fn unauthorized_request_does_not_refresh_session_timeout() {
        let dir = std::env::temp_dir().join(format!(
            "nexusq-server-timeout-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("vault.nqx");
        Vault::create(&vault_path, b"test-password", Some("server-test".into())).unwrap();

        let unlocked = Vault::open(&vault_path)
            .unwrap()
            .unlock(b"test-password")
            .unwrap();
        let state = test_state(vault_path);
        {
            let mut server_vault = state.vault.lock().await;
            server_vault.session = Some(unlocked);
            server_vault.last_activity =
                Some(Instant::now() - SESSION_TIMEOUT + Duration::from_secs(30));
        }

        let app = build_app(state.clone());
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/v1/vault/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let server_vault = state.vault.lock().await;
        assert!(server_vault.session.is_some());
        assert!(server_vault.last_activity.unwrap().elapsed() > Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn observability_endpoints_expose_safe_metrics_and_request_id() {
        let dir = std::env::temp_dir().join(format!(
            "nexusq-server-observability-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("vault.nqx");
        Vault::create(&vault_path, b"test-password", Some("server-test".into())).unwrap();

        let app = build_app(test_state(vault_path));
        use axum::body::{Body, to_bytes};
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().contains_key("x-request-id"));
        let health_body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let health: serde_json::Value = serde_json::from_slice(&health_body).unwrap();
        assert_eq!(health["pqc_backend"], nexusq_core::backend_info().name);
        assert_eq!(
            health["pqc_backend_experimental"],
            nexusq_core::backend_info().experimental
        );
        assert_eq!(health["tls"]["enabled"], false);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "text/plain; version=0.0.4; charset=utf-8"
        );
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(text.contains("# TYPE nexusq_requests_total counter"));
        assert!(text.contains("nexusq_hardware_status 1"));
        assert!(!text.contains("test-password"));

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn expired_session_is_locked_before_protected_request() {
        let dir = std::env::temp_dir().join(format!(
            "nexusq-server-timeout-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("vault.nqx");
        Vault::create(&vault_path, b"test-password", Some("server-test".into())).unwrap();

        let state = test_state(vault_path.clone());
        {
            let mut server_vault = state.vault.lock().await;
            server_vault.session = Some(server_vault.vault.unlock(b"test-password").unwrap());
            server_vault.last_activity =
                Some(Instant::now() - SESSION_TIMEOUT - Duration::from_secs(1));
        }
        let app = build_app(state);
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/v1/vault/status")
                    .header(
                        "authorization",
                        "Bearer test-token-with-at-least-32-bytes-long",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn http_health_auth_and_unlock_smoke() {
        use axum::body::Body;
        use axum::http::{Method, Request};
        use tower::ServiceExt;

        let dir = std::env::temp_dir().join(format!("nexusq-server-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("vault.nqx");
        let vault =
            Vault::create(&vault_path, b"test-password", Some("server-test".into())).unwrap();
        drop(vault);

        let app = build_app(test_state(vault_path.clone()));

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v1/vault/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/vault/unlock")
                    .header(
                        "authorization",
                        "Bearer test-token-with-at-least-32-bytes-long",
                    )
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"password":"test-password"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v1/vault/status")
                    .header(
                        "authorization",
                        "Bearer test-token-with-at-least-32-bytes-long",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn http_create_key_accepts_new_parameter_sets() {
        use axum::body::{Body, to_bytes};
        use axum::http::{Method, Request};
        use tower::ServiceExt;
        let dir = std::env::temp_dir().join(format!(
            "nexusq-server-new-algorithms-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("vault.nqx");
        Vault::create(&vault_path, b"test-password", None).unwrap();
        let state = test_state(vault_path.clone());
        {
            let mut server_vault = state.vault.lock().await;
            server_vault.session = Some(server_vault.vault.unlock(b"test-password").unwrap());
            server_vault.last_activity = Some(Instant::now());
        }
        let app = build_app(state);
        for (algorithm, purpose) in [
            ("mlkem512", "key_agreement"),
            ("mldsa44", "sign"),
            ("mldsa87", "sign"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/v1/keys")
                        .header(
                            "authorization",
                            "Bearer test-token-with-at-least-32-bytes-long",
                        )
                        .header("content-type", "application/json")
                        .body(Body::from(format!(
                            r#"{{"algorithm":"{algorithm}","purpose":"{purpose}"}}"#
                        )))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{algorithm}");
            let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["algorithm"], algorithm);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- Hybrid TLS 1.3 integration tests (real sockets, issue #236) ---
    //
    // rustls 0.23 does not expose the negotiated key exchange group through
    // its public connection API, so these tests verify the negotiated group
    // by parsing the `key_share` extension (group 0x11ec =
    // X25519MLKEM768) out of the ServerHello captured on the wire. That is
    // the same ground truth the manual interop step checks with tshark.

    /// Generate a self-signed Ed25519 test certificate for `localhost` and
    /// write it to `dir` as `cert.pem` / `key.pem` (key with mode 0600).
    /// Returns the certificate PEM.
    fn write_tls_test_cert(dir: &std::path::Path) -> String {
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let cert_pem = cert.pem();
        let key_pem = key_pair.serialize_pem();
        std::fs::write(dir.join("cert.pem"), cert_pem.as_bytes()).unwrap();
        let mut key_file = std::fs::File::create(dir.join("key.pem")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.join("key.pem"), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        use std::io::Write;
        key_file.write_all(key_pem.as_bytes()).unwrap();
        cert_pem
    }

    /// Serve `app` over TLS on a loopback ephemeral port. Returns the
    /// bound address. The server runs on a spawned task until the test
    /// runtime shuts down.
    fn spawn_tls_test_server(app: Router, tls_config: Arc<rustls::ServerConfig>) -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum_server::from_tcp_rustls(
                listener,
                axum_server::tls_rustls::RustlsConfig::from_config(tls_config),
            )
            .unwrap()
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap();
        });
        addr
    }

    /// Build a rustls client config trusting `cert_pem`, offering the
    /// given key exchange groups and protocol versions.
    fn tls_test_client_config(
        cert_pem: &str,
        kx_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Arc<rustls::ClientConfig> {
        use rustls::pki_types::pem::PemObject;
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let provider = Arc::new(rustls::crypto::CryptoProvider {
            kx_groups,
            ..rustls::crypto::aws_lc_rs::default_provider()
        });
        Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(versions)
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    /// A `TcpStream` wrapper that records every byte read from the server,
    /// so the test can parse the ServerHello afterwards.
    struct CapturingStream {
        inner: tokio::net::TcpStream,
        captured: Arc<std::sync::Mutex<Vec<u8>>>,
    }

    impl tokio::io::AsyncRead for CapturingStream {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let filled_before = buf.filled().len();
            let result = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
            if let std::task::Poll::Ready(Ok(())) = &result {
                let new_bytes = &buf.filled()[filled_before..];
                self.captured.lock().unwrap().extend_from_slice(new_bytes);
            }
            result
        }
    }

    impl tokio::io::AsyncWrite for CapturingStream {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// The key exchange group selected by the server, parsed from the
    /// `key_share` extension of the captured ServerHello. `0x11ec` is
    /// X25519MLKEM768, `0x001d` is X25519.
    fn server_hello_key_share_group(bytes: &[u8]) -> Option<u16> {
        if bytes.len() < 5 || bytes[0] != 0x16 {
            return None; // not a TLS handshake record
        }
        let record_len = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
        let record = bytes.get(5..5 + record_len)?;
        if record.len() < 4 || record[0] != 0x02 {
            return None; // not a ServerHello
        }
        let hs_len =
            ((record[1] as usize) << 16) | ((record[2] as usize) << 8) | record[3] as usize;
        let body = record.get(4..4 + hs_len)?;
        let mut offset = 2 + 32; // version + random
        let session_id_len = *body.get(offset)? as usize;
        offset += 1 + session_id_len;
        offset += 2 + 1; // cipher suite + compression method
        let ext_len = u16::from_be_bytes([*body.get(offset)?, *body.get(offset + 1)?]) as usize;
        offset += 2;
        let ext_end = offset + ext_len;
        while offset + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([body[offset], body[offset + 1]]);
            let len = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
            let data = body.get(offset + 4..offset + 4 + len)?;
            if ext_type == 0x0033 && data.len() >= 2 {
                return Some(u16::from_be_bytes([data[0], data[1]]));
            }
            offset += 4 + len;
        }
        None
    }

    /// `GET /health` over TLS. Returns `(status, body, selected KX group)`.
    async fn tls_get(
        addr: SocketAddr,
        client_config: Arc<rustls::ClientConfig>,
    ) -> (u16, String, Option<u16>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
        let stream = CapturingStream {
            inner: tokio::net::TcpStream::connect(addr).await.unwrap(),
            captured: captured.clone(),
        };
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let connector = tokio_rustls::TlsConnector::from(client_config);
        let mut tls = connector.connect(server_name, stream).await.unwrap();
        tls.write_all(b"GET /health HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        tls.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let status: u16 = text
            .split_whitespace()
            .nth(1)
            .expect("HTTP status line")
            .parse()
            .unwrap();
        let group = server_hello_key_share_group(&captured.lock().unwrap());
        (status, text, group)
    }

    fn tls_test_state(dir: &std::path::Path, tls_info: tls::TlsInfo) -> AppState {
        let vault_path = dir.join("vault.nqx");
        Vault::create(&vault_path, b"test-password", Some("server-test".into())).unwrap();
        let mut state = test_state(vault_path);
        state.tls_info = tls_info;
        state
    }

    #[tokio::test]
    async fn tls_hybrid_handshake_negotiates_x25519mlkem768() {
        let dir = std::env::temp_dir().join(format!("nexusq-server-tls-it-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cert_pem = write_tls_test_cert(&dir);
        let (server_config, info) =
            tls::load_tls_config(&dir.join("cert.pem"), &dir.join("key.pem")).unwrap();
        let app = build_app(tls_test_state(&dir, info.clone()));
        let addr = spawn_tls_test_server(app, server_config);

        let client_config = tls_test_client_config(
            &cert_pem,
            tls::hybrid_kx_groups(),
            &[&rustls::version::TLS13],
        );
        let (status, body, group) = tls_get(addr, client_config).await;
        assert_eq!(status, 200);
        assert_eq!(group, Some(0x11ec), "expected X25519MLKEM768 (0x11ec)");
        let health_json = body.split("\r\n\r\n").nth(1).unwrap();
        let health: serde_json::Value = serde_json::from_str(health_json).unwrap();
        assert_eq!(health["status"], "ok");
        assert_eq!(health["tls"]["enabled"], true);
        assert_eq!(health["tls"]["version"], "tls1.3");
        assert_eq!(health["tls"]["kx_groups"][0], "X25519MLKEM768");
        assert_eq!(
            health["tls"]["cert_sha256"],
            info.cert_sha256.as_deref().unwrap()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tls_classical_only_client_still_connects() {
        let dir = std::env::temp_dir().join(format!(
            "nexusq-server-tls-classical-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cert_pem = write_tls_test_cert(&dir);
        let (server_config, info) =
            tls::load_tls_config(&dir.join("cert.pem"), &dir.join("key.pem")).unwrap();
        let app = build_app(tls_test_state(&dir, info));
        let addr = spawn_tls_test_server(app, server_config);

        let client_config = tls_test_client_config(
            &cert_pem,
            vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
            &[&rustls::version::TLS13],
        );
        let (status, _, group) = tls_get(addr, client_config).await;
        assert_eq!(status, 200);
        assert_eq!(group, Some(0x001d), "expected plain X25519 (0x001d)");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tls12_client_is_refused() {
        let dir = std::env::temp_dir().join(format!("nexusq-server-tls12-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cert_pem = write_tls_test_cert(&dir);
        let (server_config, info) =
            tls::load_tls_config(&dir.join("cert.pem"), &dir.join("key.pem")).unwrap();
        let app = build_app(tls_test_state(&dir, info));
        let addr = spawn_tls_test_server(app, server_config);

        let client_config = tls_test_client_config(
            &cert_pem,
            tls::hybrid_kx_groups(),
            &[&rustls::version::TLS12],
        );
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let connector = tokio_rustls::TlsConnector::from(client_config);
        assert!(
            connector.connect(server_name, stream).await.is_err(),
            "TLS 1.2-only client must fail the handshake"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn plaintext_to_tls_port_fails() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir =
            std::env::temp_dir().join(format!("nexusq-server-tls-plain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _cert_pem = write_tls_test_cert(&dir);
        let (server_config, info) =
            tls::load_tls_config(&dir.join("cert.pem"), &dir.join("key.pem")).unwrap();
        let app = build_app(tls_test_state(&dir, info));
        let addr = spawn_tls_test_server(app, server_config);

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /health HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw).await;
        let text = String::from_utf8_lossy(&raw);
        assert!(
            !text.starts_with("HTTP/"),
            "plaintext request must not get an HTTP response, got: {text}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
