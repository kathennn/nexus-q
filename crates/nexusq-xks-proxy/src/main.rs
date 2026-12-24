use std::{
    collections::HashSet,
    env,
    error::Error,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use axum::{
    extract::{ConnectInfo, State},
    http::{Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use nexusq_hsm::{Pkcs11AesKeyRef, Pkcs11Provider};
use nexusq_xks_proxy::{Pkcs11XksProvider, SigV4Credential, XksProxyConfig, router};
use serde::Deserialize;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileConfig {
    uri_path: String,
    access_key_id: String,
    secret_access_key: Zeroizing<String>,
    #[serde(default)]
    additional_credentials: Vec<FileCredential>,
    pkcs11_module: String,
    pkcs11_slot_index: usize,
    pkcs11_pin: Zeroizing<String>,
    ekm_vendor: String,
    ekm_model: String,
    keys: Vec<KeyMapping>,
    health_check_key_ref: Pkcs11AesKeyRef,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileCredential {
    access_key_id: String,
    secret_access_key: Zeroizing<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyMapping {
    external_key_id: String,
    key_ref: Pkcs11AesKeyRef,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .init();
    let config_path = env::var_os("NEXUSQ_XKS_CONFIG")
        .map(PathBuf::from)
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "NEXUSQ_XKS_CONFIG must point to a protected JSON configuration file",
            )
        })?;
    let raw = Zeroizing::new(std::fs::read_to_string(config_path)?);
    let mut file: FileConfig = serde_json::from_str(&raw)?;

    let trusted_tls_termination = env::var("NEXUSQ_XKS_TRUSTED_TLS_TERMINATION")
        .ok()
        .as_deref()
        == Some("1");
    let trusted_proxy_ips = parse_trusted_proxy_ips()?;
    let addr = bind_address(
        env::var("NEXUSQ_XKS_BIND").ok(),
        trusted_tls_termination,
        &trusted_proxy_ips,
    )?;

    let pin = std::mem::take(&mut *file.pkcs11_pin);
    let provider = Pkcs11Provider::connect(&file.pkcs11_module, file.pkcs11_slot_index, pin)?;
    let mappings = file
        .keys
        .into_iter()
        .map(|entry| (entry.external_key_id, entry.key_ref));
    let xks_provider = Arc::new(Pkcs11XksProvider::new(
        provider,
        mappings,
        file.health_check_key_ref,
        file.ekm_vendor,
        file.ekm_model,
    )?);
    let app = router(
        XksProxyConfig {
            uri_path: file.uri_path,
            access_key_id: file.access_key_id,
            secret_access_key: file.secret_access_key,
            additional_credentials: file
                .additional_credentials
                .into_iter()
                .map(|credential| SigV4Credential {
                    access_key_id: credential.access_key_id,
                    secret_access_key: credential.secret_access_key,
                })
                .collect(),
        },
        xks_provider.clone(),
    )?;

    let health_provider = xks_provider.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        interval.tick().await;
        loop {
            interval.tick().await;
            let provider = health_provider.clone();
            match tokio::task::spawn_blocking(move || provider.refresh_health()).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::warn!(%error, "XKS background health refresh failed"),
                Err(_) => tracing::warn!("XKS background health refresh task failed"),
            }
        }
    });

    let app = app.layer(middleware::from_fn_with_state(
        TrustedPeerGuard {
            enforce_allowlist: trusted_tls_termination && !addr.ip().is_loopback(),
            trusted_proxy_ips: Arc::new(trusted_proxy_ips),
        },
        trusted_peer_middleware,
    ));

    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "NEXUS-Q XKS proxy listening behind the configured TLS boundary");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

fn bind_address(
    value: Option<String>,
    trusted_tls_termination: bool,
    trusted_proxy_ips: &HashSet<IpAddr>,
) -> Result<SocketAddr, Box<dyn Error>> {
    let addr: SocketAddr = value.unwrap_or_else(|| "127.0.0.1:9443".into()).parse()?;
    if !addr.ip().is_loopback() && !trusted_tls_termination {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "non-loopback bind requires a trusted TLS terminator and NEXUSQ_XKS_TRUSTED_TLS_TERMINATION=1",
        ).into());
    }
    if trusted_tls_termination && !addr.ip().is_loopback() && trusted_proxy_ips.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "non-loopback trusted proxy mode requires NEXUSQ_XKS_TRUSTED_PROXY_IPS",
        )
        .into());
    }
    Ok(addr)
}

fn parse_trusted_proxy_ips() -> Result<HashSet<IpAddr>, Box<dyn Error>> {
    match env::var("NEXUSQ_XKS_TRUSTED_PROXY_IPS") {
        Ok(value) => parse_trusted_proxy_ips_value(&value),
        Err(env::VarError::NotPresent) => Ok(HashSet::new()),
        Err(env::VarError::NotUnicode(_)) => {
            Err(std::io::Error::other("NEXUSQ_XKS_TRUSTED_PROXY_IPS must be valid UTF-8").into())
        }
    }
}

fn parse_trusted_proxy_ips_value(value: &str) -> Result<HashSet<IpAddr>, Box<dyn Error>> {
    let mut ips = HashSet::new();
    for raw in value.split(',').map(str::trim).filter(|v| !v.is_empty()) {
        let ip = raw
            .parse::<IpAddr>()
            .map_err(|_| std::io::Error::other(format!("invalid trusted proxy IP: {raw}")))?;
        ips.insert(ip);
    }
    Ok(ips)
}

/// Peer allowlist for trusted TLS-termination mode, mirroring
/// `nexusq-server`: on a non-loopback bind only the configured proxy peers
/// may reach the plaintext listener, so other peers cannot bypass the
/// proxy that is supposed to terminate TLS.
#[derive(Clone)]
struct TrustedPeerGuard {
    enforce_allowlist: bool,
    trusted_proxy_ips: Arc<HashSet<IpAddr>>,
}

fn trusted_peer_allowed(
    enforce_allowlist: bool,
    peer: Option<IpAddr>,
    trusted_proxy_ips: &HashSet<IpAddr>,
) -> bool {
    if !enforce_allowlist {
        return true;
    }
    // Fail closed: in enforced mode a request without a verified peer
    // address must not be treated as coming from the trusted proxy.
    peer.is_some_and(|ip| trusted_proxy_ips.contains(&ip))
}

async fn trusted_peer_middleware(
    State(guard): State<TrustedPeerGuard>,
    request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip());
    if !trusted_peer_allowed(guard.enforce_allowlist, peer, &guard.trusted_proxy_ips) {
        return (StatusCode::FORBIDDEN, "untrusted peer").into_response();
    }
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::{FileConfig, bind_address, parse_trusted_proxy_ips_value, trusted_peer_allowed};
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[test]
    fn defaults_to_loopback_and_requires_trusted_tls_for_public_bind() {
        let empty = HashSet::new();
        assert_eq!(
            bind_address(None, false, &empty).unwrap(),
            "127.0.0.1:9443".parse::<SocketAddr>().unwrap()
        );
        assert!(bind_address(Some("0.0.0.0:9443".into()), false, &empty).is_err());
        // Trusted termination alone is not enough: the proxy peer
        // allowlist is required for a non-loopback bind.
        assert!(bind_address(Some("0.0.0.0:9443".into()), true, &empty).is_err());
        let trusted = parse_trusted_proxy_ips_value("192.0.2.10, 2001:db8::10").unwrap();
        assert_eq!(
            bind_address(Some("0.0.0.0:9443".into()), true, &trusted).unwrap(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9443)
        );
        assert!(bind_address(Some("not-an-address".into()), true, &trusted).is_err());
    }

    #[test]
    fn trusted_proxy_ip_parser_and_peer_decision_fail_closed() {
        assert!(parse_trusted_proxy_ips_value("").unwrap().is_empty());
        assert!(parse_trusted_proxy_ips_value("not-an-ip").is_err());
        let trusted = parse_trusted_proxy_ips_value("192.0.2.10").unwrap();
        let listed: IpAddr = "192.0.2.10".parse().unwrap();
        let unlisted: IpAddr = "198.51.100.10".parse().unwrap();
        assert!(trusted_peer_allowed(false, Some(unlisted), &trusted));
        assert!(trusted_peer_allowed(false, None, &trusted));
        assert!(trusted_peer_allowed(true, Some(listed), &trusted));
        assert!(!trusted_peer_allowed(true, Some(unlisted), &trusted));
        assert!(!trusted_peer_allowed(true, None, &trusted));
    }

    #[test]
    fn parses_proxy_config_and_defaults_additional_credentials() {
        let json = r#"{
            "uriPath":"/kms/xks/v1",
            "accessKeyId":"ABCDEFGHIJKLMNOPQRST",
            "secretAccessKey":"abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG",
            "pkcs11Module":"/usr/lib/softhsm/libsofthsm2.so",
            "pkcs11SlotIndex":0,
            "pkcs11Pin":"test-pin",
            "ekmVendor":"SoftHSM",
            "ekmModel":"SoftHSM2",
            "keys":[],
            "healthCheckKeyRef":{"id":[1,2,3],"label":"health","token_label":"token","token_serial":"serial"}
        }"#;
        let config: FileConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.uri_path, "/kms/xks/v1");
        assert!(config.additional_credentials.is_empty());
        assert_eq!(config.keys.len(), 0);
        assert_eq!(config.health_check_key_ref.token_serial(), "serial");
    }
}
