use crate::{outbound, SMTP_MAX_RECIPIENTS};
use anyhow::{Context, Result};
use std::{
    env,
    io::{self, Cursor},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
#[derive(Clone)]
pub(crate) struct Config {
    pub(crate) domain: String,
    pub(crate) redis_url: String,
    pub(crate) api_token: String,
    pub(crate) code_ttl: usize,
    pub(crate) archive_ttl: usize,
    pub(crate) archive_max_messages: usize,
    pub(crate) smtp_bind: SocketAddr,
    pub(crate) lmtp_bind: SocketAddr,
    pub(crate) submission_bind: SocketAddr,
    pub(crate) submission_tls_bind: SocketAddr,
    pub(crate) imap_bind: SocketAddr,
    pub(crate) imaps_bind: SocketAddr,
    pub(crate) pop3_bind: SocketAddr,
    pub(crate) pop3s_bind: SocketAddr,
    pub(crate) managesieve_bind: SocketAddr,
    pub(crate) api_bind: SocketAddr,
    pub(crate) smtp_command_timeout: Duration,
    pub(crate) max_recipients: usize,
    pub(crate) tls: Option<Arc<tokio_rustls::rustls::ServerConfig>>,
    pub(crate) delivery_failures: Vec<String>,
    pub(crate) outbound_smarthost: Option<SocketAddr>,
    pub(crate) outbound_tls: Option<Arc<tokio_rustls::rustls::ClientConfig>>,
    pub(crate) mailbox_password: Option<String>,
    pub(crate) dkim_selector: Option<String>,
    pub(crate) dkim_domain: Option<String>,
    pub(crate) dkim_private_key: Option<Vec<u8>>,
    pub(crate) quota_max_bytes: u64,
}

impl Config {
    pub(crate) fn from_env() -> Result<Self> {
        Ok(Config {
            domain: env::var("MAIL_DOMAIN").unwrap_or_else(|_| "mail.example.test".into()),
            redis_url: env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".into()),
            api_token: env::var("API_TOKEN")
                .ok()
                .filter(|value| !value.trim().is_empty())
                .context("API_TOKEN is required")?,
            code_ttl: env::var("CODE_TTL_SECONDS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(300),
            archive_ttl: env::var("ARCHIVE_TTL_SECONDS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(86400),
            archive_max_messages: env::var("ARCHIVE_MAX_MESSAGES")
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(50)
                .max(1),
            smtp_bind: env::var("SMTP_BIND")
                .unwrap_or_else(|_| "0.0.0.0:25".into())
                .parse()?,
            lmtp_bind: env::var("LMTP_BIND")
                .unwrap_or_else(|_| "127.0.0.1:8024".into())
                .parse()?,
            submission_bind: env::var("SUBMISSION_BIND")
                .unwrap_or_else(|_| "0.0.0.0:587".into())
                .parse()?,
            submission_tls_bind: env::var("SUBMISSION_TLS_BIND")
                .unwrap_or_else(|_| "0.0.0.0:465".into())
                .parse()?,
            imap_bind: env::var("IMAP_BIND")
                .unwrap_or_else(|_| "0.0.0.0:143".into())
                .parse()?,
            imaps_bind: env::var("IMAPS_BIND")
                .unwrap_or_else(|_| "0.0.0.0:993".into())
                .parse()?,
            pop3_bind: env::var("POP3_BIND")
                .unwrap_or_else(|_| "0.0.0.0:110".into())
                .parse()?,
            pop3s_bind: env::var("POP3S_BIND")
                .unwrap_or_else(|_| "0.0.0.0:995".into())
                .parse()?,
            managesieve_bind: env::var("MANAGESIEVE_BIND")
                .unwrap_or_else(|_| "0.0.0.0:4190".into())
                .parse()?,
            api_bind: env::var("API_BIND")
                .unwrap_or_else(|_| "127.0.0.1:8080".into())
                .parse()?,
            smtp_command_timeout: Duration::from_secs(
                env::var("SMTP_COMMAND_TIMEOUT_SECONDS")
                    .ok()
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(300),
            ),
            max_recipients: env::var("SMTP_MAX_RECIPIENTS")
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(SMTP_MAX_RECIPIENTS)
                .max(1),
            tls: match (env::var("TLS_CERT_FILE"), env::var("TLS_KEY_FILE")) {
                (Ok(cert), Ok(key)) => Some(load_tls_server(&cert, &key)?),
                (Err(_), Err(_)) => None,
                _ => anyhow::bail!("TLS_CERT_FILE and TLS_KEY_FILE must both be set"),
            },
            delivery_failures: Vec::new(),
            outbound_tls: match env::var("OUTBOUND_CA_FILE") {
                Ok(value) if !value.trim().is_empty() => {
                    Some(outbound::load_client_trust(value.trim())?)
                }
                _ => None,
            },
            outbound_smarthost: match env::var("OUTBOUND_SMARTHOST") {
                Ok(value) if !value.trim().is_empty() => {
                    Some(value.parse().context("OUTBOUND_SMARTHOST")?)
                }
                _ => None,
            },
            mailbox_password: match env::var("MAILBOX_PASSWORD") {
                Ok(value) if !value.is_empty() => Some(value),
                _ => None,
            },
            dkim_selector: match env::var("DKIM_SELECTOR") {
                Ok(value) if !value.trim().is_empty() => Some(value.trim().to_string()),
                _ => None,
            },
            dkim_domain: match env::var("DKIM_DOMAIN") {
                Ok(value) if !value.trim().is_empty() => Some(value.trim().to_string()),
                _ => None,
            },
            quota_max_bytes: env::var("QUOTA_MAX_BYTES")
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(0),
            dkim_private_key: match env::var("DKIM_PRIVATE_KEY_FILE") {
                Ok(value) if !value.trim().is_empty() => {
                    Some(std::fs::read(value.trim()).context("failed to read DKIM private key")?)
                }
                _ => None,
            },
        })
    }
}

pub(crate) fn load_tls_server(
    cert_path: &str,
    key_path: &str,
) -> Result<Arc<tokio_rustls::rustls::ServerConfig>> {
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    let cert_bytes = std::fs::read(cert_path).context("failed to read TLS certificate")?;
    let certs =
        rustls_pemfile::certs(&mut Cursor::new(cert_bytes)).collect::<io::Result<Vec<_>>>()?;
    if certs.is_empty() {
        anyhow::bail!("TLS certificate file has no certificates");
    }
    let key_bytes = std::fs::read(key_path).context("failed to read TLS key")?;
    let key = rustls_pemfile::private_key(&mut Cursor::new(key_bytes))
        .context("failed to parse TLS key")?
        .context("TLS key file has no private key")?;
    let config = tokio_rustls::rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("TLS certificate and key do not match")?;
    Ok(Arc::new(config))
}
