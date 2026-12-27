use anyhow::{Context, Result};
use regex::Regex;
use std::{
    future::IntoFuture,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::net::TcpListener;
use tracing::{error, info};
const SMTP_MAX_MESSAGE_BYTES: u64 = 52_428_800;
const SMTP_MAX_COMMAND_BYTES: usize = 512;
const SMTP_MAX_DATA_LINE_BYTES: usize = 65_536;
const SMTP_MAX_RECIPIENTS: usize = 100;
#[derive(Default)]
struct Stats {
    sessions_accepted: AtomicU64,
    emails_received: AtomicU64,
    codes_extracted: AtomicU64,
    codes_missed: AtomicU64,
}

impl Stats {
    fn incr_sessions(&self) {
        self.sessions_accepted.fetch_add(1, Ordering::Relaxed);
    }
    fn incr_emails(&self) {
        self.emails_received.fetch_add(1, Ordering::Relaxed);
    }
    fn incr_codes(&self) {
        self.codes_extracted.fetch_add(1, Ordering::Relaxed);
    }
    fn incr_missed(&self) {
        self.codes_missed.fetch_add(1, Ordering::Relaxed);
    }
}

mod api;
mod auth;
mod delivery;
mod listeners;
mod protocols;
mod settings;
mod smtp;
mod storage;
#[cfg(test)]
mod tests;
mod web;

use api::{api_router, ApiState, ErrorResponse};
use auth::{is_domain_match, is_valid_bearer, password_accepted};
use delivery::{dkim, mdn, outbound, queue};
use protocols::{imap, jmap, pop3, sieve};
use settings::Config;
use smtp::PrefixedTcp;
use storage::{archive, mail_view, mailbox};
use web::inbox;
#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let config = Config::from_env()?;
    info!(
        domain = %config.domain,
        smtp_bind = %config.smtp_bind,
        api_bind = %config.api_bind,
        "Starting simple-mail-server"
    );
    match config.outbound_smarthost {
        Some(addr) => {
            let chosen = outbound::select_hop(Some(addr), || {
                anyhow::bail!("MX is not used with a smarthost")
            })?;
            info!(%chosen, "Outbound smarthost");
        }
        None => info!("Outbound delivery uses MX lookup"),
    }

    // Redis 连接
    let redis_client = redis::Client::open(config.redis_url.as_str())?;
    let redis_conn = redis_client.get_multiplexed_tokio_connection().await?;
    {
        let mut worker_redis = redis_conn.clone();
        let worker = queue::Pump {
            smarthost: config.outbound_smarthost,
            tls: config.outbound_tls.clone(),
            reporting_domain: config.domain.clone(),
        };
        tokio::spawn(async move {
            loop {
                if let Err(error) = queue::pump(&mut worker_redis, &worker).await {
                    error!(error = %error, "outbound queue");
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
    }

    // 验证码匹配模式
    let code_patterns = Arc::new(vec![
        Regex::new(r"\b\d{6}\b").unwrap(),           // 6 位
        Regex::new(r"\b\d{4}\b").unwrap(),           // 4 位
        Regex::new(r"(?i)code[:\s]+(\d+)").unwrap(), // "code: 123456"
        Regex::new(r"(?i)verification[:\s]+(\d+)").unwrap(),
    ]);

    let stats = Arc::new(Stats::default());
    let api = TcpListener::bind(config.api_bind).await?;
    let app = api_router(Arc::new(ApiState {
        config: config.clone(),
        redis: redis_conn.clone(),
        stats: stats.clone(),
    }));
    let mut sockets = listeners::Services::new(config, redis_conn, stats, code_patterns)
        .listen()
        .await?;
    info!(addr = %api.local_addr()?, "HTTP API listening");
    tokio::select! {
        result = axum::serve(api, app).into_future() => result.context("HTTP server stopped"),
        stopped = sockets.join_next() => {
            stopped.context("no active protocol listeners")??;
            anyhow::bail!("protocol listener stopped unexpectedly")
        }
    }
}
