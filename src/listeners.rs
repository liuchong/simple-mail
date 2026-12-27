use crate::{
    imap, pop3, sieve,
    smtp::{EnvelopeDsn, SmtpSession},
    Config, Stats, SMTP_MAX_MESSAGE_BYTES,
};
use anyhow::{Context, Result};
use redis::aio::MultiplexedConnection;
use regex::Regex;
use std::{net::SocketAddr, sync::Arc};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
};
use tracing::{debug, error, info};

#[derive(Clone, Copy, Debug)]
enum Protocol {
    Smtp,
    Lmtp,
    Submission,
    Submissions,
    Imap,
    Imaps,
    Pop3,
    Pop3s,
    ManageSieve,
}

pub(crate) struct Services {
    config: Config,
    redis: MultiplexedConnection,
    stats: Arc<Stats>,
    patterns: Arc<Vec<Regex>>,
}

impl Services {
    pub(crate) fn new(
        config: Config,
        redis: MultiplexedConnection,
        stats: Arc<Stats>,
        patterns: Arc<Vec<Regex>>,
    ) -> Self {
        Self {
            config,
            redis,
            stats,
            patterns,
        }
    }

    pub(crate) async fn listen(self) -> Result<JoinSet<()>> {
        use Protocol::*;
        let c = &self.config;
        let mut endpoints = vec![
            (Smtp, c.smtp_bind),
            (Lmtp, c.lmtp_bind),
            (Submission, c.submission_bind),
            (Imap, c.imap_bind),
            (Pop3, c.pop3_bind),
            (ManageSieve, c.managesieve_bind),
        ];
        if c.tls.is_some() {
            endpoints.extend([
                (Submissions, c.submission_tls_bind),
                (Imaps, c.imaps_bind),
                (Pop3s, c.pop3s_bind),
            ]);
        }
        let mut bound = Vec::with_capacity(endpoints.len());
        for (protocol, addr) in endpoints {
            let listener = TcpListener::bind(addr)
                .await
                .with_context(|| format!("bind {protocol:?} at {addr}"))?;
            info!(?protocol, addr = %listener.local_addr()?, "listening");
            bound.push((protocol, listener));
        }
        let shared = Arc::new(self);
        let mut tasks = JoinSet::new();
        for (protocol, listener) in bound {
            tasks.spawn(shared.clone().accept(protocol, listener));
        }
        Ok(tasks)
    }

    async fn accept(self: Arc<Self>, protocol: Protocol, listener: TcpListener) {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(error) => {
                    error!(?protocol,%error,"accept failed");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };
            let services = self.clone();
            tokio::spawn(async move {
                if let Err(error) = services.serve(protocol, peer, stream).await {
                    debug!(?protocol,%peer,%error,"session ended");
                }
            });
        }
    }

    async fn serve(&self, protocol: Protocol, peer: SocketAddr, stream: TcpStream) -> Result<()> {
        use Protocol::*;
        let config = self.config.clone();
        let redis = self.redis.clone();
        match protocol {
            Imap => imap::serve(config, redis, peer, stream).await,
            Imaps => imap::serve_implicit(config, redis, peer, stream).await,
            Pop3 => pop3::serve(config, redis, peer, stream).await,
            Pop3s => pop3::serve_implicit(config, redis, peer, stream).await,
            ManageSieve => sieve::serve(config, redis, peer, stream).await,
            Smtp | Lmtp | Submission | Submissions => {
                let session = SmtpSession {
                    peer,
                    config,
                    redis,
                    mail_from: None,
                    rcpt_to: Vec::new(),
                    greeted: false,
                    extended: false,
                    lmtp: matches!(protocol, Lmtp),
                    submission: matches!(protocol, Submission | Submissions),
                    authenticated: None,
                    smtp_utf8: false,
                    body_binary: false,
                    bdat_started: false,
                    chunks: Vec::new(),
                    dsn: EnvelopeDsn::default(),
                    message_limit: SMTP_MAX_MESSAGE_BYTES,
                    code_patterns: self.patterns.clone(),
                    stats: self.stats.clone(),
                };
                if matches!(protocol, Submissions) {
                    session.handle_implicit(stream).await
                } else {
                    session.handle(stream).await
                }
            }
        }
    }
}
