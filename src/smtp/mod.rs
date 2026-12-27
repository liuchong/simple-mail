use crate::{
    archive, dkim, is_domain_match, mail_view, outbound, password_accepted, queue, sieve, Config,
    Stats, SMTP_MAX_COMMAND_BYTES, SMTP_MAX_DATA_LINE_BYTES, SMTP_MAX_MESSAGE_BYTES,
};
use anyhow::{Context, Result};
use chrono::Utc;
use mailparse::parse_mail;
use regex::Regex;
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncBufRead, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    net::{
        tcp::{OwnedReadHalf, OwnedWriteHalf},
        TcpStream,
    },
};
use tracing::{debug, error, info, warn};
pub(crate) mod content;
use content::{extract_body, extract_code};
pub(crate) struct SmtpSession {
    pub(crate) peer: SocketAddr,
    pub(crate) mail_from: Option<String>,
    pub(crate) rcpt_to: Vec<String>,
    pub(crate) greeted: bool,
    pub(crate) extended: bool,
    pub(crate) lmtp: bool,
    pub(crate) submission: bool,
    pub(crate) authenticated: Option<String>,
    pub(crate) smtp_utf8: bool,
    pub(crate) body_binary: bool,
    pub(crate) bdat_started: bool,
    pub(crate) chunks: Vec<u8>,
    pub(crate) dsn: EnvelopeDsn,
    pub(crate) message_limit: u64,
    pub(crate) config: Config,
    pub(crate) redis: redis::aio::MultiplexedConnection,
    pub(crate) code_patterns: Arc<Vec<Regex>>,
    pub(crate) stats: Arc<Stats>,
}

#[derive(Clone, Default)]
pub(crate) struct EnvelopeDsn {
    pub(crate) envelope_id: Option<String>,
    pub(crate) ret: Option<String>,
    pub(crate) recipients: Vec<archive::RecipientDsn>,
    pub(crate) require_tls: bool,
}

enum Dialogue<R, W> {
    Done,
    StartTls(R, W),
}

pub(crate) struct PrefixedTcp {
    pub(crate) prefix: Vec<u8>,
    pub(crate) pos: usize,
    pub(crate) reader: OwnedReadHalf,
    pub(crate) writer: OwnedWriteHalf,
}

impl AsyncRead for PrefixedTcp {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let count = (this.prefix.len() - this.pos).min(buf.remaining());
            buf.put_slice(&this.prefix[this.pos..this.pos + count]);
            this.pos += count;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedTcp {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_shutdown(cx)
    }
}

impl SmtpSession {
    pub(crate) async fn handle(mut self, stream: TcpStream) -> Result<()> {
        self.stats.incr_sessions();
        let (reader, writer) = stream.into_split();
        let reader = BufReader::new(reader);
        match self.dialogue(reader, writer, false).await? {
            Dialogue::Done => Ok(()),
            Dialogue::StartTls(reader, writer) => self.accept_tls(reader, writer).await,
        }
    }

    pub(crate) async fn handle_implicit(mut self, stream: TcpStream) -> Result<()> {
        self.stats.incr_sessions();
        let Some(config) = self.config.tls.clone() else {
            return Ok(());
        };
        let tls = match tokio_rustls::TlsAcceptor::from(config).accept(stream).await {
            Ok(stream) => stream,
            Err(error) => {
                warn!(peer = %self.peer, error = %error, "implicit TLS handshake failed");
                return Ok(());
            }
        };
        let (reader, mut writer) = tokio::io::split(tls);
        self.reply(&mut writer, "220 2.0.0 simple-mail-server ESMTP\r\n")
            .await?;
        match self.dialogue(BufReader::new(reader), writer, true).await? {
            Dialogue::Done | Dialogue::StartTls(_, _) => Ok(()),
        }
    }

    async fn accept_tls(
        mut self,
        reader: BufReader<OwnedReadHalf>,
        writer: OwnedWriteHalf,
    ) -> Result<()> {
        let Some(config) = self.config.tls.clone() else {
            return Ok(());
        };
        let prefix = reader.buffer().to_vec();
        let raw = reader.into_inner();
        let stream = PrefixedTcp {
            prefix,
            pos: 0,
            reader: raw,
            writer,
        };
        let tls = match tokio_rustls::TlsAcceptor::from(config).accept(stream).await {
            Ok(stream) => stream,
            Err(error) => {
                warn!(peer = %self.peer, error = %error, "STARTTLS handshake failed");
                return Ok(());
            }
        };
        self.greeted = false;
        self.extended = false;
        self.authenticated = None;
        self.reset_session();
        let (tls_reader, tls_writer) = tokio::io::split(tls);
        match self
            .dialogue(BufReader::new(tls_reader), tls_writer, true)
            .await?
        {
            Dialogue::Done | Dialogue::StartTls(_, _) => Ok(()),
        }
    }

    async fn dialogue<R, W>(
        &mut self,
        mut reader: R,
        mut writer: W,
        encrypted: bool,
    ) -> Result<Dialogue<R, W>>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        if !encrypted {
            let greeting = if self.lmtp {
                "220 2.0.0 simple-mail-server LMTP\r\n"
            } else {
                "220 2.0.0 simple-mail-server ESMTP\r\n"
            };
            self.reply(&mut writer, greeting).await?;
        }

        loop {
            let command = read_command_line(&mut reader, self.config.smtp_command_timeout).await;
            let line = match command {
                CommandRead::Closed | CommandRead::TimedOut => return Ok(Dialogue::Done),
                CommandRead::TooLong => {
                    self.reply(&mut writer, "500 5.5.2 Command line too long\r\n")
                        .await?;
                    continue;
                }
                CommandRead::Line(line) => line,
            };
            let cmd = line.trim_end();
            if cmd.is_empty() {
                continue;
            }

            let (verb, args) = split_command(cmd);
            if verb.eq_ignore_ascii_case("AUTH") {
                debug!(peer = %self.peer, "SMTP command: AUTH");
            } else {
                debug!(peer = %self.peer, "SMTP command: {}", cmd);
            }

            match verb.as_str() {
                "EHLO" | "LHLO" => {
                    if self.lmtp != (verb == "LHLO") {
                        self.reply(&mut writer, "500 5.5.1 Command not recognized\r\n")
                            .await?;
                        continue;
                    }
                    self.greeted = true;
                    self.extended = true;
                    self.reset_session();
                    self.reply(&mut writer, "250-simple-mail-server\r\n")
                        .await?;
                    self.reply(&mut writer, "250-SIZE 52428800\r\n").await?;
                    self.reply(&mut writer, "250-ENHANCEDSTATUSCODES\r\n")
                        .await?;
                    self.reply(&mut writer, "250-8BITMIME\r\n").await?;
                    self.reply(&mut writer, "250-SMTPUTF8\r\n").await?;
                    self.reply(&mut writer, "250-PIPELINING\r\n").await?;
                    self.reply(&mut writer, "250-CHUNKING\r\n").await?;
                    self.reply(
                        &mut writer,
                        &format!(
                            "250-LIMITS MAILMAX={SMTP_MAX_MESSAGE_BYTES} RCPTMAX={}\r\n",
                            self.config.max_recipients
                        ),
                    )
                    .await?;
                    if self.config.tls.is_some() && !encrypted {
                        self.reply(&mut writer, "250-STARTTLS\r\n").await?;
                    }
                    if self.submission && encrypted && self.config.mailbox_password.is_some() {
                        self.reply(&mut writer, "250-AUTH PLAIN\r\n").await?;
                    }
                    self.reply(&mut writer, "250 2.0.0 OK\r\n").await?;
                }
                "STARTTLS" => {
                    if encrypted {
                        self.reply(&mut writer, "554 5.7.1 TLS already active\r\n")
                            .await?;
                        continue;
                    }
                    if self.config.tls.is_none() {
                        self.reply(&mut writer, "454 4.7.0 TLS not available\r\n")
                            .await?;
                        continue;
                    }
                    if !args.is_empty() {
                        self.reply(&mut writer, "501 5.5.4 Syntax error in parameters\r\n")
                            .await?;
                        continue;
                    }
                    self.reply(&mut writer, "220 2.0.0 Ready to start TLS\r\n")
                        .await?;
                    return Ok(Dialogue::StartTls(reader, writer));
                }
                "HELO" => {
                    if self.lmtp {
                        self.reply(&mut writer, "500 5.5.1 Command not recognized\r\n")
                            .await?;
                        continue;
                    }
                    self.greeted = true;
                    self.extended = false;
                    self.reset_session();
                    self.reply(&mut writer, "250 2.0.0 OK\r\n").await?;
                }
                "AUTH" => {
                    if !self.submission {
                        self.reply(&mut writer, "500 5.5.1 Command not recognized\r\n")
                            .await?;
                        continue;
                    }
                    if !encrypted {
                        self.reply(&mut writer, "530 5.7.0 Must issue STARTTLS first\r\n")
                            .await?;
                        continue;
                    }
                    if self.authenticated.is_some() {
                        self.reply(&mut writer, "503 5.5.1 Bad sequence of commands\r\n")
                            .await?;
                        continue;
                    }
                    let mut parts = args.splitn(2, ' ');
                    let mechanism = parts.next().unwrap_or("");
                    if !mechanism.eq_ignore_ascii_case("PLAIN") {
                        self.reply(
                            &mut writer,
                            "504 5.5.4 Unrecognized authentication type\r\n",
                        )
                        .await?;
                        continue;
                    }
                    let initial = parts.next().unwrap_or("").trim();
                    let encoded = if initial.is_empty() {
                        self.reply(&mut writer, "334 \r\n").await?;
                        match read_command_line(&mut reader, self.config.smtp_command_timeout).await
                        {
                            CommandRead::Line(line) => line.trim().to_string(),
                            _ => return Ok(Dialogue::Done),
                        }
                    } else {
                        initial.to_string()
                    };
                    if !self.accept_plain_auth(&encoded).await? {
                        self.reply(
                            &mut writer,
                            "535 5.7.8 Authentication credentials invalid\r\n",
                        )
                        .await?;
                        continue;
                    }
                    self.reply(&mut writer, "235 2.7.0 Authentication successful\r\n")
                        .await?;
                }
                "MAIL" => {
                    if !self.greeted {
                        self.reply(&mut writer, "503 5.5.1 Bad sequence of commands\r\n")
                            .await?;
                        continue;
                    }
                    if self.submission && self.authenticated.is_none() {
                        self.reply(&mut writer, "530 5.7.0 Authentication required\r\n")
                            .await?;
                        continue;
                    }
                    let Some(addr) = extract_angle_addr(args) else {
                        self.reply(&mut writer, "501 5.5.4 Syntax error in parameters\r\n")
                            .await?;
                        continue;
                    };
                    let params = match mail_params(args) {
                        Err(()) => {
                            self.reply(&mut writer, "501 5.5.4 Syntax error in parameters\r\n")
                                .await?;
                            continue;
                        }
                        Ok(params) => params,
                    };
                    if params.require_tls && !encrypted {
                        self.reply(&mut writer, "530 5.7.4 REQUIRETLS required\r\n")
                            .await?;
                        continue;
                    }
                    if params.deliver_by.is_some_and(|seconds| seconds < 0) {
                        self.reply(&mut writer, "550 5.4.7 Delivery time expired\r\n")
                            .await?;
                        continue;
                    }
                    if params.binary && !self.extended {
                        self.reply(&mut writer, "501 5.5.4 Syntax error in parameters\r\n")
                            .await?;
                        continue;
                    }
                    if !addr.is_ascii() && !params.utf8 {
                        self.reply(&mut writer, "553 5.6.7 SMTPUTF8 required\r\n")
                            .await?;
                        continue;
                    }
                    if self.submission
                        && !self
                            .authenticated
                            .as_deref()
                            .is_some_and(|user| user.eq_ignore_ascii_case(addr))
                    {
                        self.reply(
                            &mut writer,
                            "550 5.7.1 Sender does not match authenticated mailbox\r\n",
                        )
                        .await?;
                        continue;
                    }
                    if let Some(size) = params.size {
                        if size > SMTP_MAX_MESSAGE_BYTES {
                            self.reply(
                                &mut writer,
                                "552 5.3.4 Message size exceeds fixed maximum\r\n",
                            )
                            .await?;
                            continue;
                        }
                    }
                    self.mail_from = Some(addr.to_string());
                    self.rcpt_to.clear();
                    self.chunks.clear();
                    self.bdat_started = false;
                    self.message_limit = params.size.unwrap_or(SMTP_MAX_MESSAGE_BYTES);
                    self.smtp_utf8 = params.utf8;
                    self.body_binary = params.binary;
                    self.dsn = EnvelopeDsn {
                        envelope_id: params.envelope_id,
                        ret: params.ret,
                        recipients: Vec::new(),
                        require_tls: params.require_tls,
                    };
                    self.reply(&mut writer, "250 2.1.0 OK\r\n").await?;
                }
                "RCPT" => {
                    if self.mail_from.is_none() {
                        self.reply(&mut writer, "503 5.5.1 Bad sequence of commands\r\n")
                            .await?;
                        continue;
                    }
                    let recipient = match rcpt_params(args) {
                        Ok(params) => params,
                        Err(()) => {
                            self.reply(&mut writer, "501 5.5.4 Syntax error in parameters\r\n")
                                .await?;
                            continue;
                        }
                    };
                    if let Some(addr) = extract_angle_addr(args) {
                        let relay = self.submission && self.authenticated.is_some();
                        if self.is_our_domain(addr) || relay {
                            if !addr.is_ascii() && !self.smtp_utf8 {
                                self.reply(&mut writer, "553 5.6.7 SMTPUTF8 required\r\n")
                                    .await?;
                                continue;
                            }
                            if self.rcpt_to.len() >= self.config.max_recipients {
                                self.reply(&mut writer, "452 4.5.3 Too many recipients\r\n")
                                    .await?;
                                continue;
                            }
                            self.rcpt_to.push(addr.to_string());
                            self.dsn.recipients.push(archive::RecipientDsn {
                                recipient: addr.to_lowercase(),
                                notify: recipient.notify,
                                orcpt: recipient.orcpt,
                            });
                            self.reply(&mut writer, "250 2.1.5 OK\r\n").await?;
                            info!(peer = %self.peer, rcpt = addr, "Accepted RCPT TO");
                        } else {
                            warn!(peer = %self.peer, rcpt = addr, "Reject foreign domain");
                            self.reply(&mut writer, "550 5.7.1 Relay not permitted\r\n")
                                .await?;
                        }
                    } else {
                        self.reply(&mut writer, "501 5.5.4 Syntax error in parameters\r\n")
                            .await?;
                    }
                }
                "BDAT" => {
                    if !self.extended {
                        self.reply(&mut writer, "500 5.5.1 Command not recognized\r\n")
                            .await?;
                        continue;
                    }
                    let (size, last) = match bdat_args(args) {
                        Ok(parsed) => parsed,
                        Err(()) => {
                            self.reply(&mut writer, "501 5.5.4 Syntax error in parameters\r\n")
                                .await?;
                            continue;
                        }
                    };
                    if size > SMTP_MAX_MESSAGE_BYTES {
                        self.reply(&mut writer, "501 5.5.4 Syntax error in parameters\r\n")
                            .await?;
                        continue;
                    }
                    let mut chunk = vec![0u8; size as usize];
                    if reader.read_exact(&mut chunk).await.is_err() {
                        anyhow::bail!("Connection closed during BDAT");
                    }
                    if self.mail_from.is_none() || self.rcpt_to.is_empty() {
                        self.reply(&mut writer, "503 5.5.1 Bad sequence of commands\r\n")
                            .await?;
                        continue;
                    }
                    if self.chunks.len() as u64 + size > self.message_limit {
                        self.reply(
                            &mut writer,
                            "552 5.3.4 Message size exceeds fixed maximum\r\n",
                        )
                        .await?;
                        self.reset_session();
                        continue;
                    }
                    self.chunks.extend_from_slice(&chunk);
                    self.bdat_started = true;
                    if !last {
                        self.reply(&mut writer, "250 2.0.0 OK\r\n").await?;
                        continue;
                    }
                    let data = std::mem::take(&mut self.chunks);
                    let result = if self.submission {
                        self.deliver_submitted(&data).await
                    } else {
                        self.process_data(&data).await
                    };
                    self.finish_delivery(&mut writer, result).await?;
                    self.reset_session();
                }
                "DATA" => {
                    if self.rcpt_to.is_empty() || self.bdat_started || self.body_binary {
                        self.reply(&mut writer, "503 5.5.1 Bad sequence of commands\r\n")
                            .await?;
                        continue;
                    }
                    self.reply(&mut writer, "354 End data with <CR><LF>.<CR><LF>\r\n")
                        .await?;
                    match read_smtp_data(&mut reader, self.message_limit).await {
                        Ok(data) => {
                            let result = if self.submission {
                                self.deliver_submitted(&data).await
                            } else {
                                self.process_data(&data).await
                            };
                            self.finish_delivery(&mut writer, result).await?;
                        }
                        Err(DataReadFail::Closed) => {
                            anyhow::bail!("Connection closed during DATA");
                        }
                        Err(DataReadFail::LineTooLong | DataReadFail::TooLarge) => {
                            self.reply(
                                &mut writer,
                                "552 5.3.4 Message size exceeds fixed maximum\r\n",
                            )
                            .await?;
                        }
                    }
                    self.reset_session();
                }
                "RSET" => {
                    self.reset_session();
                    self.reply(&mut writer, "250 2.0.0 OK\r\n").await?;
                }
                "QUIT" => {
                    self.reply(&mut writer, "221 2.0.0 Bye\r\n").await?;
                    return Ok(Dialogue::Done);
                }
                "NOOP" => {
                    self.reply(&mut writer, "250 2.0.0 OK\r\n").await?;
                }
                "VRFY" => {
                    let mailbox = extract_angle_addr(args).unwrap_or(args);
                    if mailbox.is_empty() || !mailbox.contains('@') {
                        self.reply(&mut writer, "501 5.5.4 Syntax error in parameters\r\n")
                            .await?;
                    } else if self.is_our_domain(mailbox) {
                        self.reply(
                            &mut writer,
                            "252 2.1.5 Cannot VRFY user, but will accept message\r\n",
                        )
                        .await?;
                    } else {
                        self.reply(&mut writer, "551 5.1.1 User not local\r\n")
                            .await?;
                    }
                }
                "EXPN" => {
                    self.reply(&mut writer, "502 5.5.1 Command not implemented\r\n")
                        .await?;
                }
                "HELP" => {
                    self.reply(
                        &mut writer,
                        "214-EHLO HELO STARTTLS AUTH MAIL RCPT DATA BDAT\r\n\
                         214-RSET NOOP VRFY EXPN HELP QUIT\r\n\
                         214 2.0.0 End of HELP\r\n",
                    )
                    .await?;
                }
                _ => {
                    self.reply(&mut writer, "500 5.5.1 Command not recognized\r\n")
                        .await?;
                }
            }
        }
    }

    fn reset_session(&mut self) {
        self.mail_from = None;
        self.rcpt_to.clear();
        self.smtp_utf8 = false;
        self.body_binary = false;
        self.bdat_started = false;
        self.chunks.clear();
        self.dsn = EnvelopeDsn::default();
        self.message_limit = SMTP_MAX_MESSAGE_BYTES;
    }

    async fn reply<W>(&self, writer: &mut W, msg: &str) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        writer.write_all(msg.as_bytes()).await?;
        writer.flush().await?;
        Ok(())
    }

    fn is_our_domain(&self, addr: &str) -> bool {
        is_domain_match(addr, &self.config.domain)
    }

    async fn accept_plain_auth(&mut self, encoded: &str) -> Result<bool> {
        let Some(raw) = mail_view::base64_decode(encoded) else {
            return Ok(false);
        };
        let mut parts = raw.split(|byte| *byte == 0);
        let _authzid = parts.next();
        let (Some(username), Some(password)) = (parts.next(), parts.next()) else {
            return Ok(false);
        };
        if parts.next().is_some() {
            return Ok(false);
        }
        let Ok(username) = std::str::from_utf8(username) else {
            return Ok(false);
        };
        let mut conn = self.redis.clone();
        let accepted = password_accepted(
            &mut conn,
            &self.config.domain,
            self.config.mailbox_password.as_deref(),
            username,
            password,
        )
        .await?;
        if !accepted {
            return Ok(false);
        }
        self.authenticated = Some(username.to_ascii_lowercase());
        info!(user = %username, "submission authenticated");
        Ok(true)
    }

    async fn deliver_submitted(&self, data: &[u8]) -> Result<Vec<(String, bool)>> {
        let foreign: Vec<String> = archive::canonical_recipients(&self.rcpt_to)
            .into_iter()
            .filter(|recipient| !self.is_our_domain(recipient))
            .collect();
        let mut results = self.process_data(data).await?;
        if foreign.is_empty() {
            return Ok(results);
        }
        match self.relay_foreign(data, &foreign).await {
            Ok(()) => results.extend(foreign.into_iter().map(|recipient| (recipient, true))),
            Err(error) => {
                error!(error = %error, "submission relay failed");
                results.extend(foreign.into_iter().map(|recipient| (recipient, false)));
            }
        }
        Ok(results)
    }

    async fn relay_foreign(&self, data: &[u8], recipients: &[String]) -> Result<()> {
        let signed = match (&self.config.dkim_selector, &self.config.dkim_private_key) {
            (Some(selector), Some(key)) if !selector.is_empty() && !key.is_empty() => {
                let domain = self
                    .config
                    .dkim_domain
                    .as_deref()
                    .unwrap_or(&self.config.domain);
                dkim::sign(domain, selector, key, data)?
            }
            _ => data.to_vec(),
        };
        let mut groups: Vec<(String, Vec<String>)> = Vec::new();
        for recipient in recipients {
            let Some((_, domain)) = recipient.rsplit_once('@') else {
                continue;
            };
            let domain = domain.trim().to_ascii_lowercase();
            if let Some((_, group)) = groups.iter_mut().find(|(name, _)| name == &domain) {
                group.push(recipient.clone());
            } else {
                groups.push((domain, vec![recipient.clone()]));
            }
        }
        for (domain, group) in groups {
            let envelope = outbound::Envelope {
                mail_from: self.mail_from.clone().unwrap_or_default(),
                recipients: group.clone(),
            };
            match outbound::deliver_domain(
                self.config.outbound_smarthost,
                self.config.outbound_tls.clone(),
                &domain,
                &envelope,
                &signed,
            )
            .await
            {
                Ok(()) => {}
                Err(err) if outbound::is_temporary(&err) => {
                    let mut conn = self.redis.clone();
                    queue::enqueue(
                        &mut conn,
                        envelope.mail_from.as_str(),
                        &group,
                        &domain,
                        &signed,
                    )
                    .await?;
                }
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    fn delivery_refused(&self, recipient: &str) -> bool {
        self.config
            .delivery_failures
            .iter()
            .any(|item| item.eq_ignore_ascii_case(recipient))
    }

    async fn archived_recipients(
        &self,
        accepted: &[String],
        data: &[u8],
    ) -> (Vec<String>, std::collections::BTreeMap<String, Vec<String>>) {
        let mut conn = self.redis.clone();
        let mail_from = self.mail_from.as_deref().unwrap_or("");
        let mut inbox = Vec::new();
        let mut folders = std::collections::BTreeMap::new();
        for recipient in accepted {
            match sieve::filing(&mut conn, &self.config, recipient, mail_from, data).await {
                Ok(filing) => {
                    if filing.inbox {
                        inbox.push(recipient.clone());
                    }
                    if let Some(folder) = filing.folder {
                        folders
                            .entry(folder)
                            .or_insert_with(Vec::new)
                            .push(recipient.clone());
                    }
                }
                Err(_) => inbox.push(recipient.clone()),
            }
        }
        (inbox, folders)
    }

    pub(crate) async fn process_data(&self, data: &[u8]) -> Result<Vec<(String, bool)>> {
        let mut recipients = archive::canonical_recipients(&self.rcpt_to);
        if self.submission {
            recipients.retain(|recipient| self.is_our_domain(recipient));
        }
        let primary = recipients.first().cloned().unwrap_or_default();
        self.stats.incr_emails();

        let parsed = parse_mail(data).context("Failed to parse mail")?;
        let body = extract_body(&parsed);
        let code = extract_code(&body, &self.code_patterns);
        let accepted: Vec<String> = recipients
            .iter()
            .filter(|recipient| !self.delivery_refused(recipient))
            .cloned()
            .collect();
        let mut over_quota = Vec::new();
        if self.config.quota_max_bytes > 0 {
            let mut conn = self.redis.clone();
            for recipient in &accepted {
                if !archive::quota_fits(
                    &mut conn,
                    recipient,
                    data.len() as u64,
                    self.config.quota_max_bytes,
                    self.config.archive_max_messages as isize,
                )
                .await?
                {
                    over_quota.push(recipient.clone());
                }
            }
        }
        let accepted: Vec<String> = accepted
            .into_iter()
            .filter(|recipient| !over_quota.iter().any(|item| item == recipient))
            .collect();

        if accepted.first() == Some(&primary) {
            if let Some(ref code) = code {
                let start = code.len().saturating_sub(2);
                info!(
                    to = %primary,
                    code_last2 = &code[start..],
                    "Code extracted"
                );
                self.stats.incr_codes();
                self.store_code(&primary, code).await?;
            } else {
                info!(to = %primary, "No verification code in message");
                self.stats.incr_missed();
            }
            self.store_body(&primary, &body).await?;
            self.archive_email(&primary, data).await?;
        }

        let (archived, folders) = self.archived_recipients(&accepted, data).await;
        if !archived.is_empty() || !folders.is_empty() {
            let mut filed = archived.clone();
            if filed.is_empty() {
                for recipients in folders.values() {
                    filed.extend(recipients.clone());
                }
            }
            let document = mail_view::inspect_parsed(&parsed);
            let id = uuid::Uuid::new_v4().to_string();
            let received_at = Utc::now().to_rfc3339();
            let mut meta = archive::MessageMeta::from_document(
                id.clone(),
                received_at,
                data.len() as u64,
                self.mail_from.clone().unwrap_or_default(),
                filed.clone(),
                self.peer.to_string(),
                &document,
            );
            meta.envelope_id = self.dsn.envelope_id.clone();
            meta.ret = self.dsn.ret.clone();
            meta.recipient_dsn = self
                .dsn
                .recipients
                .iter()
                .filter(|item| {
                    filed
                        .iter()
                        .any(|recipient| recipient.eq_ignore_ascii_case(&item.recipient))
                })
                .cloned()
                .collect();
            meta.require_tls = self.dsn.require_tls;
            let mut conn = self.redis.clone();
            if !archived.is_empty() {
                archive::record_message(
                    &mut conn,
                    self.config.archive_ttl as i64,
                    self.config.archive_max_messages as isize,
                    &id,
                    data,
                    &meta,
                    &archived,
                )
                .await?;
            }
            for (folder, recipients) in &folders {
                archive::record_in_folder(
                    &mut conn,
                    self.config.archive_ttl as i64,
                    self.config.archive_max_messages as isize,
                    data,
                    &meta,
                    recipients,
                    folder,
                )
                .await?;
            }
            info!(
                id = %id,
                to = %primary,
                bytes = data.len(),
                recipients = filed.len(),
                "Message archived"
            );
        }

        Ok(recipients
            .into_iter()
            .map(|recipient| {
                let ok = !self.delivery_refused(&recipient)
                    && !over_quota.iter().any(|item| item == &recipient);
                (recipient, ok)
            })
            .collect())
    }

    async fn finish_delivery<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        result: Result<Vec<(String, bool)>>,
    ) -> Result<()> {
        let failed = match &result {
            Ok(results) => results
                .iter()
                .filter(|(_, ok)| !*ok)
                .map(|(recipient, _)| recipient.clone())
                .collect(),
            Err(_) => archive::canonical_recipients(&self.rcpt_to),
        };
        self.send_failure_reports(&failed).await;
        match result {
            Ok(results) if self.lmtp => {
                for (recipient, ok) in results {
                    let line = if ok {
                        format!("250 2.1.5 <{recipient}> OK\r\n")
                    } else {
                        format!("451 4.3.0 <{recipient}> Delivery failed\r\n")
                    };
                    self.reply(writer, &line).await?;
                }
            }
            Ok(results) if results.iter().all(|(_, ok)| *ok) => {
                self.reply(writer, "250 2.0.0 Message accepted\r\n").await?;
            }
            Ok(_) => {
                self.reply(writer, "451 4.3.0 Local error in processing\r\n")
                    .await?;
            }
            Err(e) => {
                error!(peer = %self.peer, error = %e, "Failed to process message");
                if self.lmtp {
                    for recipient in archive::canonical_recipients(&self.rcpt_to) {
                        self.reply(
                            writer,
                            &format!("451 4.3.0 <{recipient}> Delivery failed\r\n"),
                        )
                        .await?;
                    }
                } else {
                    self.reply(writer, "451 4.3.0 Local error in processing\r\n")
                        .await?;
                }
            }
        }
        Ok(())
    }

    async fn send_failure_reports(&self, failed: &[String]) {
        let reverse = self.mail_from.as_deref().unwrap_or("").trim();
        if reverse.is_empty() {
            return;
        }
        let mut recipients = Vec::new();
        for recipient in failed {
            let Some(dsn) = self
                .dsn
                .recipients
                .iter()
                .find(|item| item.recipient.eq_ignore_ascii_case(recipient))
            else {
                continue;
            };
            if !dsn
                .notify
                .iter()
                .any(|item| item.eq_ignore_ascii_case("FAILURE"))
            {
                continue;
            }
            recipients.push((recipient.clone(), dsn.orcpt.clone()));
        }
        if recipients.is_empty() {
            return;
        }
        let Some(hop) = self.failure_report_hop(reverse).await else {
            error!("failure report was not sent");
            return;
        };
        let raw = outbound::failure_report(&self.config.domain, reverse, &recipients);
        let envelope = outbound::Envelope {
            mail_from: String::new(),
            recipients: vec![reverse.to_string()],
        };
        if let Err(error) = outbound::submit(&hop, &envelope, &raw).await {
            error!(error = %error, "failure report was not accepted");
        }
    }

    async fn failure_report_hop(&self, reverse: &str) -> Option<outbound::Hop> {
        let domain = reverse
            .rsplit_once('@')
            .map(|(_, domain)| domain.to_string())
            .unwrap_or_else(|| self.config.domain.clone());
        let target = outbound::resolve_submit_host(self.config.outbound_smarthost, &domain)
            .await
            .ok()?;
        Some(outbound::Hop {
            addr: target.addr,
            name: target.host,
            tls: self.config.outbound_tls.clone(),
        })
    }

    async fn store_code(&self, email: &str, code: &str) -> Result<()> {
        let key = format!("simple:mail:code:{}", email.to_lowercase());
        let now = Utc::now().to_rfc3339();
        let mut conn = self.redis.clone();
        redis::pipe()
            .atomic()
            .hset(&key, "code", code)
            .hset(&key, "received_at", now)
            .expire(&key, self.config.code_ttl as i64)
            .query_async::<_, ()>(&mut conn)
            .await?;
        Ok(())
    }

    async fn archive_email(&self, email: &str, raw: &[u8]) -> Result<()> {
        let key = format!("simple:mail:raw:{}", email.to_lowercase());
        let now = Utc::now().to_rfc3339();
        let raw_str = String::from_utf8_lossy(raw);
        let mut conn = self.redis.clone();
        redis::pipe()
            .atomic()
            .hset(&key, "raw", raw_str.as_ref())
            .hset(&key, "received_at", now)
            .expire(&key, self.config.archive_ttl as i64)
            .query_async::<_, ()>(&mut conn)
            .await?;
        Ok(())
    }

    async fn store_body(&self, email: &str, body: &str) -> Result<()> {
        let key = format!("simple:mail:body:{}", email.to_lowercase());
        let now = Utc::now().to_rfc3339();
        let mut conn = self.redis.clone();
        redis::pipe()
            .atomic()
            .hset(&key, "body", body)
            .hset(&key, "received_at", now)
            .expire(&key, self.config.archive_ttl as i64)
            .query_async::<_, ()>(&mut conn)
            .await?;
        Ok(())
    }
}

enum CommandRead {
    Line(String),
    TooLong,
    Closed,
    TimedOut,
}

#[derive(Debug)]
pub(crate) enum DataReadFail {
    Closed,
    LineTooLong,
    TooLarge,
}

enum RawCommand {
    Bytes(Vec<u8>),
    TooLong,
    Closed,
}

async fn read_command_line<R>(reader: &mut R, timeout: Duration) -> CommandRead
where
    R: AsyncBufRead + Unpin,
{
    match tokio::time::timeout(timeout, read_command_bytes(reader)).await {
        Err(_) => CommandRead::TimedOut,
        Ok(RawCommand::Bytes(bytes)) => match String::from_utf8(bytes) {
            Ok(line) => CommandRead::Line(line),
            Err(_) => CommandRead::TooLong,
        },
        Ok(RawCommand::TooLong) => CommandRead::TooLong,
        Ok(RawCommand::Closed) => CommandRead::Closed,
    }
}

async fn read_command_bytes<R>(reader: &mut R) -> RawCommand
where
    R: AsyncBufRead + Unpin,
{
    let mut buf = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        let n = match reader.read(&mut byte).await {
            Ok(n) => n,
            Err(_) => return RawCommand::Closed,
        };
        if n == 0 {
            return RawCommand::Closed;
        }
        if byte[0] == b'\n' {
            buf.push(b'\n');
            return RawCommand::Bytes(buf);
        }
        if buf.len() >= SMTP_MAX_COMMAND_BYTES {
            loop {
                let n = match reader.read(&mut byte).await {
                    Ok(n) => n,
                    Err(_) => return RawCommand::Closed,
                };
                if n == 0 || byte[0] == b'\n' {
                    break;
                }
            }
            return RawCommand::TooLong;
        }
        buf.push(byte[0]);
    }
}

struct MailParams {
    size: Option<u64>,
    utf8: bool,
    binary: bool,
    envelope_id: Option<String>,
    ret: Option<String>,
    require_tls: bool,
    deliver_by: Option<i64>,
}

struct RcptParams {
    notify: Vec<String>,
    orcpt: Option<String>,
}

fn mail_params(args: &str) -> Result<MailParams, ()> {
    let mut size = None;
    let mut utf8 = false;
    let mut binary = false;
    let mut envelope_id = None;
    let mut ret = None;
    let mut require_tls = false;
    let mut deliver_by = None;
    for token in args.split_whitespace() {
        if token.to_ascii_uppercase().starts_with("FROM:") {
            continue;
        }
        if let Some((name, value)) = token.split_once('=') {
            if name.eq_ignore_ascii_case("BY") {
                deliver_by = Some(parse_deliver_by(value)?);
                continue;
            }
            if name.eq_ignore_ascii_case("MT-PRIORITY") {
                let priority: i8 = value.parse().map_err(|_| ())?;
                if !(-9..=9).contains(&priority) {
                    return Err(());
                }
                continue;
            }
            if name.eq_ignore_ascii_case("ENVID") {
                if !is_xtext(value) {
                    return Err(());
                }
                envelope_id = Some(value.to_string());
                continue;
            }
            if name.eq_ignore_ascii_case("RET") {
                if !value.eq_ignore_ascii_case("FULL") && !value.eq_ignore_ascii_case("HDRS") {
                    return Err(());
                }
                ret = Some(value.to_ascii_uppercase());
                continue;
            }
            if name.eq_ignore_ascii_case("SIZE") {
                size = Some(value.parse::<u64>().map_err(|_| ())?);
                continue;
            }
            if name.eq_ignore_ascii_case("BODY") {
                if value.eq_ignore_ascii_case("7BIT") || value.eq_ignore_ascii_case("8BITMIME") {
                    continue;
                }
                if value.eq_ignore_ascii_case("BINARYMIME") {
                    binary = true;
                    continue;
                }
                return Err(());
            }
            return Err(());
        }
        if token.eq_ignore_ascii_case("SMTPUTF8") {
            utf8 = true;
            continue;
        }
        if token.eq_ignore_ascii_case("REQUIRETLS") {
            require_tls = true;
            continue;
        }
        return Err(());
    }
    Ok(MailParams {
        size,
        utf8,
        binary,
        envelope_id,
        ret,
        require_tls,
        deliver_by,
    })
}

fn parse_deliver_by(value: &str) -> Result<i64, ()> {
    let mut parts = value.split(';');
    let number = parts.next().ok_or(())?;
    let digits = number.strip_prefix('-').unwrap_or(number);
    if digits.is_empty() || digits.len() > 9 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    let seconds = number.parse::<i64>().map_err(|_| ())?;
    let mut saw_mode = false;
    let mut saw_trace = false;
    for mode in parts {
        if mode == "T" {
            if saw_trace {
                return Err(());
            }
            saw_trace = true;
            continue;
        }
        if saw_mode || (mode != "R" && mode != "N") {
            return Err(());
        }
        saw_mode = true;
    }
    Ok(seconds)
}

fn rcpt_params(args: &str) -> Result<RcptParams, ()> {
    let mut notify = Vec::new();
    let mut orcpt = None;
    for token in args.split_whitespace() {
        if token.to_ascii_uppercase().starts_with("TO:") {
            continue;
        }
        let Some((name, value)) = token.split_once('=') else {
            return Err(());
        };
        if name.eq_ignore_ascii_case("NOTIFY") {
            notify = parse_notify(value)?;
            continue;
        }
        if name.eq_ignore_ascii_case("RRVS") {
            parse_rrvs(value)?;
            continue;
        }
        if name.eq_ignore_ascii_case("ORCPT") {
            let Some((kind, address)) = value.split_once(';') else {
                return Err(());
            };
            if kind.is_empty() || address.is_empty() || !is_xtext(kind) {
                return Err(());
            }
            orcpt = Some(value.to_string());
            continue;
        }
        return Err(());
    }
    Ok(RcptParams { notify, orcpt })
}

fn parse_rrvs(value: &str) -> Result<(), ()> {
    let mut parts = value.split(';');
    let stamp = parts.next().ok_or(())?;
    if chrono::DateTime::parse_from_rfc3339(stamp).is_err() {
        return Err(());
    }
    if let Some(mode) = parts.next() {
        if mode != "C" && mode != "R" {
            return Err(());
        }
    }
    if parts.next().is_some() {
        return Err(());
    }
    Ok(())
}

fn parse_notify(value: &str) -> Result<Vec<String>, ()> {
    if value.is_empty() {
        return Err(());
    }
    let parts: Vec<String> = value
        .split(',')
        .map(|part| part.to_ascii_uppercase())
        .collect();
    if parts.iter().any(|part| part.is_empty()) {
        return Err(());
    }
    if parts.iter().any(|part| part == "NEVER") && parts.len() != 1 {
        return Err(());
    }
    if parts
        .iter()
        .any(|part| part != "SUCCESS" && part != "FAILURE" && part != "DELAY" && part != "NEVER")
    {
        return Err(());
    }
    Ok(parts)
}

fn is_xtext(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'+' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return false;
            }
            index += 3;
            continue;
        }
        if (33..127).contains(&bytes[index]) && bytes[index] != b'=' {
            index += 1;
            continue;
        }
        return false;
    }
    true
}

fn bdat_args(args: &str) -> Result<(u64, bool), ()> {
    let mut parts = args.split_whitespace();
    let size = parts.next().ok_or(())?.parse::<u64>().map_err(|_| ())?;
    let last = match parts.next() {
        None => false,
        Some(word) if word.eq_ignore_ascii_case("LAST") => true,
        Some(_) => return Err(()),
    };
    if parts.next().is_some() {
        return Err(());
    }
    Ok((size, last))
}

pub(crate) async fn read_smtp_data<R>(
    reader: &mut R,
    max_bytes: u64,
) -> std::result::Result<Vec<u8>, DataReadFail>
where
    R: AsyncBufRead + Unpin,
{
    let mut data = Vec::new();
    let mut line = Vec::new();
    let mut failed = None;
    loop {
        line.clear();
        loop {
            let mut byte = [0u8; 1];
            let n = reader
                .read(&mut byte)
                .await
                .map_err(|_| DataReadFail::Closed)?;
            if n == 0 {
                return Err(DataReadFail::Closed);
            }
            if byte[0] == b'\n' {
                if line.len() + 1 > SMTP_MAX_DATA_LINE_BYTES {
                    failed = failed.or(Some(DataReadFail::LineTooLong));
                }
                line.push(b'\n');
                break;
            }
            if line.len() + 1 >= SMTP_MAX_DATA_LINE_BYTES {
                failed = failed.or(Some(DataReadFail::LineTooLong));
                continue;
            }
            line.push(byte[0]);
        }
        if line == b".\r\n" {
            break;
        }
        if failed.is_some() {
            continue;
        }
        let stored: &[u8] = if line.starts_with(b"..") {
            &line[1..]
        } else {
            &line
        };
        if data.len() as u64 + stored.len() as u64 > max_bytes {
            failed = Some(DataReadFail::TooLarge);
            continue;
        }
        data.extend_from_slice(stored);
    }
    match failed {
        Some(err) => Err(err),
        None => Ok(data),
    }
}

pub(crate) fn split_command(cmd: &str) -> (String, &str) {
    let cmd = cmd.trim();
    if let Some(pos) = cmd.find(' ') {
        (cmd[..pos].to_uppercase(), &cmd[pos + 1..])
    } else {
        (cmd.to_uppercase(), "")
    }
}

pub(crate) fn extract_angle_addr(s: &str) -> Option<&str> {
    let start = s.find('<')?;
    let end = s.find('>')?;
    if start < end {
        Some(&s[start + 1..end])
    } else {
        None
    }
}
