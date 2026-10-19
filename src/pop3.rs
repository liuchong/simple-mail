use anyhow::{Context, Result};
use std::collections::HashSet;
use std::net::SocketAddr;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tracing::{info, warn};

use crate::archive::MessageMeta;
use crate::{mailbox, Config, PrefixedTcp};

struct Session {
    config: Config,
    redis: redis::aio::MultiplexedConnection,
    peer: SocketAddr,
    encrypted: bool,
    pending_user: Option<String>,
    user: Option<String>,
    deleted: HashSet<String>,
}

#[derive(PartialEq, Eq)]
enum NextKind {
    Done,
    StartTls,
}

pub async fn serve(
    config: Config,
    redis: redis::aio::MultiplexedConnection,
    peer: SocketAddr,
    stream: TcpStream,
) -> Result<()> {
    let mut session = Session::new(config, redis, peer, false);
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    if session.dialogue(&mut reader, &mut writer, true).await? == NextKind::StartTls {
        session.upgrade(reader, writer).await?;
    }
    Ok(())
}

pub async fn serve_implicit(
    config: Config,
    redis: redis::aio::MultiplexedConnection,
    peer: SocketAddr,
    stream: TcpStream,
) -> Result<()> {
    let Some(tls_config) = config.tls.clone() else {
        return Ok(());
    };
    let tls = match tokio_rustls::TlsAcceptor::from(tls_config)
        .accept(stream)
        .await
    {
        Ok(tls) => tls,
        Err(error) => {
            warn!(peer = %peer, error = %error, "implicit POP3 TLS handshake failed");
            return Ok(());
        }
    };
    let mut session = Session::new(config, redis, peer, true);
    let (reader, mut writer) = tokio::io::split(tls);
    let mut reader = BufReader::new(reader);
    session.dialogue(&mut reader, &mut writer, true).await?;
    Ok(())
}

impl Session {
    fn new(
        config: Config,
        redis: redis::aio::MultiplexedConnection,
        peer: SocketAddr,
        encrypted: bool,
    ) -> Self {
        Self {
            config,
            redis,
            peer,
            encrypted,
            pending_user: None,
            user: None,
            deleted: HashSet::new(),
        }
    }

    async fn upgrade(
        &mut self,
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
            Ok(tls) => tls,
            Err(error) => {
                warn!(peer = %self.peer, error = %error, "POP3 STLS handshake failed");
                return Ok(());
            }
        };
        self.encrypted = true;
        self.pending_user = None;
        self.user = None;
        self.deleted.clear();
        let (reader, mut writer) = tokio::io::split(tls);
        let mut reader = BufReader::new(reader);
        self.dialogue(&mut reader, &mut writer, false).await?;
        Ok(())
    }

    async fn dialogue<R, W>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
        greet: bool,
    ) -> Result<NextKind>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        if greet {
            send(writer, "+OK POP3 ready\r\n").await?;
        }
        loop {
            let Some((verb, args)) = self.read_command(reader).await? else {
                return Ok(NextKind::Done);
            };
            if verb == "STLS" {
                return self.starttls(writer, &args).await;
            }
            if verb == "QUIT" {
                self.quit(writer).await?;
                return Ok(NextKind::Done);
            }
            self.dispatch(writer, &verb, &args).await?;
        }
    }

    async fn read_command<R>(&self, reader: &mut R) -> Result<Option<(String, String)>>
    where
        R: AsyncBufRead + Unpin,
    {
        let mut line = String::new();
        let read = tokio::time::timeout(
            self.config.smtp_command_timeout,
            reader.read_line(&mut line),
        )
        .await;
        let count = match read {
            Ok(Ok(count)) => count,
            _ => return Ok(None),
        };
        if count == 0 || line.len() > 65_536 {
            return Ok(None);
        }
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            return Ok(Some((String::new(), String::new())));
        }
        let (verb, args) = line
            .split_once(' ')
            .map(|(verb, args)| (verb, args.trim()))
            .unwrap_or((line, ""));
        Ok(Some((verb.to_ascii_uppercase(), args.to_string())))
    }

    async fn dispatch<W>(&mut self, writer: &mut W, verb: &str, args: &str) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        if verb.is_empty() {
            return Ok(());
        }
        match verb {
            "CAPABILITY" => self.capability(writer).await,
            "USER" => self.user_command(writer, args).await,
            "PASS" => self.pass_command(writer, args).await,
            "STAT" => self.stat(writer).await,
            "LIST" => self.list(writer, args).await,
            "RETR" => self.retr(writer, args).await,
            "DELE" => self.dele(writer, args).await,
            "RSET" => self.rset(writer).await,
            "NOOP" => self.ok(writer, "NOOP").await,
            "UIDL" => self.uidl(writer, args).await,
            "TOP" => self.top(writer, args).await,
            _ => self.err(writer, "command is not recognized").await,
        }
    }

    async fn capability<W>(&self, writer: &mut W) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let mut names = vec!["USER", "UIDL", "TOP"];
        if !self.encrypted && self.config.tls.is_some() {
            names.insert(0, "STLS");
        }
        let mut text = String::from("+OK\r\n");
        for name in names {
            text.push_str(name);
            text.push_str("\r\n");
        }
        text.push_str(".\r\n");
        send(writer, &text).await
    }

    async fn starttls<W>(&mut self, writer: &mut W, args: &str) -> Result<NextKind>
    where
        W: AsyncWrite + Unpin,
    {
        if self.encrypted || self.user.is_some() || !args.is_empty() {
            self.err(writer, "STLS is not allowed now").await?;
            return Ok(NextKind::Done);
        }
        if self.config.tls.is_none() {
            self.err(writer, "TLS is not available").await?;
            return Ok(NextKind::Done);
        }
        self.ok(writer, "Begin TLS negotiation").await?;
        Ok(NextKind::StartTls)
    }

    async fn user_command<W>(&mut self, writer: &mut W, args: &str) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        if !self.encrypted {
            return self.err(writer, "must issue STLS first").await;
        }
        if self.user.is_some() || args.is_empty() {
            return self.err(writer, "USER is not allowed now").await;
        }
        self.pending_user = Some(args.to_string());
        self.ok(writer, "user accepted").await
    }

    async fn pass_command<W>(&mut self, writer: &mut W, password: &str) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        if !self.encrypted {
            return self.err(writer, "must issue STLS first").await;
        }
        let Some(username) = self.pending_user.take() else {
            return self.err(writer, "USER first").await;
        };
        if !self.password_ok(&username, password) {
            return self.err(writer, "authentication failed").await;
        }
        self.user = Some(username.clone());
        self.deleted.clear();
        info!(user = %username, "pop3 authenticated");
        self.ok(writer, "authenticated").await
    }

    fn password_ok(&self, username: &str, password: &str) -> bool {
        let username = username.trim();
        let local = username.split_once('@').map(|(local, _)| local);
        self.config
            .mailbox_password
            .as_deref()
            .is_some_and(|expected| {
                local.is_some_and(|local| !local.is_empty())
                    && crate::is_domain_match(username, &self.config.domain)
                    && !username.contains([' ', '\r', '\n', '\0'])
                    && crate::secret_matches(password.as_bytes(), expected)
            })
    }

    async fn stat<W>(&mut self, writer: &mut W) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let Some(messages) = self.transaction(writer).await? else {
            return Ok(());
        };
        let visible: Vec<&MessageMeta> = messages
            .iter()
            .filter(|message| !self.deleted.contains(&message.id))
            .collect();
        let octets: u64 = visible.iter().map(|message| message.size).sum();
        self.ok(writer, &format!("{} {octets}", visible.len()))
            .await
    }

    async fn list<W>(&mut self, writer: &mut W, args: &str) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let Some(messages) = self.transaction(writer).await? else {
            return Ok(());
        };
        if args.is_empty() {
            let mut text = String::from("+OK\r\n");
            for (index, message) in messages.iter().enumerate() {
                if self.deleted.contains(&message.id) {
                    continue;
                }
                text.push_str(&format!("{} {}\r\n", index + 1, message.size));
            }
            text.push_str(".\r\n");
            return send(writer, &text).await;
        }
        let Some(message) = self.lookup(&messages, args) else {
            return self.err(writer, "no such message").await;
        };
        if self.deleted.contains(&message.id) {
            return self.err(writer, "message is deleted").await;
        }
        let number = args.trim();
        self.ok(writer, &format!("{number} {}", message.size)).await
    }

    async fn retr<W>(&mut self, writer: &mut W, args: &str) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let Some(messages) = self.transaction(writer).await? else {
            return Ok(());
        };
        let Some(message) = self.lookup(&messages, args) else {
            return self.err(writer, "no such message").await;
        };
        if self.deleted.contains(&message.id) {
            return self.err(writer, "message is deleted").await;
        }
        let email = self.user.clone().context("not authenticated")?;
        let stored = mailbox::message(
            &mut self.redis,
            &email,
            &message.id,
            self.config.archive_max_messages as isize,
        )
        .await?;
        send(writer, "+OK\r\n").await?;
        writer
            .write_all(&byte_stuff(&stored.raw))
            .await
            .context("write pop3 message")?;
        writer.flush().await.context("flush pop3")?;
        Ok(())
    }

    async fn dele<W>(&mut self, writer: &mut W, args: &str) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let Some(messages) = self.transaction(writer).await? else {
            return Ok(());
        };
        let Some(message) = self.lookup(&messages, args) else {
            return self.err(writer, "no such message").await;
        };
        if self.deleted.contains(&message.id) {
            return self.err(writer, "message is deleted").await;
        }
        self.deleted.insert(message.id.clone());
        self.ok(writer, "message deleted").await
    }

    async fn rset<W>(&mut self, writer: &mut W) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        if self.transaction(writer).await?.is_none() {
            return Ok(());
        }
        self.deleted.clear();
        self.ok(writer, "reset").await
    }

    async fn uidl<W>(&mut self, writer: &mut W, args: &str) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let Some(messages) = self.transaction(writer).await? else {
            return Ok(());
        };
        if args.is_empty() {
            let mut text = String::from("+OK\r\n");
            for (index, message) in messages.iter().enumerate() {
                if self.deleted.contains(&message.id) {
                    continue;
                }
                text.push_str(&format!("{} {}\r\n", index + 1, message.uid));
            }
            text.push_str(".\r\n");
            return send(writer, &text).await;
        }
        let Some(message) = self.lookup(&messages, args) else {
            return self.err(writer, "no such message").await;
        };
        if self.deleted.contains(&message.id) {
            return self.err(writer, "message is deleted").await;
        }
        self.ok(writer, &format!("{} {}", args.trim(), message.uid))
            .await
    }

    async fn top<W>(&mut self, writer: &mut W, args: &str) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let Some(messages) = self.transaction(writer).await? else {
            return Ok(());
        };
        let mut parts = args.split_whitespace();
        let Some(number) = parts.next() else {
            return self.err(writer, "syntax error").await;
        };
        let Some(lines) = parts.next().and_then(|value| value.parse::<usize>().ok()) else {
            return self.err(writer, "syntax error").await;
        };
        if parts.next().is_some() {
            return self.err(writer, "syntax error").await;
        }
        let Some(message) = self.lookup(&messages, number) else {
            return self.err(writer, "no such message").await;
        };
        if self.deleted.contains(&message.id) {
            return self.err(writer, "message is deleted").await;
        }
        let email = self.user.clone().context("not authenticated")?;
        let stored = mailbox::message(
            &mut self.redis,
            &email,
            &message.id,
            self.config.archive_max_messages as isize,
        )
        .await?;
        let (headers, body) = split_headers(&stored.raw);
        let mut shown = headers.to_vec();
        shown.extend_from_slice(first_lines(body, lines));
        send(writer, "+OK\r\n").await?;
        writer
            .write_all(&byte_stuff(&shown))
            .await
            .context("write pop3 top")?;
        writer.flush().await.context("flush pop3")?;
        Ok(())
    }

    async fn quit<W>(&mut self, writer: &mut W) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        if let Some(email) = self.user.clone() {
            let ids: Vec<String> = self.deleted.iter().cloned().collect();
            for id in ids {
                mailbox::remove(
                    &mut self.redis,
                    &email,
                    &id,
                    self.config.archive_max_messages as isize,
                )
                .await?;
            }
        }
        self.ok(writer, "goodbye").await
    }

    async fn transaction<W>(&mut self, writer: &mut W) -> Result<Option<Vec<MessageMeta>>>
    where
        W: AsyncWrite + Unpin,
    {
        let Some(email) = self.user.clone() else {
            self.err(writer, "not authenticated").await?;
            return Ok(None);
        };
        let mut messages = mailbox::list(
            &mut self.redis,
            &email,
            self.config.archive_max_messages as isize,
        )
        .await?;
        messages.reverse();
        Ok(Some(messages))
    }

    fn lookup<'a>(&self, messages: &'a [MessageMeta], args: &str) -> Option<&'a MessageMeta> {
        let number = args.trim().parse::<usize>().ok()?;
        messages.get(number.checked_sub(1)?)
    }

    async fn ok<W>(&self, writer: &mut W, text: &str) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        send(writer, &format!("+OK {text}\r\n")).await
    }

    async fn err<W>(&self, writer: &mut W, text: &str) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        send(writer, &format!("-ERR {text}\r\n")).await
    }
}

async fn send<W>(writer: &mut W, text: &str) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer
        .write_all(text.as_bytes())
        .await
        .context("write pop3")?;
    writer.flush().await.context("flush pop3")?;
    Ok(())
}

fn byte_stuff(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut start = 0;
    while start < raw.len() {
        let end = raw[start..]
            .windows(2)
            .position(|window| window == b"\r\n")
            .map(|position| start + position);
        let (line, next) = if let Some(end) = end {
            (&raw[start..end + 2], end + 2)
        } else {
            (&raw[start..], raw.len())
        };
        if line.starts_with(b".") {
            out.push(b'.');
        }
        out.extend_from_slice(line);
        if end.is_none() && !line.ends_with(b"\r\n") {
            out.extend_from_slice(b"\r\n");
        }
        start = next;
    }
    if raw.is_empty() {
        out.clear();
    }
    out.extend_from_slice(b".\r\n");
    out
}

fn split_headers(raw: &[u8]) -> (&[u8], &[u8]) {
    if let Some(position) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
        (&raw[..position + 4], &raw[position + 4..])
    } else {
        (raw, &[])
    }
}

fn first_lines(body: &[u8], count: usize) -> &[u8] {
    if count == 0 || body.is_empty() {
        return &[];
    }
    let mut start = 0;
    let mut seen = 0;
    while start < body.len() && seen < count {
        if let Some(position) = body[start..]
            .windows(2)
            .position(|window| window == b"\r\n")
        {
            start += position + 2;
            seen += 1;
        } else {
            return body;
        }
    }
    &body[..start]
}
