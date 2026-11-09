use anyhow::{Context, Result};
use std::net::SocketAddr;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tracing::{error, info, warn};

use crate::archive::{self, MessageMeta};
use crate::mail_view;
use crate::{mailbox, Config, PrefixedTcp, SMTP_MAX_MESSAGE_BYTES};

struct Session {
    config: Config,
    redis: redis::aio::MultiplexedConnection,
    peer: SocketAddr,
    encrypted: bool,
    user: Option<String>,
    mailbox: Option<String>,
    read_only: Option<bool>,
}

struct Incoming {
    tag: String,
    verb: String,
    args: String,
    literal: Option<Vec<u8>>,
}

enum Next {
    Continue,
    StartTls,
    Done,
}

enum FlagOp {
    Replace,
    Add,
    Remove,
}

pub async fn serve(
    config: Config,
    redis: redis::aio::MultiplexedConnection,
    peer: SocketAddr,
    stream: TcpStream,
) -> Result<()> {
    let mut session = Session {
        config,
        redis,
        peer,
        encrypted: false,
        user: None,
        mailbox: None,
        read_only: None,
    };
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
            warn!(peer = %peer, error = %error, "implicit IMAP TLS handshake failed");
            return Ok(());
        }
    };
    let mut session = Session {
        config,
        redis,
        peer,
        encrypted: true,
        user: None,
        mailbox: None,
        read_only: None,
    };
    let (reader, mut writer) = tokio::io::split(tls);
    let mut reader = BufReader::new(reader);
    session.dialogue(&mut reader, &mut writer, true).await?;
    Ok(())
}

#[derive(PartialEq, Eq)]
enum NextKind {
    Done,
    StartTls,
}

impl Session {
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
                warn!(peer = %self.peer, error = %error, "IMAP STARTTLS handshake failed");
                return Ok(());
            }
        };
        self.encrypted = true;
        self.user = None;
        self.mailbox = None;
        self.read_only = None;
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
            send(writer, "* OK IMAP4rev1 ready\r\n").await?;
        }
        loop {
            let Some(command) = self.read_command(reader, writer).await? else {
                return Ok(NextKind::Done);
            };
            match self.dispatch(reader, writer, command).await? {
                Next::Continue => {}
                Next::StartTls => return Ok(NextKind::StartTls),
                Next::Done => return Ok(NextKind::Done),
            }
        }
    }

    async fn read_command<R, W>(&self, reader: &mut R, writer: &mut W) -> Result<Option<Incoming>>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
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
        if count == 0 {
            return Ok(None);
        }
        if line.len() > 65_536 {
            send(writer, "* BAD command line too long\r\n").await?;
            return Ok(None);
        }
        let (command, literal) = split_literal(&line);
        let Some((tag, rest)) = command.split_once(' ') else {
            send(writer, "* BAD missing command\r\n").await?;
            return Ok(None);
        };
        let rest = rest.trim();
        let (verb, args) = rest
            .split_once(' ')
            .map(|(verb, args)| (verb, args.trim()))
            .unwrap_or((rest, ""));
        let literal = if let Some((count, synchronizing)) = literal {
            if count > SMTP_MAX_MESSAGE_BYTES as usize {
                send(writer, &format!("{tag} NO message is too large\r\n")).await?;
                return Ok(None);
            }
            if synchronizing {
                send(writer, "+ Ready\r\n").await?;
            }
            let mut body = vec![0; count];
            if reader.read_exact(&mut body).await.is_err() {
                return Ok(None);
            }
            Some(body)
        } else {
            None
        };
        Ok(Some(Incoming {
            tag: tag.to_string(),
            verb: verb.to_ascii_uppercase(),
            args: args.to_string(),
            literal,
        }))
    }

    async fn dispatch<R, W>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
        command: Incoming,
    ) -> Result<Next>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let tag = command.tag.clone();
        if command.verb == "STARTTLS" {
            return self.starttls(writer, &tag, &command.args).await;
        }
        let result = match command.verb.as_str() {
            "CAPABILITY" => self.capability(writer, &tag).await,
            "NOOP" => self.ok(writer, &tag, "NOOP completed").await,
            "LOGOUT" => {
                send(writer, "* BYE\r\n").await?;
                self.ok(writer, &tag, "LOGOUT completed").await?;
                return Ok(Next::Done);
            }
            "AUTHENTICATE" => self.authenticate(reader, writer, &command).await,
            "LOGIN" => self.login(writer, &command).await,
            "SELECT" => self.select(writer, &command, false).await,
            "EXAMINE" => self.select(writer, &command, true).await,
            "LIST" => self.list(writer, &command).await,
            "STATUS" => self.status(writer, &command).await,
            "FETCH" => self.fetch(writer, &command, false).await,
            "STORE" => self.store(writer, &command, false).await,
            "SEARCH" => self.search(writer, &command, false).await,
            "UID" => self.uid(writer, &command).await,
            "CLOSE" => self.close(writer, &tag).await,
            "EXPUNGE" => self.expunge(writer, &tag, true).await,
            "APPEND" => self.append(writer, &command).await,
            "COPY" => self.copy(writer, &command, false).await,
            "CREATE" => self.create_folder(writer, &command).await,
            "DELETE" => self.delete_folder(writer, &command).await,
            "RENAME" => self.rename_folder(writer, &command).await,
            "SUBSCRIBE" | "UNSUBSCRIBE" => self.ok(writer, &tag, "subscription completed").await,
            "IDLE" => return self.idle(reader, writer, &command).await,
            _ => self.bad(writer, &tag, "command is not recognized").await,
        };
        result?;
        Ok(Next::Continue)
    }

    async fn capability<W>(&self, writer: &mut W, tag: &str) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        send(writer, &self.capability_text()).await?;
        self.ok(writer, tag, "CAPABILITY completed").await
    }

    fn capability_text(&self) -> String {
        let mut names = vec!["IMAP4rev1".to_string(), "IDLE".to_string()];
        if !self.encrypted && self.config.tls.is_some() {
            names.push("STARTTLS".to_string());
        }
        if self.encrypted && self.config.mailbox_password.is_some() {
            names.push("AUTH=PLAIN".to_string());
        }
        format!("* CAPABILITY {}\r\n", names.join(" "))
    }

    async fn starttls<W>(&mut self, writer: &mut W, tag: &str, args: &str) -> Result<Next>
    where
        W: AsyncWrite + Unpin,
    {
        if self.encrypted {
            self.bad(writer, tag, "TLS is already active").await?;
            return Ok(Next::Continue);
        }
        if self.config.tls.is_none() {
            self.no(writer, tag, "TLS is not available").await?;
            return Ok(Next::Continue);
        }
        if !args.is_empty() || self.user.is_some() {
            self.bad(writer, tag, "STARTTLS is not allowed now").await?;
            return Ok(Next::Continue);
        }
        self.ok(writer, tag, "Begin TLS negotiation").await?;
        Ok(Next::StartTls)
    }

    async fn authenticate<R, W>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
        command: &Incoming,
    ) -> Result<()>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        if !self.encrypted {
            return self
                .no(writer, &command.tag, "must issue STARTTLS first")
                .await;
        }
        let tokens = parse_tokens(&command.args).unwrap_or_default();
        let mechanism = tokens.first().map(String::as_str).unwrap_or("");
        if !mechanism.eq_ignore_ascii_case("PLAIN") {
            return self
                .no(
                    writer,
                    &command.tag,
                    "authentication mechanism is not supported",
                )
                .await;
        }
        let encoded = if tokens.len() >= 2 {
            tokens[1].clone()
        } else {
            send(writer, "+\r\n").await?;
            let mut line = String::new();
            if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                return Ok(());
            }
            line.trim().to_string()
        };
        if encoded == "*" {
            return self
                .bad(writer, &command.tag, "authentication cancelled")
                .await;
        }
        let Some(raw) = mail_view::base64_decode(&encoded) else {
            return self.no(writer, &command.tag, "authentication failed").await;
        };
        let mut parts = raw.split(|byte| *byte == 0);
        let _authzid = parts.next();
        let username = parts.next().unwrap_or(&[]);
        let password = parts.next().unwrap_or(&[]);
        let username = String::from_utf8_lossy(username).into_owned();
        self.accept_login(writer, &command.tag, &username, password)
            .await
    }

    async fn login<W>(&mut self, writer: &mut W, command: &Incoming) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        if !self.encrypted {
            return self
                .no(writer, &command.tag, "must issue STARTTLS first")
                .await;
        }
        let Some(tokens) = parse_tokens(&command.args) else {
            return self.bad(writer, &command.tag, "syntax error").await;
        };
        if tokens.len() != 2 {
            return self.bad(writer, &command.tag, "syntax error").await;
        }
        self.accept_login(writer, &command.tag, &tokens[0], tokens[1].as_bytes())
            .await
    }

    async fn accept_login<W>(
        &mut self,
        writer: &mut W,
        tag: &str,
        username: &str,
        password: &[u8],
    ) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let username = username.trim();
        let accepted = crate::password_accepted(
            &mut self.redis,
            &self.config.domain,
            self.config.mailbox_password.as_deref(),
            username,
            password,
        )
        .await?;
        if !accepted {
            return self.no(writer, tag, "authentication failed").await;
        }
        self.user = Some(username.to_ascii_lowercase());
        self.mailbox = None;
        self.read_only = None;
        info!(user = %username, "imap authenticated");
        self.ok(writer, tag, "authenticated").await
    }

    async fn select<W>(&mut self, writer: &mut W, command: &Incoming, read_only: bool) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        if self.user.is_none() {
            return self.no(writer, &command.tag, "not authenticated").await;
        }
        let Some(tokens) = parse_tokens(&command.args) else {
            return self.bad(writer, &command.tag, "syntax error").await;
        };
        let Some(name) = tokens.first() else {
            return self.bad(writer, &command.tag, "syntax error").await;
        };
        let Some(folder) = archive::canonical_folder(name) else {
            self.mailbox = None;
            self.read_only = None;
            return self.no(writer, &command.tag, "no such mailbox").await;
        };
        let email = self.user.clone().context("not authenticated")?;
        if !archive::folder_exists(&mut self.redis, &email, &folder).await? {
            self.mailbox = None;
            self.read_only = None;
            return self.no(writer, &command.tag, "no such mailbox").await;
        }
        self.mailbox = Some(folder);
        let messages = self.messages().await?;
        let next = archive::peek_uid_next(&mut self.redis).await?;
        self.read_only = Some(read_only);
        send(
            writer,
            "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n",
        )
        .await?;
        send(writer, &format!("* {} EXISTS\r\n", messages.len())).await?;
        send(writer, "* 0 RECENT\r\n").await?;
        if let Some(index) = messages
            .iter()
            .position(|message| !message.flags.iter().any(|flag| flag == "\\Seen"))
        {
            send(
                writer,
                &format!("* OK [UNSEEN {}] first unseen\r\n", index + 1),
            )
            .await?;
        }
        send(writer, "* OK [UIDVALIDITY 1] UIDs valid\r\n").await?;
        send(
            writer,
            &format!("* OK [UIDNEXT {next}] predicted next UID\r\n"),
        )
        .await?;
        send(
            writer,
            "* OK [PERMANENTFLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)] limited\r\n",
        )
        .await?;
        if read_only {
            self.ok(writer, &command.tag, "[READ-ONLY] EXAMINE completed")
                .await
        } else {
            self.ok(writer, &command.tag, "[READ-WRITE] SELECT completed")
                .await
        }
    }

    async fn list<W>(&mut self, writer: &mut W, command: &Incoming) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        if self.user.is_none() {
            return self.no(writer, &command.tag, "not authenticated").await;
        }
        let Some(tokens) = parse_tokens(&command.args) else {
            return self.bad(writer, &command.tag, "syntax error").await;
        };
        if tokens.len() != 2 {
            return self.bad(writer, &command.tag, "syntax error").await;
        }
        let email = self.user.clone().context("not authenticated")?;
        for folder in archive::folders(&mut self.redis, &email).await? {
            if name_matches(&tokens[1], &folder) {
                send(writer, &format!("* LIST () \"/\" {folder}\r\n")).await?;
            }
        }
        self.ok(writer, &command.tag, "LIST completed").await
    }

    async fn status<W>(&mut self, writer: &mut W, command: &Incoming) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        if self.user.is_none() {
            return self.no(writer, &command.tag, "not authenticated").await;
        }
        let Some(tokens) = parse_tokens(&command.args) else {
            return self.bad(writer, &command.tag, "syntax error").await;
        };
        if tokens.len() != 2 {
            return self.bad(writer, &command.tag, "syntax error").await;
        }
        let Some(folder) = archive::canonical_folder(&tokens[0]) else {
            return self.no(writer, &command.tag, "no such mailbox").await;
        };
        let email = self.user.clone().context("not authenticated")?;
        if !archive::folder_exists(&mut self.redis, &email, &folder).await? {
            return self.no(writer, &command.tag, "no such mailbox").await;
        }
        let messages = archive::list_folder(
            &mut self.redis,
            &email,
            &folder,
            self.config.archive_max_messages as isize,
        )
        .await?;
        let unseen = messages
            .iter()
            .filter(|message| !message.flags.iter().any(|flag| flag == "\\Seen"))
            .count();
        let next = archive::peek_uid_next(&mut self.redis).await?;
        let mut fields = Vec::new();
        for item in tokens[1]
            .trim_matches(|ch| ch == '(' || ch == ')')
            .split_whitespace()
        {
            match item.to_ascii_uppercase().as_str() {
                "MESSAGES" => fields.push(format!("MESSAGES {}", messages.len())),
                "RECENT" => fields.push("RECENT 0".to_string()),
                "UNSEEN" => fields.push(format!("UNSEEN {unseen}")),
                "UIDNEXT" => fields.push(format!("UIDNEXT {next}")),
                "UIDVALIDITY" => fields.push("UIDVALIDITY 1".to_string()),
                _ => return self.bad(writer, &command.tag, "unknown status item").await,
            }
        }
        send(
            writer,
            &format!("* STATUS INBOX ({})\r\n", fields.join(" ")),
        )
        .await?;
        self.ok(writer, &command.tag, "STATUS completed").await
    }

    async fn fetch<W>(&mut self, writer: &mut W, command: &Incoming, by_uid: bool) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let Some(messages) = self.selected_messages(writer, &command.tag).await? else {
            return Ok(());
        };
        let Some(tokens) = parse_tokens(&command.args) else {
            return self.bad(writer, &command.tag, "syntax error").await;
        };
        if tokens.len() != 2 {
            return self.bad(writer, &command.tag, "syntax error").await;
        }
        let indexes = if by_uid {
            parse_uids(&tokens[0], &messages)
        } else {
            parse_sequence(&tokens[0], messages.len())
        };
        if indexes.is_empty() {
            return self.no(writer, &command.tag, "no such message").await;
        }
        let items = fetch_items(&tokens[1]);
        if items.is_empty() {
            return self.bad(writer, &command.tag, "syntax error").await;
        }
        let email = self.user.clone().context("not authenticated")?;
        for index in indexes {
            let message = &messages[index];
            let stored = mailbox::message(
                &mut self.redis,
                &email,
                &message.id,
                self.config.archive_max_messages as isize,
            )
            .await?;
            let mut flags = stored.meta.flags.clone();
            let mark_seen = self.read_only == Some(false)
                && items
                    .iter()
                    .any(|item| item == "BODY[]" || item == "RFC822")
                && !flags.iter().any(|flag| flag == "\\Seen");
            if mark_seen {
                flags.push("\\Seen".to_string());
                mailbox::set_flags(
                    &mut self.redis,
                    &email,
                    &message.id,
                    self.config.archive_max_messages as isize,
                    &flags,
                )
                .await?;
                if let Err(error) = crate::mdn::maybe_send(
                    &mut self.redis,
                    &self.config,
                    &email,
                    &message.id,
                    false,
                )
                .await
                {
                    error!(error = %error, "disposition notification was not sent");
                }
            }
            let mut bytes = format!("* {} FETCH (", index + 1).into_bytes();
            let mut first = true;
            let mut emit = |bytes: &mut Vec<u8>, text: &str| {
                if !first {
                    bytes.extend_from_slice(b" ");
                }
                first = false;
                bytes.extend_from_slice(text.as_bytes());
            };
            for item in &items {
                match item.as_str() {
                    "FLAGS" => emit(&mut bytes, &format!("FLAGS {}", format_flags(&flags))),
                    "UID" => emit(&mut bytes, &format!("UID {}", stored.meta.uid)),
                    "RFC822.SIZE" => emit(&mut bytes, &format!("RFC822.SIZE {}", stored.raw.len())),
                    "BODY[]" | "BODY.PEEK[]" | "RFC822" => {
                        let name = if item == "RFC822" { "RFC822" } else { "BODY[]" };
                        emit(&mut bytes, &format!("{name} {{{}}}\r\n", stored.raw.len()));
                        bytes.extend_from_slice(&stored.raw);
                    }
                    _ => return self.bad(writer, &command.tag, "unknown fetch item").await,
                }
            }
            bytes.extend_from_slice(b")\r\n");
            writer.write_all(&bytes).await.context("write imap fetch")?;
            writer.flush().await.context("flush imap")?;
        }
        self.ok(writer, &command.tag, "FETCH completed").await
    }

    async fn store<W>(&mut self, writer: &mut W, command: &Incoming, by_uid: bool) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        if self.read_only == Some(true) {
            return self.no(writer, &command.tag, "mailbox is read-only").await;
        }
        let Some(messages) = self.selected_messages(writer, &command.tag).await? else {
            return Ok(());
        };
        let Some(tokens) = parse_tokens(&command.args) else {
            return self.bad(writer, &command.tag, "syntax error").await;
        };
        if tokens.len() != 3 {
            return self.bad(writer, &command.tag, "syntax error").await;
        }
        let Some((operation, silent)) = flag_operation(&tokens[1]) else {
            return self.bad(writer, &command.tag, "syntax error").await;
        };
        let names = flag_names(&tokens[2]);
        let names = match archive::normalize_flags(&names) {
            Ok(names) => names,
            Err(_) => return self.no(writer, &command.tag, "unsupported flag").await,
        };
        let indexes = if by_uid {
            parse_uids(&tokens[0], &messages)
        } else {
            parse_sequence(&tokens[0], messages.len())
        };
        if indexes.is_empty() {
            return self.no(writer, &command.tag, "no such message").await;
        }
        let email = self.user.clone().context("not authenticated")?;
        for index in indexes {
            let current = &messages[index];
            let was_seen = current.flags.iter().any(|flag| flag == "\\Seen");
            let updated = apply_flags(&current.flags, &operation, &names);
            let stored = mailbox::set_flags(
                &mut self.redis,
                &email,
                &current.id,
                self.config.archive_max_messages as isize,
                &updated,
            )
            .await?;
            if let Err(error) =
                crate::mdn::maybe_send(&mut self.redis, &self.config, &email, &current.id, was_seen)
                    .await
            {
                error!(error = %error, "disposition notification was not sent");
            }
            if !silent {
                send(
                    writer,
                    &format!(
                        "* {} FETCH (FLAGS {} UID {})\r\n",
                        index + 1,
                        format_flags(&stored),
                        current.uid
                    ),
                )
                .await?;
            }
        }
        self.ok(writer, &command.tag, "STORE completed").await
    }

    async fn search<W>(&mut self, writer: &mut W, command: &Incoming, by_uid: bool) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let Some(messages) = self.selected_messages(writer, &command.tag).await? else {
            return Ok(());
        };
        let Some(tokens) = parse_tokens(&command.args) else {
            return self.bad(writer, &command.tag, "syntax error").await;
        };
        if tokens.is_empty() {
            return self.bad(writer, &command.tag, "syntax error").await;
        }
        let email = self.user.clone().context("not authenticated")?;
        let mut hits = Vec::new();
        for (index, message) in messages.iter().enumerate() {
            let stored = mailbox::message(
                &mut self.redis,
                &email,
                &message.id,
                self.config.archive_max_messages as isize,
            )
            .await?;
            match search_match(&stored.meta, &stored.raw, &tokens) {
                Ok(true) => {
                    if by_uid {
                        hits.push(stored.meta.uid.to_string());
                    } else {
                        hits.push((index + 1).to_string());
                    }
                }
                Ok(false) => {}
                Err(_) => return self.bad(writer, &command.tag, "unknown search key").await,
            }
        }
        send(writer, &format!("* SEARCH {}\r\n", hits.join(" "))).await?;
        self.ok(writer, &command.tag, "SEARCH completed").await
    }

    async fn uid<W>(&mut self, writer: &mut W, command: &Incoming) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let Some(tokens) = parse_tokens(&command.args) else {
            return self.bad(writer, &command.tag, "syntax error").await;
        };
        let Some(verb) = tokens.first() else {
            return self.bad(writer, &command.tag, "syntax error").await;
        };
        let rest = tokens[1..].join(" ");
        let inner = Incoming {
            tag: command.tag.clone(),
            verb: verb.to_ascii_uppercase(),
            args: rest,
            literal: command.literal.clone(),
        };
        match inner.verb.as_str() {
            "FETCH" => {
                let args = if inner.args.contains("UID") {
                    inner.args.clone()
                } else if let Some((set, items)) = inner.args.split_once(' ') {
                    let items = items.trim();
                    if let Some(inner_items) = items
                        .strip_prefix('(')
                        .and_then(|value| value.strip_suffix(')'))
                    {
                        format!("{set} (UID {inner_items})")
                    } else {
                        format!("{set} (UID {items})")
                    }
                } else {
                    inner.args.clone()
                };
                let command = Incoming { args, ..inner };
                self.fetch(writer, &command, true).await
            }
            "STORE" => self.store(writer, &inner, true).await,
            "SEARCH" => self.search(writer, &inner, true).await,
            "COPY" => self.copy(writer, &inner, true).await,
            _ => {
                self.bad(writer, &command.tag, "command is not recognized")
                    .await
            }
        }
    }

    async fn close<W>(&mut self, writer: &mut W, tag: &str) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        if self.read_only.is_none() {
            return self.no(writer, tag, "no mailbox selected").await;
        }
        if self.read_only == Some(false) {
            self.expunge(writer, tag, false).await?;
        }
        self.mailbox = None;
        self.read_only = None;
        self.ok(writer, tag, "CLOSE completed").await
    }

    async fn expunge<W>(&mut self, writer: &mut W, tag: &str, announce: bool) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        if self.read_only == Some(true) {
            return self.no(writer, tag, "mailbox is read-only").await;
        }
        let Some(messages) = self.selected_messages(writer, tag).await? else {
            return Ok(());
        };
        let email = self.user.clone().context("not authenticated")?;
        let folder = self.mailbox.clone().unwrap_or_else(|| "INBOX".to_string());
        let doomed: Vec<usize> = messages
            .iter()
            .enumerate()
            .filter(|(_, message)| message.flags.iter().any(|flag| flag == "\\Deleted"))
            .map(|(index, _)| index)
            .rev()
            .collect();
        for index in doomed {
            if folder == "INBOX" {
                mailbox::remove(
                    &mut self.redis,
                    &email,
                    &messages[index].id,
                    self.config.archive_max_messages as isize,
                )
                .await?;
            } else {
                archive::unlink_from(&mut self.redis, &email, &folder, &messages[index].id).await?;
            }
            if announce {
                send(writer, &format!("* {} EXPUNGE\r\n", index + 1)).await?;
            }
        }
        if announce {
            self.ok(writer, tag, "EXPUNGE completed").await?;
        }
        Ok(())
    }

    async fn append<W>(&mut self, writer: &mut W, command: &Incoming) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let Some(email) = self.user.clone() else {
            return self.no(writer, &command.tag, "not authenticated").await;
        };
        let Some(raw) = command.literal.as_deref() else {
            return self
                .bad(writer, &command.tag, "append needs a message literal")
                .await;
        };
        let Some(tokens) = parse_tokens(&command.args) else {
            return self.bad(writer, &command.tag, "syntax error").await;
        };
        let Some(name) = tokens.first() else {
            return self.bad(writer, &command.tag, "syntax error").await;
        };
        let Some(folder) = archive::canonical_folder(name) else {
            return self.no(writer, &command.tag, "no such mailbox").await;
        };
        if !archive::folder_exists(&mut self.redis, &email, &folder).await? {
            return self.no(writer, &command.tag, "no such mailbox").await;
        }
        let mut flags = Vec::new();
        for token in tokens.iter().skip(1) {
            if token.starts_with('(') {
                flags = flag_names(token);
            }
        }
        if archive::normalize_flags(&flags).is_err() {
            return self.no(writer, &command.tag, "unsupported flag").await;
        }
        let delivery = self.delivery();
        let id = mailbox::append(&mut self.redis, &delivery, &email, raw, &flags).await?;
        if folder != "INBOX" {
            archive::unlink_message(&mut self.redis, &email, &id).await?;
            archive::link_existing(
                &mut self.redis,
                &email,
                &folder,
                &id,
                self.config.archive_max_messages as isize,
            )
            .await?;
        }
        self.ok(writer, &command.tag, "APPEND completed").await
    }

    async fn copy<W>(&mut self, writer: &mut W, command: &Incoming, by_uid: bool) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let Some(messages) = self.selected_messages(writer, &command.tag).await? else {
            return Ok(());
        };
        let Some(tokens) = parse_tokens(&command.args) else {
            return self.bad(writer, &command.tag, "syntax error").await;
        };
        if tokens.len() != 2 {
            return self.bad(writer, &command.tag, "syntax error").await;
        }
        let Some(folder) = archive::canonical_folder(&tokens[1]) else {
            return self.no(writer, &command.tag, "no such mailbox").await;
        };
        let email = self.user.clone().context("not authenticated")?;
        if !archive::folder_exists(&mut self.redis, &email, &folder).await? {
            return self.no(writer, &command.tag, "no such mailbox").await;
        }
        let indexes = if by_uid {
            parse_uids(&tokens[0], &messages)
        } else {
            parse_sequence(&tokens[0], messages.len())
        };
        if indexes.is_empty() {
            return self.no(writer, &command.tag, "no such message").await;
        }
        for index in indexes {
            archive::link_existing(
                &mut self.redis,
                &email,
                &folder,
                &messages[index].id,
                self.config.archive_max_messages as isize,
            )
            .await?;
        }
        self.ok(writer, &command.tag, "COPY completed").await
    }

    async fn create_folder<W>(&mut self, writer: &mut W, command: &Incoming) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let Some(email) = self.user.clone() else {
            return self.no(writer, &command.tag, "not authenticated").await;
        };
        let Some(name) = parse_tokens(&command.args).and_then(|tokens| tokens.into_iter().next())
        else {
            return self.bad(writer, &command.tag, "syntax error").await;
        };
        if archive::canonical_folder(&name).is_none() {
            return self
                .no(writer, &command.tag, "mailbox name is not allowed")
                .await;
        }
        match archive::create_folder(&mut self.redis, &email, &name).await {
            Ok(()) => self.ok(writer, &command.tag, "CREATE completed").await,
            Err(_) => {
                self.no(writer, &command.tag, "mailbox already exists")
                    .await
            }
        }
    }

    async fn delete_folder<W>(&mut self, writer: &mut W, command: &Incoming) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let Some(email) = self.user.clone() else {
            return self.no(writer, &command.tag, "not authenticated").await;
        };
        let Some(name) = parse_tokens(&command.args).and_then(|tokens| tokens.into_iter().next())
        else {
            return self.bad(writer, &command.tag, "syntax error").await;
        };
        let current = self.mailbox.clone();
        match archive::delete_folder(&mut self.redis, &email, &name).await {
            Ok(()) => {
                if current.as_deref() == archive::canonical_folder(&name).as_deref() {
                    self.mailbox = None;
                    self.read_only = None;
                }
                self.ok(writer, &command.tag, "DELETE completed").await
            }
            Err(_) => {
                self.no(writer, &command.tag, "mailbox cannot be deleted")
                    .await
            }
        }
    }

    async fn rename_folder<W>(&mut self, writer: &mut W, command: &Incoming) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let Some(email) = self.user.clone() else {
            return self.no(writer, &command.tag, "not authenticated").await;
        };
        let Some(tokens) = parse_tokens(&command.args) else {
            return self.bad(writer, &command.tag, "syntax error").await;
        };
        if tokens.len() != 2 {
            return self.bad(writer, &command.tag, "syntax error").await;
        }
        let previous = self.mailbox.clone();
        match archive::rename_folder(&mut self.redis, &email, &tokens[0], &tokens[1]).await {
            Ok(()) => {
                if previous.as_deref() == archive::canonical_folder(&tokens[0]).as_deref() {
                    self.mailbox = archive::canonical_folder(&tokens[1]);
                }
                self.ok(writer, &command.tag, "RENAME completed").await
            }
            Err(_) => {
                self.no(writer, &command.tag, "mailbox cannot be renamed")
                    .await
            }
        }
    }

    async fn idle<R, W>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
        command: &Incoming,
    ) -> Result<Next>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        if self.user.is_none() || self.read_only.is_none() {
            self.no(writer, &command.tag, "no mailbox selected").await?;
            return Ok(Next::Continue);
        }
        if !command.args.trim().is_empty() {
            self.bad(writer, &command.tag, "syntax error").await?;
            return Ok(Next::Continue);
        }
        let mut incoming = archive::subscribe();
        send(writer, "+ idling\r\n").await?;
        let user = self.user.clone().context("not authenticated")?;
        let folder = self.mailbox.clone().unwrap_or_else(|| "INBOX".to_string());
        loop {
            let mut line = String::new();
            tokio::select! {
                read = reader.read_line(&mut line) => {
                    if read.unwrap_or(0) == 0 {
                        return Ok(Next::Done);
                    }
                    if line.trim().eq_ignore_ascii_case("DONE") {
                        self.ok(writer, &command.tag, "IDLE completed").await?;
                        return Ok(Next::Continue);
                    }
                    self.bad(writer, &command.tag, "expected DONE").await?;
                    return Ok(Next::Continue);
                }
                event = incoming.recv() => {
                    let Ok(event) = event else { continue };
                    if event.email.eq_ignore_ascii_case(&user) && event.folder.eq_ignore_ascii_case(&folder) {
                        let count = self.messages().await?.len();
                        send(writer, &format!("* {count} EXISTS\r\n")).await?;
                    }
                }
            }
        }
    }

    async fn selected_messages<W>(
        &mut self,
        writer: &mut W,
        tag: &str,
    ) -> Result<Option<Vec<MessageMeta>>>
    where
        W: AsyncWrite + Unpin,
    {
        if self.user.is_none() {
            self.no(writer, tag, "not authenticated").await?;
            return Ok(None);
        }
        if self.read_only.is_none() {
            self.no(writer, tag, "no mailbox selected").await?;
            return Ok(None);
        }
        Ok(Some(self.messages().await?))
    }

    async fn messages(&mut self) -> Result<Vec<MessageMeta>> {
        let email = self.user.clone().context("not authenticated")?;
        let folder = self.mailbox.clone().unwrap_or_else(|| "INBOX".to_string());
        let mut messages = archive::list_folder(
            &mut self.redis,
            &email,
            &folder,
            self.config.archive_max_messages as isize,
        )
        .await?;
        messages.reverse();
        Ok(messages)
    }

    fn delivery(&self) -> mailbox::Delivery {
        mailbox::Delivery {
            domain: self.config.domain.clone(),
            ttl_seconds: self.config.archive_ttl as i64,
            max_messages: self.config.archive_max_messages as isize,
            smarthost: self.config.outbound_smarthost,
            tls: self.config.outbound_tls.clone(),
            dkim_selector: self.config.dkim_selector.clone(),
            dkim_domain: self.config.dkim_domain.clone(),
            dkim_private_key: self.config.dkim_private_key.clone(),
            quota_max_bytes: self.config.quota_max_bytes,
        }
    }

    async fn ok<W>(&self, writer: &mut W, tag: &str, text: &str) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        send(writer, &format!("{tag} OK {text}\r\n")).await
    }

    async fn no<W>(&self, writer: &mut W, tag: &str, text: &str) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        send(writer, &format!("{tag} NO {text}\r\n")).await
    }

    async fn bad<W>(&self, writer: &mut W, tag: &str, text: &str) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        send(writer, &format!("{tag} BAD {text}\r\n")).await
    }
}

async fn send<W>(writer: &mut W, text: &str) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer
        .write_all(text.as_bytes())
        .await
        .context("write imap")?;
    writer.flush().await.context("flush imap")?;
    Ok(())
}

fn split_literal(line: &str) -> (String, Option<(usize, bool)>) {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let Some(start) = trimmed.rfind('{') else {
        return (trimmed.to_string(), None);
    };
    if !trimmed.ends_with('}') || start == 0 {
        return (trimmed.to_string(), None);
    }
    let body = &trimmed[start + 1..trimmed.len() - 1];
    let synchronizing = !body.ends_with('+');
    let number = if synchronizing {
        body
    } else {
        &body[..body.len() - 1]
    };
    let Ok(count) = number.parse::<usize>() else {
        return (trimmed.to_string(), None);
    };
    (
        trimmed[..start].trim_end().to_string(),
        Some((count, synchronizing)),
    )
}

fn parse_tokens(input: &str) -> Option<Vec<String>> {
    let mut rest = input.trim();
    let mut tokens = Vec::new();
    while !rest.is_empty() {
        if rest.starts_with('"') {
            let (value, next) = parse_quoted(rest)?;
            tokens.push(value);
            rest = next.trim_start();
        } else if rest.starts_with('(') {
            let end = rest.find(')')?;
            tokens.push(rest[..=end].to_string());
            rest = rest[end + 1..].trim_start();
        } else {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            tokens.push(rest[..end].to_string());
            rest = rest[end..].trim_start();
        }
    }
    Some(tokens)
}

fn parse_quoted(input: &str) -> Option<(String, &str)> {
    let mut chars = input.chars();
    if chars.next() != Some('"') {
        return None;
    }
    let mut value = String::new();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            value.push(chars.next()?);
            continue;
        }
        if ch == '"' {
            let consumed = input.len() - chars.as_str().len();
            return Some((value, &input[consumed..]));
        }
        value.push(ch);
    }
    None
}

fn name_matches(pattern: &str, name: &str) -> bool {
    let pattern = pattern.trim();
    pattern.is_empty() || pattern == "*" || pattern == "%" || name.eq_ignore_ascii_case(pattern)
}

fn format_flags(flags: &[String]) -> String {
    if flags.is_empty() {
        "()".to_string()
    } else {
        format!("({})", flags.join(" "))
    }
}

fn flag_names(token: &str) -> Vec<String> {
    token
        .trim_matches(|ch| ch == '(' || ch == ')')
        .split_whitespace()
        .map(ToString::to_string)
        .collect()
}

fn flag_operation(token: &str) -> Option<(FlagOp, bool)> {
    let upper = token.to_ascii_uppercase();
    let (name, silent) = if let Some(name) = upper.strip_suffix(".SILENT") {
        (name, true)
    } else {
        (upper.as_str(), false)
    };
    let operation = match name {
        "FLAGS" => FlagOp::Replace,
        "+FLAGS" => FlagOp::Add,
        "-FLAGS" => FlagOp::Remove,
        _ => return None,
    };
    Some((operation, silent))
}

fn apply_flags(current: &[String], operation: &FlagOp, incoming: &[String]) -> Vec<String> {
    match operation {
        FlagOp::Replace => incoming.to_vec(),
        FlagOp::Add => {
            let mut flags = current.to_vec();
            for flag in incoming {
                if !flags.iter().any(|item| item == flag) {
                    flags.push(flag.clone());
                }
            }
            flags
        }
        FlagOp::Remove => current
            .iter()
            .filter(|flag| !incoming.iter().any(|item| item == *flag))
            .cloned()
            .collect(),
    }
}

fn fetch_items(token: &str) -> Vec<String> {
    token
        .trim_matches(|ch| ch == '(' || ch == ')')
        .split_whitespace()
        .map(|item| item.to_ascii_uppercase())
        .collect()
}

fn parse_sequence(spec: &str, len: usize) -> Vec<usize> {
    let mut indexes = Vec::new();
    if len == 0 {
        return indexes;
    }
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (start, end) = if let Some((left, right)) = part.split_once(':') {
            (sequence_bound(left, len), sequence_bound(right, len))
        } else {
            let number = sequence_bound(part, len);
            (number, number)
        };
        if start == 0 || end == 0 {
            continue;
        }
        let (low, high) = if start <= end {
            (start, end)
        } else {
            (end, start)
        };
        for number in low..=high {
            if (1..=len).contains(&number) && !indexes.contains(&(number - 1)) {
                indexes.push(number - 1);
            }
        }
    }
    indexes
}

fn sequence_bound(token: &str, len: usize) -> usize {
    if token.trim() == "*" {
        len
    } else {
        token.trim().parse().unwrap_or(0)
    }
}

fn parse_uids(spec: &str, messages: &[MessageMeta]) -> Vec<usize> {
    let max_uid = messages
        .iter()
        .map(|message| message.uid)
        .max()
        .unwrap_or(0);
    let mut indexes = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (start, end) = if let Some((left, right)) = part.split_once(':') {
            (uid_bound(left, max_uid), uid_bound(right, max_uid))
        } else {
            let uid = uid_bound(part, max_uid);
            (uid, uid)
        };
        let (low, high) = if start <= end {
            (start, end)
        } else {
            (end, start)
        };
        for (index, message) in messages.iter().enumerate() {
            if message.uid >= low && message.uid <= high && !indexes.contains(&index) {
                indexes.push(index);
            }
        }
    }
    indexes
}

fn uid_bound(token: &str, max_uid: u32) -> u32 {
    if token.trim() == "*" {
        max_uid
    } else {
        token.trim().parse().unwrap_or(0)
    }
}

fn search_match(meta: &MessageMeta, raw: &[u8], tokens: &[String]) -> Result<bool> {
    let mut index = 0;
    while index < tokens.len() {
        let key = tokens[index].to_ascii_uppercase();
        match key.as_str() {
            "ALL" => {}
            "SEEN" => {
                if !has_flag(meta, "\\Seen") {
                    return Ok(false);
                }
            }
            "UNSEEN" => {
                if has_flag(meta, "\\Seen") {
                    return Ok(false);
                }
            }
            "DELETED" => {
                if !has_flag(meta, "\\Deleted") {
                    return Ok(false);
                }
            }
            "UNDELETED" => {
                if has_flag(meta, "\\Deleted") {
                    return Ok(false);
                }
            }
            "ANSWERED" => {
                if !has_flag(meta, "\\Answered") {
                    return Ok(false);
                }
            }
            "UNANSWERED" => {
                if has_flag(meta, "\\Answered") {
                    return Ok(false);
                }
            }
            "FLAGGED" => {
                if !has_flag(meta, "\\Flagged") {
                    return Ok(false);
                }
            }
            "UNFLAGGED" => {
                if has_flag(meta, "\\Flagged") {
                    return Ok(false);
                }
            }
            "DRAFT" => {
                if !has_flag(meta, "\\Draft") {
                    return Ok(false);
                }
            }
            "UNDRAFT" => {
                if has_flag(meta, "\\Draft") {
                    return Ok(false);
                }
            }
            "SUBJECT" | "FROM" | "TEXT" | "UID" => {
                index += 1;
                let Some(value) = tokens.get(index) else {
                    anyhow::bail!("search is missing a value");
                };
                let folded = value.to_ascii_lowercase();
                let matched = match key.as_str() {
                    "SUBJECT" => meta.subject.to_ascii_lowercase().contains(&folded),
                    "FROM" => meta.from.to_ascii_lowercase().contains(&folded),
                    "TEXT" => String::from_utf8_lossy(raw)
                        .to_ascii_lowercase()
                        .contains(&folded),
                    "UID" => parse_uids(value, std::slice::from_ref(meta)).len() == 1,
                    _ => false,
                };
                if !matched {
                    return Ok(false);
                }
            }
            _ => anyhow::bail!("unknown search key"),
        }
        index += 1;
    }
    Ok(true)
}

fn has_flag(meta: &MessageMeta, flag: &str) -> bool {
    meta.flags.iter().any(|item| item == flag)
}
