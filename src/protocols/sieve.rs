use anyhow::{Context, Result};
use std::net::SocketAddr;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tracing::{info, warn};

use crate::mail_view;
use crate::outbound::{self, Envelope, Hop};
use crate::{archive, Config, PrefixedTcp};

struct Session {
    config: Config,
    redis: redis::aio::MultiplexedConnection,
    peer: SocketAddr,
    encrypted: bool,
    user: Option<String>,
}

struct Command {
    name: String,
    args: Vec<String>,
}

#[derive(Clone)]
enum Action {
    Keep,
    Discard,
    Redirect(String),
    FileInto(String),
    When {
        name: String,
        needle: String,
        body: Vec<Action>,
    },
}

pub struct Filing {
    pub inbox: bool,
    pub folder: Option<String>,
}

#[derive(PartialEq, Eq)]
enum NextKind {
    Continue,
    Done,
    StartTls,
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
    };
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    if session.dialogue(&mut reader, &mut writer, true).await? == NextKind::StartTls {
        session.upgrade(reader, writer).await?;
    }
    Ok(())
}

pub async fn filing(
    conn: &mut redis::aio::MultiplexedConnection,
    config: &Config,
    recipient: &str,
    mail_from: &str,
    raw: &[u8],
) -> Result<Filing> {
    let kept = Filing {
        inbox: true,
        folder: None,
    };
    let Some(script) = archive::active_script(conn, recipient).await? else {
        return Ok(kept);
    };
    let Ok(actions) = check_script(&script) else {
        return Ok(kept);
    };
    let actions = evaluate(&actions, raw);
    let mut inbox = false;
    let mut cancel = false;
    let mut folder = None;
    for action in actions {
        match action {
            Action::Keep => inbox = true,
            Action::Discard => cancel = true,
            Action::Redirect(address) => {
                cancel = true;
                if redirect(config, mail_from, &address, raw).await.is_err() {
                    inbox = true;
                }
            }
            Action::FileInto(name) => {
                cancel = true;
                let Some(canonical) = archive::canonical_folder(&name) else {
                    inbox = true;
                    continue;
                };
                if canonical == "INBOX" {
                    inbox = true;
                    continue;
                }
                if !archive::folder_exists(conn, recipient, &canonical).await? {
                    archive::create_folder(conn, recipient, &canonical).await?;
                }
                folder = Some(canonical);
            }
            Action::When { .. } => {}
        }
    }
    if !inbox && !cancel && folder.is_none() {
        inbox = true;
    }
    Ok(Filing { inbox, folder })
}

async fn redirect(config: &Config, mail_from: &str, recipient: &str, raw: &[u8]) -> Result<()> {
    let tls = config
        .outbound_tls
        .clone()
        .context("redirect requires verified TLS")?;
    let domain = recipient
        .rsplit_once('@')
        .map(|(_, domain)| domain.to_string())
        .context("recipient has no domain")?;
    let target = outbound::resolve_submit_host(config.outbound_smarthost, &domain).await?;
    outbound::submit_tls(
        &Hop {
            addr: target.addr,
            name: target.host,
            tls: Some(tls),
        },
        &Envelope {
            mail_from: mail_from.to_string(),
            recipients: vec![recipient.to_string()],
        },
        raw,
    )
    .await?;
    Ok(())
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
                warn!(peer = %self.peer, error = %error, "ManageSieve STARTTLS handshake failed");
                return Ok(());
            }
        };
        self.encrypted = true;
        self.user = None;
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
            self.capability(writer).await?;
        }
        loop {
            let Some(command) = self.read_command(reader, writer).await? else {
                return Ok(NextKind::Done);
            };
            match self.dispatch(writer, command).await? {
                NextKind::StartTls => return Ok(NextKind::StartTls),
                NextKind::Done => return Ok(NextKind::Done),
                NextKind::Continue => {}
            }
        }
    }

    async fn read_command<R, W>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<Option<Command>>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        loop {
            let mut line = String::new();
            let count = reader.read_line(&mut line).await.context("read command")?;
            if count == 0 {
                return Ok(None);
            }
            let (head, literal) = split_literal(line.trim_end_matches(['\r', '\n']));
            let mut args = parse_args(head);
            if args.is_empty() {
                self.no(writer, "command is not recognized").await?;
                continue;
            }
            if let Some((len, nonsync)) = literal {
                if len > 1_048_576 {
                    self.no(writer, "script is too large").await?;
                    continue;
                }
                if !nonsync {
                    send(writer, "OK\r\n").await?;
                }
                let mut buf = vec![0u8; len];
                reader
                    .read_exact(&mut buf)
                    .await
                    .context("read script literal")?;
                match String::from_utf8(buf) {
                    Ok(script) => args.push(script),
                    Err(_) => {
                        self.no(writer, "script is not text").await?;
                        continue;
                    }
                }
            }
            let name = args.remove(0);
            return Ok(Some(Command { name, args }));
        }
    }

    async fn dispatch<W>(&mut self, writer: &mut W, command: Command) -> Result<NextKind>
    where
        W: AsyncWrite + Unpin,
    {
        match command.name.to_ascii_uppercase().as_str() {
            "CAPABILITY" => self.capability(writer).await?,
            "STARTTLS" => return self.starttls(writer).await,
            "AUTHENTICATE" => self.authenticate(writer, &command.args).await?,
            "LOGOUT" => {
                self.ok(writer).await?;
                return Ok(NextKind::Done);
            }
            "LISTSCRIPTS" => self.list_scripts(writer).await?,
            "PUTSCRIPT" => self.put_script(writer, &command.args).await?,
            "CHECKSCRIPT" => self.check(writer, &command.args).await?,
            "SETACTIVE" => self.set_active(writer, &command.args).await?,
            "DELETESCRIPT" => self.delete_script(writer, &command.args).await?,
            _ => self.no(writer, "command is not recognized").await?,
        }
        Ok(NextKind::Continue)
    }

    async fn capability<W>(&self, writer: &mut W) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        send(writer, "\"IMPLEMENTATION\" \"simple-mail\"\r\n").await?;
        send(writer, "\"SIEVE\" \"keep discard redirect fileinto\"\r\n").await?;
        if !self.encrypted && self.config.tls.is_some() {
            send(writer, "\"STARTTLS\"\r\n").await?;
        }
        if self.encrypted && self.config.mailbox_password.is_some() {
            send(writer, "\"SASL\" \"PLAIN\"\r\n").await?;
        }
        self.ok(writer).await
    }

    async fn starttls<W>(&mut self, writer: &mut W) -> Result<NextKind>
    where
        W: AsyncWrite + Unpin,
    {
        if self.encrypted || self.user.is_some() {
            self.no(writer, "STARTTLS is not allowed now").await?;
            return Ok(NextKind::Continue);
        }
        if self.config.tls.is_none() {
            self.no(writer, "TLS is not available").await?;
            return Ok(NextKind::Continue);
        }
        self.ok(writer).await?;
        Ok(NextKind::StartTls)
    }

    async fn authenticate<W>(&mut self, writer: &mut W, args: &[String]) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        if !self.encrypted {
            return self.no(writer, "must issue STARTTLS first").await;
        }
        let mechanism = args.first().map(String::as_str).unwrap_or("");
        if !mechanism.eq_ignore_ascii_case("PLAIN") {
            return self
                .no(writer, "authentication mechanism is not supported")
                .await;
        }
        let Some(encoded) = args.get(1) else {
            return self.no(writer, "authentication failed").await;
        };
        let Some((username, password)) = plain_credentials(encoded) else {
            return self.no(writer, "authentication failed").await;
        };
        let email = username.trim().to_lowercase();
        let accepted = crate::password_accepted(
            &mut self.redis,
            &self.config.domain,
            self.config.mailbox_password.as_deref(),
            &email,
            password.as_bytes(),
        )
        .await?;
        if !accepted {
            return self.no(writer, "authentication failed").await;
        }
        self.user = Some(email);
        info!(user = %username, "managesieve authenticated");
        self.ok(writer).await
    }

    async fn list_scripts<W>(&mut self, writer: &mut W) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let Some(email) = self.user.clone() else {
            return self.no(writer, "authentication required").await;
        };
        let names = archive::script_names(&mut self.redis, &email).await?;
        let active = archive::active_script_name(&mut self.redis, &email).await?;
        for name in names {
            if active.as_deref() == Some(name.as_str()) {
                send(writer, &format!("{} ACTIVE\r\n", quote(&name))).await?;
            } else {
                send(writer, &format!("{}\r\n", quote(&name))).await?;
            }
        }
        self.ok(writer).await
    }

    async fn put_script<W>(&mut self, writer: &mut W, args: &[String]) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let Some(email) = self.user.clone() else {
            return self.no(writer, "authentication required").await;
        };
        let Some(name) = args.first() else {
            return self.no(writer, "script name is missing").await;
        };
        let Some(script) = args.get(1) else {
            return self.no(writer, "script is missing").await;
        };
        if !valid_name(name) {
            return self.no(writer, "script name is not valid").await;
        }
        if let Err(error) = check_script(script) {
            return self.no(writer, &error).await;
        }
        archive::save_script(
            &mut self.redis,
            &email,
            name,
            script,
            self.config.archive_ttl as i64,
        )
        .await?;
        self.ok(writer).await
    }

    async fn check<W>(&mut self, writer: &mut W, args: &[String]) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        if self.user.is_none() {
            return self.no(writer, "authentication required").await;
        }
        let Some(script) = args.first() else {
            return self.no(writer, "script is missing").await;
        };
        if let Err(error) = check_script(script) {
            return self.no(writer, &error).await;
        }
        self.ok(writer).await
    }

    async fn set_active<W>(&mut self, writer: &mut W, args: &[String]) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let Some(email) = self.user.clone() else {
            return self.no(writer, "authentication required").await;
        };
        let Some(name) = args.first() else {
            return self.no(writer, "script name is missing").await;
        };
        if !name.is_empty() && !valid_name(name) {
            return self.no(writer, "script name is not valid").await;
        }
        if let Err(error) = archive::set_active_script(
            &mut self.redis,
            &email,
            name,
            self.config.archive_ttl as i64,
        )
        .await
        {
            return self.no(writer, &error.to_string()).await;
        }
        self.ok(writer).await
    }

    async fn delete_script<W>(&mut self, writer: &mut W, args: &[String]) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let Some(email) = self.user.clone() else {
            return self.no(writer, "authentication required").await;
        };
        let Some(name) = args.first() else {
            return self.no(writer, "script name is missing").await;
        };
        if let Err(error) = archive::delete_script(&mut self.redis, &email, name).await {
            return self.no(writer, &error.to_string()).await;
        }
        self.ok(writer).await
    }

    async fn ok<W>(&self, writer: &mut W) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        send(writer, "OK\r\n").await
    }

    async fn no<W>(&self, writer: &mut W, message: &str) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        send(writer, &format!("NO {}\r\n", quote(message))).await
    }
}

fn plain_credentials(encoded: &str) -> Option<(String, String)> {
    let raw = mail_view::base64_decode(encoded.trim())?;
    let mut parts = raw.split(|byte| *byte == 0);
    let first = parts.next()?;
    let second = parts.next()?;
    let (user, password) = match parts.next() {
        Some(password) => (second, password),
        None => (first, second),
    };
    Some((
        String::from_utf8(user.to_vec()).ok()?,
        String::from_utf8(password.to_vec()).ok()?,
    ))
}

fn check_script(script: &str) -> Result<Vec<Action>, String> {
    let cleaned = strip_comments(script);
    let mut chars = cleaned.chars().peekable();
    parse_actions(&mut chars, false)
}

fn parse_actions(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    nested: bool,
) -> Result<Vec<Action>, String> {
    let mut actions = Vec::new();
    loop {
        skip_space(chars);
        match chars.peek() {
            None => {
                if nested {
                    return Err("block is not closed".into());
                }
                break;
            }
            Some('}') => {
                if !nested {
                    return Err("script is not valid".into());
                }
                chars.next();
                break;
            }
            _ => {}
        }
        let word = read_word(chars);
        if word.is_empty() {
            return Err("script is not valid".into());
        }
        match word.to_ascii_lowercase().as_str() {
            "keep" => {
                expect_semicolon(chars, "keep")?;
                actions.push(Action::Keep);
            }
            "discard" => {
                expect_semicolon(chars, "discard")?;
                actions.push(Action::Discard);
            }
            "redirect" => {
                skip_space(chars);
                let address =
                    read_string(chars).ok_or_else(|| "redirect needs an address".to_string())?;
                expect_semicolon(chars, "redirect")?;
                if !address.contains('@') || address.contains([' ', '\r', '\n', '\0']) {
                    return Err("redirect address is not valid".into());
                }
                actions.push(Action::Redirect(address));
            }
            "fileinto" => {
                skip_space(chars);
                let name =
                    read_string(chars).ok_or_else(|| "fileinto needs a folder".to_string())?;
                expect_semicolon(chars, "fileinto")?;
                if archive::canonical_folder(&name).is_none() {
                    return Err("folder name is not usable".into());
                }
                actions.push(Action::FileInto(name));
            }
            "if" => {
                if nested {
                    return Err("nested condition is not supported".into());
                }
                skip_space(chars);
                let test = read_word(chars);
                if !test.eq_ignore_ascii_case("header") {
                    return Err("only a header test is supported".into());
                }
                skip_space(chars);
                let operator = read_word(chars);
                if operator != ":contains" {
                    return Err("only :contains is supported".into());
                }
                skip_space(chars);
                let name =
                    read_string(chars).ok_or_else(|| "header test needs a name".to_string())?;
                skip_space(chars);
                let needle =
                    read_string(chars).ok_or_else(|| "header test needs a value".to_string())?;
                skip_space(chars);
                if chars.next() != Some('{') {
                    return Err("condition needs a block".into());
                }
                let body = parse_actions(chars, true)?;
                actions.push(Action::When { name, needle, body });
            }
            other => return Err(format!("{other} is not supported")),
        }
    }
    Ok(actions)
}

fn evaluate(actions: &[Action], raw: &[u8]) -> Vec<Action> {
    let mut chosen = Vec::new();
    for action in actions {
        match action {
            Action::When { name, needle, body } => {
                if header_contains(raw, name, needle) {
                    chosen.extend(evaluate(body, raw));
                }
            }
            other => chosen.push(other.clone()),
        }
    }
    chosen
}

fn header_contains(raw: &[u8], name: &str, needle: &str) -> bool {
    let text = String::from_utf8_lossy(raw);
    let header = text.split("\r\n\r\n").next().unwrap_or(&text);
    let needle = needle.to_ascii_lowercase();
    for line in header.split("\r\n") {
        let Some((left, right)) = line.split_once(':') else {
            continue;
        };
        if left.trim().eq_ignore_ascii_case(name) && right.to_ascii_lowercase().contains(&needle) {
            return true;
        }
    }
    false
}

fn expect_semicolon(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    command: &str,
) -> Result<(), String> {
    skip_space(chars);
    if chars.next() == Some(';') {
        Ok(())
    } else {
        Err(format!("{command} is not valid"))
    }
}

fn skip_space(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while matches!(chars.peek(), Some(ch) if ch.is_whitespace()) {
        chars.next();
    }
}

fn read_word(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> String {
    let mut word = String::new();
    while matches!(chars.peek(), Some(ch) if ch.is_ascii_alphanumeric() || *ch == ':') {
        if let Some(ch) = chars.next() {
            word.push(ch);
        }
    }
    word
}

fn read_string(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<String> {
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
            return Some(value);
        }
        value.push(ch);
    }
    None
}

fn strip_comments(script: &str) -> String {
    let chars: Vec<char> = script.chars().collect();
    let mut out = String::new();
    let mut index = 0;
    while index < chars.len() {
        let ch = chars[index];
        if ch == '#' {
            index += 1;
            while index < chars.len() && chars[index] != '\n' {
                index += 1;
            }
            if index < chars.len() {
                out.push('\n');
                index += 1;
            }
            continue;
        }
        if ch == '/' && chars.get(index + 1) == Some(&'*') {
            index += 2;
            while index < chars.len() {
                if chars[index] == '*' && chars.get(index + 1) == Some(&'/') {
                    index += 2;
                    break;
                }
                index += 1;
            }
            continue;
        }
        out.push(ch);
        index += 1;
    }
    out
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.')
}

fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

fn split_literal(line: &str) -> (&str, Option<(usize, bool)>) {
    let Some(start) = line.rfind('{') else {
        return (line, None);
    };
    let token = &line[start..];
    if !token.ends_with('}') {
        return (line, None);
    }
    let body = &token[1..token.len() - 1];
    let nonsync = body.ends_with('+');
    let number = if nonsync {
        &body[..body.len() - 1]
    } else {
        body
    };
    let Ok(len) = number.parse::<usize>() else {
        return (line, None);
    };
    (line[..start].trim_end(), Some((len, nonsync)))
}

fn parse_args(line: &str) -> Vec<String> {
    let mut chars = line.chars().peekable();
    let mut args = Vec::new();
    loop {
        while matches!(chars.peek(), Some(' ' | '\t')) {
            chars.next();
        }
        if chars.peek().is_none() {
            break;
        }
        if chars.peek() == Some(&'"') {
            chars.next();
            let mut value = String::new();
            while let Some(ch) = chars.next() {
                if ch == '\\' {
                    if let Some(escaped) = chars.next() {
                        value.push(escaped);
                    }
                    continue;
                }
                if ch == '"' {
                    break;
                }
                value.push(ch);
            }
            args.push(value);
        } else {
            let mut value = String::new();
            while let Some(ch) = chars.peek().copied() {
                if ch.is_whitespace() {
                    break;
                }
                chars.next();
                value.push(ch);
            }
            if !value.is_empty() {
                args.push(value);
            }
        }
    }
    args
}

async fn send<W>(writer: &mut W, text: &str) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer
        .write_all(text.as_bytes())
        .await
        .context("write managesieve")?;
    writer.flush().await.context("flush managesieve")?;
    Ok(())
}
