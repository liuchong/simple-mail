use std::env;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::ExitCode;
use std::time::Duration;

const EXAMPLE_LIST: &str = "SIMPLE_MAIL_URL=http://127.0.0.1:8080 SIMPLE_MAIL_TOKEN=TOKEN SIMPLE_MAIL_EMAIL=user@example.com simple-mail list";
const EXAMPLE_SHOW: &str = "SIMPLE_MAIL_URL=http://127.0.0.1:8080 SIMPLE_MAIL_TOKEN=TOKEN SIMPLE_MAIL_EMAIL=user@example.com simple-mail show MESSAGE_ID";
const EXAMPLE_SEND: &str = "SIMPLE_MAIL_URL=http://127.0.0.1:8080 SIMPLE_MAIL_TOKEN=TOKEN SIMPLE_MAIL_EMAIL=user@example.com simple-mail send --to dest@example.com --subject Hello --text 'Plain text body'";
const EXAMPLE_FLAG: &str = "SIMPLE_MAIL_URL=http://127.0.0.1:8080 SIMPLE_MAIL_TOKEN=TOKEN SIMPLE_MAIL_EMAIL=user@example.com simple-mail flag MESSAGE_ID '\\Seen'";

fn main() -> ExitCode {
    match dispatch(&env::args().skip(1).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
    }
}

fn dispatch(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None | Some("--help") | Some("-h") => {
            println!("{}", root_help());
            Ok(())
        }
        Some("list") => list(&args[1..]),
        Some("show") => show(&args[1..]),
        Some("send") => send(&args[1..]),
        Some("flag") => flag(&args[1..]),
        Some(other) => Err(format!("Unknown command {other}.\n{}", root_help())),
    }
}

fn root_help() -> String {
    format!(
        "\
simple-mail reads and sends mail through the HTTP API. It does not connect to Redis.

Set SIMPLE_MAIL_URL, SIMPLE_MAIL_TOKEN, and SIMPLE_MAIL_EMAIL. Help never prints their values.
SIMPLE_MAIL_URL is an http:// address. SIMPLE_MAIL_TOKEN is the Bearer token. SIMPLE_MAIL_EMAIL is the mailbox.

Commands: list, show, send, flag. Each command accepts --help.

Example:
{EXAMPLE_LIST}"
    )
}

fn list(args: &[String]) -> Result<(), String> {
    if help_requested(args) {
        println!(
            "\
List archived messages for SIMPLE_MAIL_EMAIL. Standard output is the API JSON.
Set SIMPLE_MAIL_URL, SIMPLE_MAIL_TOKEN, and SIMPLE_MAIL_EMAIL.

Example:
{EXAMPLE_LIST}"
        );
        return Ok(());
    }
    if !args.is_empty() {
        return Err(format!("list takes no arguments.\n{EXAMPLE_LIST}"));
    }
    let (base, token, email) = account()?;
    let body = http(
        &base,
        &token,
        "GET",
        &format!("/v1/inbox?email={}", encode(&email)),
        None,
    )?;
    println!("{body}");
    Ok(())
}

fn show(args: &[String]) -> Result<(), String> {
    if help_requested(args) {
        println!(
            "\
Show one archived message. Pass the id from list. Standard output is the API JSON.
Set SIMPLE_MAIL_URL, SIMPLE_MAIL_TOKEN, and SIMPLE_MAIL_EMAIL.

Example:
{EXAMPLE_SHOW}"
        );
        return Ok(());
    }
    let Some(id) = args.first() else {
        return Err(format!("show needs a message id.\n{EXAMPLE_SHOW}"));
    };
    if args.len() != 1 {
        return Err(format!("show takes one message id.\n{EXAMPLE_SHOW}"));
    }
    let (base, token, email) = account()?;
    let body = http(
        &base,
        &token,
        "GET",
        &format!(
            "/v1/email/message?email={}&id={}",
            encode(&email),
            encode(id)
        ),
        None,
    )?;
    println!("{body}");
    Ok(())
}

fn send(args: &[String]) -> Result<(), String> {
    if help_requested(args) {
        println!(
            "\
Send a plain text message from SIMPLE_MAIL_EMAIL. Standard output is the API JSON.
A local recipient returns an id. An outside recipient returns a null id.
Set SIMPLE_MAIL_URL, SIMPLE_MAIL_TOKEN, and SIMPLE_MAIL_EMAIL.

Example:
{EXAMPLE_SEND}"
        );
        return Ok(());
    }
    let fields = paired(args)?;
    let Some(to) = fields
        .iter()
        .find(|(key, _)| key == "--to")
        .map(|(_, value)| value.clone())
    else {
        return Err(format!("send needs --to.\n{EXAMPLE_SEND}"));
    };
    let Some(subject) = fields
        .iter()
        .find(|(key, _)| key == "--subject")
        .map(|(_, value)| value.clone())
    else {
        return Err(format!("send needs --subject.\n{EXAMPLE_SEND}"));
    };
    let Some(text) = fields
        .iter()
        .find(|(key, _)| key == "--text")
        .map(|(_, value)| value.clone())
    else {
        return Err(format!("send needs --text.\n{EXAMPLE_SEND}"));
    };
    let (base, token, email) = account()?;
    let payload = serde_json::json!({
        "from": email,
        "to": to,
        "subject": subject,
        "text": text,
    })
    .to_string();
    let body = http(&base, &token, "POST", "/v1/email/send", Some(payload))?;
    println!("{body}");
    Ok(())
}

fn flag(args: &[String]) -> Result<(), String> {
    if help_requested(args) {
        println!(
            "\
Replace the flags on one message. Later flags are the whole set.
Allowed names are \\Seen, \\Answered, \\Flagged, \\Deleted, and \\Draft.
Set SIMPLE_MAIL_URL, SIMPLE_MAIL_TOKEN, and SIMPLE_MAIL_EMAIL.

Example:
{EXAMPLE_FLAG}"
        );
        return Ok(());
    }
    let Some(id) = args.first() else {
        return Err(format!(
            "flag needs a message id and at least one flag.\n{EXAMPLE_FLAG}"
        ));
    };
    if args.len() < 2 {
        return Err(format!("flag needs at least one flag.\n{EXAMPLE_FLAG}"));
    }
    let (base, token, email) = account()?;
    let payload = serde_json::json!({
        "email": email,
        "id": id,
        "flags": &args[1..],
    })
    .to_string();
    let body = http(&base, &token, "POST", "/v1/email/flag", Some(payload))?;
    println!("{body}");
    Ok(())
}

fn help_requested(args: &[String]) -> bool {
    args.iter().any(|arg| arg == "--help" || arg == "-h")
}

fn paired(args: &[String]) -> Result<Vec<(String, String)>, String> {
    let mut pairs = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let key = &args[index];
        if !key.starts_with("--") {
            return Err(format!("Unexpected argument {key}.\n{EXAMPLE_SEND}"));
        }
        let Some(value) = args.get(index + 1) else {
            return Err(format!("{key} needs a value.\n{EXAMPLE_SEND}"));
        };
        if value.starts_with("--") {
            return Err(format!("{key} needs a value.\n{EXAMPLE_SEND}"));
        }
        pairs.push((key.clone(), value.clone()));
        index += 2;
    }
    Ok(pairs)
}

fn account() -> Result<(String, String, String), String> {
    let url = env::var("SIMPLE_MAIL_URL").unwrap_or_default();
    let token = env::var("SIMPLE_MAIL_TOKEN").unwrap_or_default();
    let email = env::var("SIMPLE_MAIL_EMAIL").unwrap_or_default();
    if url.is_empty() || token.is_empty() || email.is_empty() {
        return Err(format!(
            "Set SIMPLE_MAIL_URL, SIMPLE_MAIL_TOKEN, and SIMPLE_MAIL_EMAIL before running a command. This message does not print their values.\n{EXAMPLE_LIST}"
        ));
    }
    Ok((url, token, email))
}

fn http(
    base: &str,
    token: &str,
    method: &str,
    path_and_query: &str,
    body: Option<String>,
) -> Result<String, String> {
    let target = parse_http_url(base)?;
    let path = join_path(&target.path, path_and_query);
    let mut stream = TcpStream::connect((target.host.as_str(), target.port)).map_err(|_| {
        format!(
            "Could not connect to SIMPLE_MAIL_URL at {}:{}",
            target.host, target.port
        )
    })?;
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .map_err(|_| "Could not set a read timeout".to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(20)))
        .map_err(|_| "Could not set a write timeout".to_string())?;
    let host = if target.port == 80 {
        target.host.clone()
    } else {
        format!("{}:{}", target.host, target.port)
    };
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if let Some(body) = &body {
        request.push_str("Content-Type: application/json\r\n");
        request.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    } else {
        request.push_str("\r\n");
    }
    stream
        .write_all(request.as_bytes())
        .map_err(|_| "Could not write the HTTP request".to_string())?;
    let mut reader = BufReader::new(stream);
    let mut status = String::new();
    reader
        .read_line(&mut status)
        .map_err(|_| "Could not read the HTTP status".to_string())?;
    let code = status
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| "HTTP status was empty".to_string())?;
    let mut length = None;
    loop {
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|_| "Could not read an HTTP header".to_string())?;
        if line.is_empty() || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse().ok();
        }
    }
    let length = length.ok_or_else(|| "HTTP response has no content length".to_string())?;
    let mut bytes = vec![0; length];
    reader
        .read_exact(&mut bytes)
        .map_err(|_| "Could not read the HTTP body".to_string())?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    if !code.starts_with('2') {
        return Err(text);
    }
    Ok(text)
}

struct HttpUrl {
    host: String,
    port: u16,
    path: String,
}

fn parse_http_url(value: &str) -> Result<HttpUrl, String> {
    let Some(rest) = value.trim().strip_prefix("http://") else {
        return Err(
            "SIMPLE_MAIL_URL must start with http://. This client does not connect to Redis."
                .to_string(),
        );
    };
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    if authority.is_empty() {
        return Err("SIMPLE_MAIL_URL has no host".to_string());
    }
    let (host, port) = if let Some((host, port)) = authority.rsplit_once(':') {
        let port = port
            .parse()
            .map_err(|_| "SIMPLE_MAIL_URL has an invalid port".to_string())?;
        (host.to_string(), port)
    } else {
        (authority.to_string(), 80)
    };
    if host.is_empty() {
        return Err("SIMPLE_MAIL_URL has no host".to_string());
    }
    Ok(HttpUrl {
        host,
        port,
        path: if path.is_empty() {
            "/".to_string()
        } else {
            format!("/{path}")
        },
    })
}

fn join_path(base: &str, suffix: &str) -> String {
    let base = base.trim_end_matches('/');
    if base.is_empty() {
        suffix.to_string()
    } else {
        format!("{base}{suffix}")
    }
}

fn encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}
