use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_simple-mail"))
}

fn output(mut command: Command) -> std::process::Output {
    command.output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn cli_help_names_the_variables_and_includes_examples() {
    for args in [
        vec!["--help"],
        vec!["list", "--help"],
        vec!["show", "--help"],
        vec!["send", "--help"],
        vec!["flag", "--help"],
    ] {
        let mut command = cli();
        command.args(&args);
        command.env("SIMPLE_MAIL_TOKEN", "secret-cli-token");
        command.env("SIMPLE_MAIL_EMAIL", "secret-user@box.test");
        let result = output(command);
        let combined = format!("{}{}", text(&result.stdout), text(&result.stderr));
        assert!(result.status.success(), "{args:?} {combined}");
        assert!(
            combined.contains("SIMPLE_MAIL_URL")
                && combined.contains("SIMPLE_MAIL_TOKEN")
                && combined.contains("SIMPLE_MAIL_EMAIL")
                && combined.contains("simple-mail"),
            "{args:?} help is missing the example: {combined}"
        );
        assert!(
            !combined.contains("secret-cli-token") && !combined.contains("secret-user@box.test"),
            "{args:?} printed an environment value: {combined}"
        );
    }

    let mut missing_cmd = cli();
    missing_cmd
        .arg("list")
        .env_remove("SIMPLE_MAIL_TOKEN")
        .env_remove("SIMPLE_MAIL_EMAIL");
    let missing = output(missing_cmd);
    let missing_text = format!("{}{}", text(&missing.stdout), text(&missing.stderr));
    assert!(!missing.status.success(), "{missing_text}");
    assert!(
        missing_text.contains("SIMPLE_MAIL_TOKEN") && missing_text.contains("SIMPLE_MAIL_EMAIL"),
        "{missing_text}"
    );
}

#[test]
fn cli_lists_shows_sends_and_flags_without_redis() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let api_port = listener.local_addr().unwrap().port();
    drop(listener);
    let (relay, received) = spawn_mock();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let email = format!("cli-{nanos}@box.test");
    let mut server = Command::new(env!("CARGO_BIN_EXE_simple-mail-server"));
    server
        .env_clear()
        .env("MAIL_DOMAIN", "box.test")
        .env("API_TOKEN", "test-token")
        .env(
            "REDIS_URL",
            std::env::var("SIMPLE_MAIL_TEST_REDIS_URL")
                .unwrap_or_else(|_| "redis://127.0.0.1:6379/15".into()),
        )
        .env("API_BIND", format!("127.0.0.1:{api_port}"))
        .env("SMTP_BIND", "127.0.0.1:0")
        .env("LMTP_BIND", "127.0.0.1:0")
        .env("SUBMISSION_BIND", "127.0.0.1:0")
        .env("SUBMISSION_TLS_BIND", "127.0.0.1:0")
        .env("IMAP_BIND", "127.0.0.1:0")
        .env("POP3_BIND", "127.0.0.1:0")
        .env("MANAGESIEVE_BIND", "127.0.0.1:0")
        .env("OUTBOUND_SMARTHOST", relay.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut server = server.spawn().unwrap();
    let server = scopeguard(&mut server);
    wait_for_port(api_port);

    let base = format!("http://127.0.0.1:{api_port}");
    let sent = run_cli(
        &base,
        &email,
        &[
            "send",
            "--to",
            &email,
            "--subject",
            "Local",
            "--text",
            "local body",
        ],
    );
    let sent_json: serde_json::Value = serde_json::from_str(&sent).unwrap();
    let id = sent_json["id"].as_str().unwrap();

    let listed = run_cli(&base, &email, &["list"]);
    let listed_json: serde_json::Value = serde_json::from_str(&listed).unwrap();
    assert!(listed_json["messages"]
        .as_array()
        .unwrap()
        .iter()
        .any(|message| message["id"] == id && message["subject"] == "Local"));

    let shown = run_cli(&base, &email, &["show", id]);
    let shown_json: serde_json::Value = serde_json::from_str(&shown).unwrap();
    assert_eq!(shown_json["message"]["plain"], "local body\r\n");

    let flagged = run_cli(&base, &email, &["flag", id, r"\Seen"]);
    let flagged_json: serde_json::Value = serde_json::from_str(&flagged).unwrap();
    assert!(flagged_json["flags"]
        .as_array()
        .unwrap()
        .iter()
        .any(|flag| flag == r"\Seen"));
    let listed_again = run_cli(&base, &email, &["list"]);
    let listed_again: serde_json::Value = serde_json::from_str(&listed_again).unwrap();
    assert!(listed_again["messages"]
        .as_array()
        .unwrap()
        .iter()
        .any(|message| message["id"] == id
            && message["flags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|flag| flag == r"\Seen")));

    let foreign = run_cli(
        &base,
        &email,
        &[
            "send",
            "--to",
            "user@other.test",
            "--subject",
            "Foreign",
            "--text",
            "foreign body",
        ],
    );
    let foreign_json: serde_json::Value = serde_json::from_str(&foreign).unwrap();
    assert!(foreign_json["id"].is_null());
    let delivered_bytes = received.lock().unwrap().clone();
    let delivered = String::from_utf8_lossy(&delivered_bytes);
    assert!(delivered.contains("Subject: Foreign\r\n"), "{delivered}");
    assert!(delivered.contains("foreign body"), "{delivered}");
    drop(server);
}

fn run_cli(base: &str, email: &str, args: &[&str]) -> String {
    let mut command = cli();
    command.args(args);
    command.env("SIMPLE_MAIL_URL", base);
    command.env("SIMPLE_MAIL_TOKEN", "test-token");
    command.env("SIMPLE_MAIL_EMAIL", email);
    command.env("REDIS_URL", "redis://127.0.0.1:1");
    let result = output(command);
    let stdout = text(&result.stdout);
    let stderr = text(&result.stderr);
    assert!(result.status.success(), "{args:?} {stderr} {stdout}");
    assert!(!stderr.contains("test-token"), "{stderr}");
    stdout
}

fn wait_for_port(port: u16) {
    let addr = format!("127.0.0.1:{port}");
    for _ in 0..50 {
        if std::net::TcpStream::connect(&addr).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("API did not listen on {addr}");
}

fn spawn_mock() -> (std::net::SocketAddr, Arc<Mutex<Vec<u8>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let received = Arc::new(Mutex::new(Vec::new()));
    let slot = received.clone();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);
        writer.write_all(b"220 mock ESMTP\r\n").unwrap();
        let _ = read_line(&mut reader);
        writer.write_all(b"250 OK\r\n").unwrap();
        let _ = read_line(&mut reader);
        writer.write_all(b"250 2.1.0 OK\r\n").unwrap();
        let _ = read_line(&mut reader);
        writer.write_all(b"250 2.1.5 OK\r\n").unwrap();
        let _ = read_line(&mut reader);
        writer
            .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
            .unwrap();
        let body = read_data(&mut reader);
        *slot.lock().unwrap() = body;
        writer.write_all(b"250 2.0.0 OK\r\n").unwrap();
    });
    (addr, received)
}

fn read_line(reader: &mut BufReader<std::net::TcpStream>) -> String {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    line
}

fn read_data(reader: &mut BufReader<std::net::TcpStream>) -> Vec<u8> {
    let mut raw = Vec::new();
    loop {
        let line = read_line(reader);
        if line == ".\r\n" {
            break;
        }
        if let Some(rest) = line.strip_prefix('.') {
            raw.extend_from_slice(rest.as_bytes());
        } else {
            raw.extend_from_slice(line.as_bytes());
        }
    }
    raw
}

struct ServerGuard<'a> {
    child: &'a mut std::process::Child,
}

impl Drop for ServerGuard<'_> {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn scopeguard(child: &mut std::process::Child) -> ServerGuard<'_> {
    ServerGuard { child }
}

#[test]
fn server_requires_an_explicit_api_token() {
    for value in [None, Some("  ")] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_simple-mail-server"));
        cmd.env_clear();
        if let Some(token) = value {
            cmd.env("API_TOKEN", token);
        }
        let result = cmd.output().unwrap();
        assert!(!result.status.success());
        assert!(text(&result.stderr).contains("API_TOKEN is required"));
    }
}

#[test]
fn smtp_delivery_exposes_only_the_current_code_to_authenticated_http_clients() {
    let api = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let smtp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let api_addr = api.local_addr().unwrap();
    let smtp_addr = smtp.local_addr().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_simple-mail-server"));
    cmd.env_clear()
        .env("MAIL_DOMAIN", "mail.example.test")
        .env("API_TOKEN", "integration-token")
        .env(
            "REDIS_URL",
            std::env::var("SIMPLE_MAIL_TEST_REDIS_URL")
                .unwrap_or_else(|_| "redis://127.0.0.1:6379/15".into()),
        )
        .env("API_BIND", api_addr.to_string())
        .env("SMTP_BIND", smtp_addr.to_string())
        .env("OUTBOUND_SMARTHOST", "127.0.0.1:1")
        .stdout(Stdio::null());
    for name in [
        "LMTP_BIND",
        "SUBMISSION_BIND",
        "IMAP_BIND",
        "POP3_BIND",
        "MANAGESIEVE_BIND",
    ] {
        cmd.env(name, "127.0.0.1:0");
    }
    drop((smtp, api));
    let mut process = cmd.spawn().unwrap();
    let _guard = scopeguard(&mut process);
    wait_for_port(api_addr.port());
    wait_for_port(smtp_addr.port());
    let email = format!("smoke-{}@mail.example.test", uuid::Uuid::new_v4().simple());
    let query = |token: &str| {
        use std::io::Read;
        let mut stream = std::net::TcpStream::connect(api_addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        write!(stream,"GET /v1/code?email={email} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n").unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
    };
    assert!(query("wrong").starts_with("HTTP/1.1 401"));
    for code in ["162738", "294051"] {
        let mut stream = std::net::TcpStream::connect(smtp_addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        for (line,expected) in [
            (String::new(),"220"),
            ("HELO sender.example.test\r\n".into(),"250"),
            ("MAIL FROM:<hello@example.test>\r\n".into(),"250"),
            (format!("RCPT TO:<{email}>\r\n"),"250"),
            ("DATA\r\n".into(),"354"),
            (format!("From: hello@example.test\r\nTo: {email}\r\nSubject: Login\r\n\r\nYour code: {code}\r\n.\r\n"),"250"),
            ("QUIT\r\n".into(),"221"),
        ] {
            stream.write_all(line.as_bytes()).unwrap();
            let reply=read_line(&mut reader);
            assert!(reply.starts_with(expected),"{reply}");
        }
        let response = query("integration-token");
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let body: serde_json::Value =
            serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(body["code"], code);
        assert_eq!(body["email"], email);
    }
}
