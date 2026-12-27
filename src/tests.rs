use super::*;
use crate::api::{mcp::*, *};
use crate::settings::load_tls_server;
use crate::smtp::{content::*, *};
use axum::{
    body::Body,
    http::{Request, StatusCode},
    middleware, Router,
};
use mailparse::parse_mail;
use redis::AsyncCommands;
use rmcp::transport::streamable_http_server::{
    session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
};
use std::collections::HashMap;
use tokio::io::{AsyncBufReadExt, AsyncReadExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::{
    io::{AsyncBufRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
};
use tower::ServiceExt;

#[test]
fn test_split_command() {
    assert_eq!(
        split_command("EHLO client.example.com"),
        ("EHLO".into(), "client.example.com")
    );
    assert_eq!(split_command("QUIT"), ("QUIT".into(), ""));
    assert_eq!(
        split_command("MAIL FROM:<sender@example.com>"),
        ("MAIL".into(), "FROM:<sender@example.com>")
    );
}

#[test]
fn test_extract_angle_addr() {
    assert_eq!(
        extract_angle_addr("FROM:<sender@example.com>"),
        Some("sender@example.com")
    );
    assert_eq!(
        extract_angle_addr("TO:<recipient@box.test>"),
        Some("recipient@box.test")
    );
    assert_eq!(extract_angle_addr("NO ANGLE"), None);
    assert_eq!(extract_angle_addr("<>"), Some(""));
}

#[test]
fn test_extract_code_6digit() {
    let patterns = vec![
        Regex::new(r"\b\d{6}\b").unwrap(),
        Regex::new(r"\b\d{4}\b").unwrap(),
    ];
    assert_eq!(
        extract_code("Your code is 123456", &patterns),
        Some("123456".into())
    );
    assert_eq!(
        extract_code("Code: 987654", &patterns),
        Some("987654".into())
    );
}

#[test]
fn test_extract_code_4digit() {
    let patterns = vec![
        Regex::new(r"\b\d{6}\b").unwrap(),
        Regex::new(r"\b\d{4}\b").unwrap(),
    ];
    assert_eq!(
        extract_code("Your code is 1234", &patterns),
        Some("1234".into())
    );
}

#[test]
fn test_extract_code_none() {
    let patterns = vec![Regex::new(r"\b\d{6}\b").unwrap()];
    assert_eq!(extract_code("No code here", &patterns), None);
    assert_eq!(extract_code("", &patterns), None);
}

#[test]
fn test_extract_code_with_prefix() {
    let patterns = vec![
        Regex::new(r"(?i)code[:\s]+(\d+)").unwrap(),
        Regex::new(r"\b\d{6}\b").unwrap(),
    ];
    assert_eq!(
        extract_code("code: 123456", &patterns),
        Some("123456".into())
    );
    assert_eq!(
        extract_code("verification: 654321", &patterns),
        Some("654321".into())
    );
}

#[test]
fn test_strip_html() {
    assert_eq!(strip_html("<p>Hello World</p>"), "Hello World");
    assert_eq!(strip_html("<div><span>123</span></div>"), "123");
    assert_eq!(strip_html("Plain text"), "Plain text");
}

#[test]
fn test_extract_body_nested_multipart_related() {
    let raw = concat!(
        "From: noreply@example.test\r\n",
        "To: test@mail.example.test\r\n",
        "Subject: Verification-Code\r\n",
        "Content-Type: multipart/related; boundary=outer\r\n",
        "\r\n",
        "--outer\r\n",
        "Content-Type: multipart/alternative; boundary=inner\r\n",
        "\r\n",
        "--inner\r\n",
        "Content-Transfer-Encoding: quoted-printable\r\n",
        "Content-Type: text/plain; charset=UTF-8\r\n",
        "\r\n",
        "Your verification code\r\n",
        "\r\n",
        "  123456\r\n",
        "\r\n",
        "Valid for 5 minutes.\r\n",
        "--inner\r\n",
        "Content-Type: text/html; charset=UTF-8\r\n",
        "\r\n",
        "<p>Your verification code</p><p>123456</p>\r\n",
        "--inner--\r\n",
        "--outer--\r\n",
    );
    let parsed = parse_mail(raw.as_bytes()).unwrap();
    let body = extract_body(&parsed);
    let patterns = vec![Regex::new(r"\b\d{6}\b").unwrap()];

    assert!(body.contains("Your verification code"));
    assert_eq!(extract_code(&body, &patterns), Some("123456".to_string()));
}

#[test]
fn test_is_domain_match() {
    assert!(is_domain_match("user@box.test", "box.test"));
    assert!(!is_domain_match("user@away.test", "box.test"));
    assert!(is_domain_match("USER@BOX.TEST", "box.test"));
}

#[test]
fn test_validate_batch_request_empty_emails() {
    assert_eq!(
        validate_batch_request(&[], "none", 10, "box.test"),
        Err(("invalid_request", "emails cannot be empty"))
    );
}

#[test]
fn test_validate_batch_request_too_many_emails() {
    let emails: Vec<String> = (0..51).map(|i| format!("user{}@box.test", i)).collect();
    let emails_ref: Vec<&str> = emails.iter().map(|e| e.as_str()).collect();
    assert_eq!(
        validate_batch_request(&emails_ref, "none", 10, "box.test"),
        Err(("invalid_request", "emails cannot exceed 50"))
    );
}

#[test]
fn test_validate_batch_request_invalid_wait_mode() {
    assert_eq!(
        validate_batch_request(&["a@box.test"], "fast", 10, "box.test"),
        Err(("invalid_request", "invalid wait_mode"))
    );
}

#[test]
fn test_validate_batch_request_timeout_too_large() {
    assert_eq!(
        validate_batch_request(&["a@box.test"], "any", 61, "box.test"),
        Err(("invalid_request", "timeout_seconds cannot exceed 60"))
    );
}

#[test]
fn test_validate_batch_request_invalid_domain() {
    assert_eq!(
        validate_batch_request(&["a@away.test"], "none", 10, "box.test"),
        Err((
            "invalid_email",
            "Email must belong to the configured domain"
        ))
    );
}

#[test]
fn test_validate_batch_request_valid() {
    assert!(validate_batch_request(&["a@box.test", "b@box.test"], "any", 30, "box.test").is_ok());
}

#[test]
fn test_should_return_none() {
    assert!(should_return("none", 0, 5));
    assert!(should_return("none", 3, 5));
    assert!(should_return("none", 5, 5));
}

#[test]
fn test_should_return_any() {
    assert!(!should_return("any", 0, 5));
    assert!(should_return("any", 1, 5));
    assert!(should_return("any", 5, 5));
}

#[test]
fn test_should_return_all() {
    assert!(!should_return("all", 0, 5));
    assert!(!should_return("all", 3, 5));
    assert!(should_return("all", 5, 5));
}

#[test]
fn test_batch_code_request_timeout_default() {
    let req: BatchCodeRequest =
        serde_json::from_str(r#"{"emails":["a@box.test"],"wait_mode":"none"}"#).unwrap();
    assert_eq!(req.timeout_seconds, None);
}

#[test]
fn test_batch_code_request_timeout_provided() {
    let req: BatchCodeRequest = serde_json::from_str(
        r#"{"emails":["a@box.test"],"wait_mode":"none","timeout_seconds":25}"#,
    )
    .unwrap();
    assert_eq!(req.timeout_seconds, Some(25));
}

#[test]
fn test_mcp_tool_names_are_stable() {
    let tools = mcp_tool_definitions();
    let names: Vec<&str> = tools.iter().map(|tool| tool.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "generate_email",
            "get_code",
            "get_codes",
            "get_email_body",
            "get_email_raw",
            "health"
        ]
    );
}

fn mcp_router(state: Arc<ApiState>) -> Router {
    let token = state.config.api_token.clone();
    let domain = state.config.domain.clone();
    let service_state = state.clone();
    let service = StreamableHttpService::new(
        move || Ok(MailTools::new(service_state.clone())),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default()
            .with_stateful_mode(false)
            .with_json_response(true)
            .with_allowed_hosts(mcp_allowed_hosts(&domain)),
    );
    Router::new()
        .nest_service("/", service)
        .route_layer(middleware::from_fn_with_state(token, mcp_auth_middleware))
}

async fn mcp_rpc(
    state: Arc<ApiState>,
    method: &str,
    params: Option<serde_json::Value>,
) -> serde_json::Value {
    let mut message = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
    });
    if let Some(params) = params {
        message["params"] = params;
    }
    let response = mcp_router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header("host", "127.0.0.1")
                .header("authorization", "Bearer test-token")
                .header("content-type", "application/json")
                .header("accept", "application/json, text/event-stream")
                .body(Body::from(message.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert_eq!(status, StatusCode::OK, "{text}");
    serde_json::from_str(&text).unwrap()
}

fn mcp_step_error(response: &serde_json::Value) -> serde_json::Value {
    let text = response["result"]["content"]
        .as_array()
        .and_then(|items| items.first())
        .and_then(|item| item["text"].as_str())
        .or_else(|| response["error"]["message"].as_str())
        .unwrap_or("");
    serde_json::from_str(text).unwrap_or(serde_json::Value::Null)
}

#[tokio::test]
async fn mcp_guide_explains_tools_and_names_the_next_step() {
    let state = Arc::new(ApiState {
        config: test_config(50),
        redis: test_redis().await,
        stats: Arc::new(Stats::default()),
    });
    let listed = mcp_rpc(state.clone(), "tools/list", None).await;
    let tools = listed["result"]["tools"].as_array().expect("tools/list");
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    for name in [
        "generate_email",
        "get_code",
        "get_codes",
        "get_email_body",
        "get_email_raw",
        "health",
    ] {
        assert!(names.contains(&name), "missing {name}");
    }
    for tool in tools {
        let description = tool["description"].as_str().unwrap_or("");
        let name = tool["name"].as_str().unwrap_or("");
        assert!(
            description.contains("When:")
                && description.contains("Success:")
                && description.contains("Failure:")
                && description.contains("Next:"),
            "{name} description is not self-explanatory: {description}"
        );
        if name == "mail_send" {
            assert!(
                description.contains("digest")
                    && description.contains("does not send again")
                    && description.contains("mail_send"),
                "{description}"
            );
        }
        if let Some(properties) = tool["inputSchema"]["properties"].as_object() {
            for (field, schema) in properties {
                assert!(
                    schema["description"]
                        .as_str()
                        .is_some_and(|text| !text.is_empty()),
                    "{name}.{field} has no schema description"
                );
            }
        }
    }

    let info = mcp_rpc(
        state.clone(),
        "initialize",
        Some(serde_json::json!({
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "learner", "version": "0"}
        })),
    )
    .await;
    let instructions = info["result"]["instructions"].as_str().unwrap_or("");
    assert!(
        instructions.contains("mail://guide") && instructions.contains("next_tool"),
        "{instructions}"
    );

    let resources = mcp_rpc(state.clone(), "resources/list", None).await;
    let empty = Vec::new();
    let uris: Vec<&str> = resources["result"]["resources"]
        .as_array()
        .unwrap_or(&empty)
        .iter()
        .filter_map(|resource| resource["uri"].as_str())
        .collect();
    assert!(
        uris.contains(&"mail://guide"),
        "resources/list = {resources}"
    );

    let guide = mcp_rpc(
        state.clone(),
        "resources/read",
        Some(serde_json::json!({"uri": "mail://guide"})),
    )
    .await;
    let text = guide["result"]["contents"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        text.contains("mail_list") && text.contains("mail_get") && text.contains("mail_send"),
        "guide = {text}"
    );
    assert!(
        text.contains("\"email\"") && text.contains("\"text\""),
        "{text}"
    );

    let missing = mcp_rpc(
        state,
        "tools/call",
        Some(serde_json::json!({
            "name": "get_code",
            "arguments": {}
        })),
    )
    .await;
    let payload = mcp_step_error(&missing);
    assert!(payload["code"].is_string(), "{missing}");
    assert!(payload["message"].is_string(), "{missing}");
    assert_eq!(payload["next_tool"], "generate_email", "{missing}");
}

fn guide_examples(text: &str) -> Vec<serde_json::Value> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("{\"name\"") {
        let slice = &rest[start..];
        let mut end = None;
        let mut depth = 0;
        for (index, ch) in slice.char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(index);
                        break;
                    }
                }
                _ => {}
            }
        }
        if let Some(end) = end {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(&slice[..=end]) {
                if value.get("name").is_some() && value.get("arguments").is_some() {
                    found.push(value);
                }
            }
            rest = &rest[start + end + 1..];
        } else {
            break;
        }
    }
    found
}

fn guide_example<'a>(
    examples: &'a [serde_json::Value],
    tool_names: &[&str],
    pred: impl Fn(&serde_json::Value) -> bool,
) -> &'a serde_json::Value {
    examples
        .iter()
        .find(|example| {
            example["name"]
                .as_str()
                .is_some_and(|name| tool_names.contains(&name))
                && pred(&example["arguments"])
        })
        .expect("guide example")
}

fn rewrite_guide_args(
    arguments: &serde_json::Value,
    email: &str,
    id: Option<&str>,
    recipient: Option<&str>,
    subject: Option<&str>,
    text: Option<&str>,
) -> serde_json::Value {
    let mut args = arguments.clone();
    let Some(object) = args.as_object_mut() else {
        return args;
    };
    for (key, value) in object.iter_mut() {
        if value.as_str() == Some("user@example.com") {
            *value = serde_json::json!(email);
        }
        if value.as_str() == Some("dest@example.com") {
            if let Some(recipient) = recipient {
                *value = serde_json::json!(recipient);
            }
        }
        if value.as_str() == Some("MESSAGE_ID") {
            if let Some(id) = id {
                *value = serde_json::json!(id);
            }
        }
        if key == "subject" {
            if let Some(subject) = subject {
                *value = serde_json::json!(subject);
            }
        }
        if key == "text" {
            if let Some(text) = text {
                *value = serde_json::json!(text);
            }
        }
    }
    args
}

async fn mcp_call(
    state: Arc<ApiState>,
    name: &str,
    arguments: serde_json::Value,
) -> serde_json::Value {
    mcp_rpc(
        state,
        "tools/call",
        Some(serde_json::json!({
            "name": name,
            "arguments": arguments,
        })),
    )
    .await
}

#[tokio::test]
async fn mcp_learner_lists_reads_and_sends_from_the_guide() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = listener.local_addr().unwrap();
    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    let slot = received.clone();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        writer.write_all(b"220 mock ESMTP\r\n").await.unwrap();
        let _ = read_mock_line(&mut reader).await;
        writer.write_all(b"250 OK\r\n").await.unwrap();
        let _ = read_mock_line(&mut reader).await;
        writer.write_all(b"250 2.1.0 OK\r\n").await.unwrap();
        let _ = read_mock_line(&mut reader).await;
        writer.write_all(b"250 2.1.5 OK\r\n").await.unwrap();
        let _ = read_mock_line(&mut reader).await;
        writer
            .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
            .await
            .unwrap();
        let body = read_mock_data(&mut reader).await;
        *slot.lock().unwrap() = body;
        writer.write_all(b"250 2.0.0 OK\r\n").await.unwrap();
    });

    let mut config = test_config(50);
    config.outbound_smarthost = Some(relay);
    let state = Arc::new(ApiState {
        config: config.clone(),
        redis: test_redis().await,
        stats: Arc::new(Stats::default()),
    });
    let local = format!("learner-{}@box.test", uuid::Uuid::new_v4().simple());
    let seeded = format!(
        "From: Sender <sender@box.test>\r\nTo: {local}\r\nSubject: Learner\r\n\r\nlearner body\r\n"
    );
    let mut conn = state.redis.clone();
    let delivery = mailbox::Delivery {
        domain: config.domain.clone(),
        ttl_seconds: config.archive_ttl as i64,
        max_messages: config.archive_max_messages as isize,
        smarthost: Some(relay),
        tls: None,
        dkim_selector: None,
        dkim_domain: None,
        dkim_private_key: None,
        quota_max_bytes: 0,
    };
    mailbox::submit(
        &mut conn,
        &delivery,
        "sender@box.test",
        std::slice::from_ref(&local),
        seeded.as_bytes(),
    )
    .await
    .unwrap();

    let denied = mcp_router(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header("host", "127.0.0.1")
                .header("authorization", "Bearer wrong-token")
                .header("content-type", "application/json")
                .header("accept", "application/json, text/event-stream")
                .body(Body::from(
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/list"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    let denied_body = axum::body::to_bytes(denied.into_body(), usize::MAX)
        .await
        .unwrap();
    let denied_json: serde_json::Value = serde_json::from_slice(&denied_body).unwrap();
    assert!(denied_json["code"].is_string(), "{denied_json}");
    assert!(denied_json["message"].is_string(), "{denied_json}");
    assert!(denied_json["next_tool"].is_string(), "{denied_json}");

    let listed = mcp_rpc(state.clone(), "tools/list", None).await;
    let tools = listed["result"]["tools"].as_array().unwrap();
    let tool_names: Vec<&str> = tools
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    for name in [
        "generate_email",
        "get_code",
        "get_codes",
        "get_email_body",
        "get_email_raw",
        "health",
    ] {
        assert!(tool_names.contains(&name), "old tool {name} changed");
    }
    let guide = mcp_rpc(
        state.clone(),
        "resources/read",
        Some(serde_json::json!({"uri": "mail://guide"})),
    )
    .await;
    let guide_text = guide["result"]["contents"][0]["text"].as_str().unwrap();
    let examples = guide_examples(guide_text);
    let list_example = guide_example(&examples, &tool_names, |args| {
        args.get("email").is_some()
            && args.get("id").is_none()
            && args.get("text").is_none()
            && args.get("to").is_none()
            && args.get("path").is_none()
            && args.get("flags").is_none()
    });
    let read_example = guide_example(&examples, &tool_names, |args| {
        args.get("email").is_some()
            && args.get("id").is_some()
            && args.get("text").is_none()
            && args.get("path").is_none()
            && args.get("flags").is_none()
    });
    let send_example = guide_example(&examples, &tool_names, |args| {
        args.get("text").is_some() && args.get("to").is_some()
    });
    let part_example = guide_example(&examples, &tool_names, |args| args.get("path").is_some());
    let flag_example = guide_example(&examples, &tool_names, |args| args.get("flags").is_some());

    let missing = mcp_call(
        state.clone(),
        list_example["name"].as_str().unwrap(),
        serde_json::json!({}),
    )
    .await;
    let missing_error = mcp_step_error(&missing);
    assert_eq!(missing_error["next_tool"], "generate_email", "{missing}");

    let list_name = list_example["name"].as_str().unwrap();
    let listed_mail = mcp_call(
        state.clone(),
        list_name,
        rewrite_guide_args(&list_example["arguments"], &local, None, None, None, None),
    )
    .await;
    let messages = listed_mail["result"]["structuredContent"]["messages"]
        .as_array()
        .expect("mail list");
    let message = messages
        .iter()
        .find(|item| item["subject"] == "Learner")
        .expect("seeded message");
    let id = message["id"].as_str().unwrap();
    assert!(
        !listed_mail.to_string().contains("learner body"),
        "list must not return the message body"
    );

    let read_name = read_example["name"].as_str().unwrap();
    let read = mcp_call(
        state.clone(),
        read_name,
        rewrite_guide_args(
            &read_example["arguments"],
            &local,
            Some(id),
            None,
            None,
            None,
        ),
    )
    .await;
    let read_body = &read["result"]["structuredContent"];
    assert_eq!(read_body["text"], "learner body\r\n");
    assert!(read_body.get("raw").is_none(), "raw is omitted by default");
    assert!(!read.to_string().contains("MIME-Version"));

    let part = mcp_call(
        state.clone(),
        part_example["name"].as_str().unwrap(),
        rewrite_guide_args(
            &part_example["arguments"],
            &local,
            Some(id),
            None,
            None,
            None,
        ),
    )
    .await;
    assert_eq!(
        part["result"]["structuredContent"]["text"],
        "learner body\r\n"
    );

    let flagged = mcp_call(
        state.clone(),
        flag_example["name"].as_str().unwrap(),
        rewrite_guide_args(
            &flag_example["arguments"],
            &local,
            Some(id),
            None,
            None,
            None,
        ),
    )
    .await;
    assert!(
        flagged["result"]["structuredContent"]["flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|flag| flag == "\\Seen"),
        "{flagged}"
    );

    let sent = mcp_call(
        state.clone(),
        send_example["name"].as_str().unwrap(),
        rewrite_guide_args(
            &send_example["arguments"],
            &local,
            None,
            Some(&local),
            Some("Local note"),
            Some("local note body"),
        ),
    )
    .await;
    let sent_id = sent["result"]["structuredContent"]["id"]
        .as_str()
        .expect("local send id");
    let sent_read = mcp_call(
        state.clone(),
        read_name,
        rewrite_guide_args(
            &read_example["arguments"],
            &local,
            Some(sent_id),
            None,
            None,
            None,
        ),
    )
    .await;
    assert_eq!(
        sent_read["result"]["structuredContent"]["text"],
        "local note body\r\n"
    );

    let foreign = mcp_call(
        state,
        send_example["name"].as_str().unwrap(),
        rewrite_guide_args(
            &send_example["arguments"],
            &local,
            None,
            Some("user@other.test"),
            Some("Foreign"),
            Some("foreign body"),
        ),
    )
    .await;
    assert!(foreign["result"]["structuredContent"]["id"].is_null());
    let delivered = received.lock().unwrap().clone();
    let delivered = String::from_utf8_lossy(&delivered);
    assert!(delivered.contains("Subject: Foreign\r\n"), "{delivered}");
    assert!(delivered.contains("foreign body"), "{delivered}");
    assert!(!delivered.contains("MAIL FROM"), "{delivered}");
}

#[test]
fn test_mcp_codes_request_validation_reuses_http_contract() {
    let request = McpCodesRequest {
        emails: vec!["a@away.test".to_string()],
        wait_mode: "any".to_string(),
        timeout_seconds: Some(30),
        exclude_codes: HashMap::new(),
    };
    assert_eq!(
        validate_mcp_codes_request(&request, "mail.example.test"),
        Err((
            "invalid_email",
            "Email must belong to the configured domain"
        ))
    );
}

#[test]
fn test_mcp_bearer_auth_requires_exact_token() {
    assert!(is_valid_bearer("Bearer abc123", "abc123"));
    assert!(!is_valid_bearer("", "abc123"));
    assert!(!is_valid_bearer("Bearer wrong", "abc123"));
    assert!(!is_valid_bearer("abc123", "abc123"));
}

#[test]
fn test_mcp_visible_codes_excludes_previous_code() {
    let mut codes = HashMap::new();
    codes.insert(
        "test_one@mail.example.test".to_string(),
        SingleCodeResult {
            code: "111111".to_string(),
            received_at: "2026-07-15T06:00:00Z".to_string(),
            ttl_seconds: 280,
        },
    );
    codes.insert(
        "test_two@mail.example.test".to_string(),
        SingleCodeResult {
            code: "222222".to_string(),
            received_at: "2026-07-15T06:00:01Z".to_string(),
            ttl_seconds: 281,
        },
    );
    let mut exclude_codes = HashMap::new();
    exclude_codes.insert(
        "test_one@mail.example.test".to_string(),
        "111111".to_string(),
    );

    let visible = mcp_visible_codes(codes, &exclude_codes);

    assert!(!visible.contains_key("test_one@mail.example.test"));
    assert!(visible.contains_key("test_two@mail.example.test"));
}

fn test_config(max_messages: usize) -> Config {
    Config {
        domain: "box.test".into(),
        redis_url: test_database(),
        api_token: "test-token".into(),
        code_ttl: 300,
        archive_ttl: 120,
        archive_max_messages: max_messages,
        smtp_bind: "127.0.0.1:0".parse().unwrap(),
        lmtp_bind: "127.0.0.1:0".parse().unwrap(),
        submission_bind: "127.0.0.1:0".parse().unwrap(),
        submission_tls_bind: "127.0.0.1:0".parse().unwrap(),
        imap_bind: "127.0.0.1:0".parse().unwrap(),
        imaps_bind: "127.0.0.1:0".parse().unwrap(),
        pop3_bind: "127.0.0.1:0".parse().unwrap(),
        pop3s_bind: "127.0.0.1:0".parse().unwrap(),
        managesieve_bind: "127.0.0.1:0".parse().unwrap(),
        api_bind: "127.0.0.1:0".parse().unwrap(),
        smtp_command_timeout: Duration::from_secs(300),
        max_recipients: SMTP_MAX_RECIPIENTS,
        tls: None,
        delivery_failures: Vec::new(),
        outbound_smarthost: None,
        outbound_tls: None,
        mailbox_password: None,
        dkim_selector: None,
        dkim_domain: None,
        dkim_private_key: None,
        quota_max_bytes: 0,
    }
}

fn test_tls_pair() -> (
    Arc<tokio_rustls::rustls::ServerConfig>,
    Arc<tokio_rustls::rustls::ClientConfig>,
) {
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_der = cert.der().clone();
    let key_der = tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
    let server = tokio_rustls::rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let client = tokio_rustls::rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (Arc::new(server), Arc::new(client))
}

async fn test_redis() -> redis::aio::MultiplexedConnection {
    let client = redis::Client::open(test_database()).unwrap();
    client.get_multiplexed_tokio_connection().await.unwrap()
}

struct SmtpClient {
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
}

impl SmtpClient {
    async fn connect(config: Config) -> Self {
        Self::connect_as(config, false, false, false).await
    }

    async fn connect_lmtp(config: Config) -> Self {
        Self::connect_as(config, true, false, false).await
    }

    async fn connect_submission(config: Config, implicit_tls: bool) -> Self {
        Self::connect_as(config, false, true, implicit_tls).await
    }

    async fn connect_as(config: Config, lmtp: bool, submission: bool, implicit_tls: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let redis = test_redis().await;
        tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            let session = SmtpSession {
                peer,
                mail_from: None,
                rcpt_to: Vec::new(),
                greeted: false,
                extended: false,
                lmtp,
                submission,
                authenticated: None,
                smtp_utf8: false,
                body_binary: false,
                bdat_started: false,
                chunks: Vec::new(),
                dsn: EnvelopeDsn::default(),
                message_limit: SMTP_MAX_MESSAGE_BYTES,
                config,
                redis,
                code_patterns: Arc::new(Vec::new()),
                stats: Arc::new(Stats::default()),
            };
            let result = if implicit_tls {
                session.handle_implicit(stream).await
            } else {
                session.handle(stream).await
            };
            let _ = result;
        });
        let stream = TcpStream::connect(addr).await.unwrap();
        stream.set_nodelay(true).unwrap();
        let (reader, writer) = stream.into_split();
        Self {
            reader: BufReader::new(reader),
            writer,
        }
    }

    async fn send(&mut self, command: &str) {
        self.writer.write_all(command.as_bytes()).await.unwrap();
        self.writer.flush().await.unwrap();
    }

    async fn send_bytes(&mut self, bytes: &[u8]) {
        self.writer.write_all(bytes).await.unwrap();
        self.writer.flush().await.unwrap();
    }

    async fn reply(&mut self) -> String {
        let mut line = String::new();
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            self.reader.read_line(&mut line),
        )
        .await
        .expect("timed out waiting for SMTP reply")
        .unwrap();
        assert!(n > 0, "connection closed before a reply");
        while line.chars().nth(3) == Some('-') {
            line.clear();
            self.reader.read_line(&mut line).await.unwrap();
        }
        line
    }

    async fn reply_text(&mut self) -> String {
        let mut all = String::new();
        let mut line = String::new();
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            self.reader.read_line(&mut line),
        )
        .await
        .expect("timed out waiting for SMTP reply")
        .unwrap();
        assert!(n > 0, "connection closed before a reply");
        all.push_str(&line);
        while line.chars().nth(3) == Some('-') {
            line.clear();
            self.reader.read_line(&mut line).await.unwrap();
            all.push_str(&line);
        }
        all
    }
}

#[tokio::test]
async fn smtp_session_uses_enhanced_status_codes() {
    let mut client = SmtpClient::connect(test_config(2)).await;
    assert_eq!(
        client.reply().await,
        "220 2.0.0 simple-mail-server ESMTP\r\n"
    );
    client.send("MAIL FROM:<sender@example.com>\r\n").await;
    assert_eq!(
        client.reply().await,
        "503 5.5.1 Bad sequence of commands\r\n"
    );
    client.send("EHLO client.example\r\n").await;
    let ehlo = client.reply_text().await;
    assert!(ehlo.contains("250-SIZE 52428800\r\n"), "{ehlo}");
    assert!(ehlo.contains("250-ENHANCEDSTATUSCODES\r\n"), "{ehlo}");
    assert!(ehlo.ends_with("250 2.0.0 OK\r\n"), "{ehlo}");
    client.send("HELO client.example\r\n").await;
    assert_eq!(client.reply().await, "250 2.0.0 OK\r\n");
    client.send("MAIL FROM:sender@example.com\r\n").await;
    assert_eq!(
        client.reply().await,
        "501 5.5.4 Syntax error in parameters\r\n"
    );
    client.send("MAIL FROM:<sender@example.com>\r\n").await;
    assert_eq!(client.reply().await, "250 2.1.0 OK\r\n");
    client.send("RCPT TO:<user@other.test>\r\n").await;
    assert_eq!(client.reply().await, "550 5.7.1 Relay not permitted\r\n");
    client.send("RCPT TO:<user@box.test>\r\n").await;
    assert_eq!(client.reply().await, "250 2.1.5 OK\r\n");
    client.send("DATA\r\n").await;
    assert_eq!(
        client.reply().await,
        "354 End data with <CR><LF>.<CR><LF>\r\n"
    );
    client.send("Subject: hi\r\n\r\nhello\r\n.\r\n").await;
    assert_eq!(client.reply().await, "250 2.0.0 Message accepted\r\n");
    client.send("NOOP\r\n").await;
    assert_eq!(client.reply().await, "250 2.0.0 OK\r\n");
    client.send("RSET\r\n").await;
    assert_eq!(client.reply().await, "250 2.0.0 OK\r\n");
    client.send("XYZ\r\n").await;
    assert_eq!(client.reply().await, "500 5.5.1 Command not recognized\r\n");
    client.send("QUIT\r\n").await;
    assert_eq!(client.reply().await, "221 2.0.0 Bye\r\n");
}

#[tokio::test]
async fn smtp_session_accepts_8bitmime_and_smtputf8() {
    let mut client = SmtpClient::connect(test_config(2)).await;
    let _ = client.reply().await;
    client.send("EHLO client.example\r\n").await;
    let ehlo = client.reply_text().await;
    assert!(ehlo.contains("250-8BITMIME\r\n"), "{ehlo}");
    assert!(ehlo.contains("250-SMTPUTF8\r\n"), "{ehlo}");
    client
        .send("MAIL FROM:<sender@example.com> BODY=NOTAMIME\r\n")
        .await;
    assert_eq!(
        client.reply().await,
        "501 5.5.4 Syntax error in parameters\r\n"
    );
    client.send("MAIL FROM:<sender@example.com>\r\n").await;
    assert_eq!(client.reply().await, "250 2.1.0 OK\r\n");
    client.send("RCPT TO:<用户@box.test>\r\n").await;
    assert_eq!(client.reply().await, "553 5.6.7 SMTPUTF8 required\r\n");
    client.send("RSET\r\n").await;
    assert_eq!(client.reply().await, "250 2.0.0 OK\r\n");
    client
        .send("MAIL FROM:<发件人@example.com> BODY=8BITMIME SMTPUTF8\r\n")
        .await;
    assert_eq!(client.reply().await, "250 2.1.0 OK\r\n");
    client.send("RCPT TO:<用户@box.test>\r\n").await;
    assert_eq!(client.reply().await, "250 2.1.5 OK\r\n");
    client.send("RCPT TO:<用户@other.test>\r\n").await;
    assert_eq!(client.reply().await, "550 5.7.1 Relay not permitted\r\n");
    client.send("DATA\r\n").await;
    assert_eq!(
        client.reply().await,
        "354 End data with <CR><LF>.<CR><LF>\r\n"
    );
    let mut payload = b"Subject: utf8\r\n\r\n".to_vec();
    payload.extend_from_slice("café".as_bytes());
    payload.extend_from_slice(&[0xff, 0xfe]);
    payload.extend_from_slice(b"\r\n.\r\n");
    client.send_bytes(&payload).await;
    assert_eq!(client.reply().await, "250 2.0.0 Message accepted\r\n");
    let mut redis = test_redis().await;
    let listed = archive::list_messages(&mut redis, "用户@box.test", 10)
        .await
        .unwrap();
    let raw = archive::load_raw(&mut redis, &listed[0].id)
        .await
        .unwrap()
        .unwrap();
    assert!(raw.windows(5).any(|window| window == "café".as_bytes()));
    assert!(raw.windows(2).any(|window| window == [0xff, 0xfe]));
}

#[tokio::test]
async fn smtp_session_answers_pipelined_commands_in_order() {
    let mut client = SmtpClient::connect(test_config(2)).await;
    let _ = client.reply().await;
    client.send("EHLO client.example\r\n").await;
    let ehlo = client.reply_text().await;
    assert!(ehlo.contains("250-PIPELINING\r\n"), "{ehlo}");
    client.send("RSET\r\nNOOP\r\n").await;
    assert_eq!(client.reply().await, "250 2.0.0 OK\r\n");
    assert_eq!(client.reply().await, "250 2.0.0 OK\r\n");
    client
        .send("MAIL FROM:<sender@example.com>\r\nRCPT TO:<user@box.test>\r\nDATA\r\nQUIT\r\nSubject: not-a-command\r\n\r\nbody\r\n.\r\nNOOP\r\n")
        .await;
    assert_eq!(client.reply().await, "250 2.1.0 OK\r\n");
    assert_eq!(client.reply().await, "250 2.1.5 OK\r\n");
    assert_eq!(
        client.reply().await,
        "354 End data with <CR><LF>.<CR><LF>\r\n"
    );
    assert_eq!(client.reply().await, "250 2.0.0 Message accepted\r\n");
    assert_eq!(client.reply().await, "250 2.0.0 OK\r\n");
}

#[tokio::test]
async fn smtp_session_archives_bdat_chunks_without_dot_unstuffing() {
    let mut client = SmtpClient::connect(test_config(2)).await;
    let _ = client.reply().await;
    client.send("EHLO client.example\r\n").await;
    let ehlo = client.reply_text().await;
    assert!(ehlo.contains("250-CHUNKING\r\n"), "{ehlo}");
    client.send("BDAT 0\r\n").await;
    assert_eq!(
        client.reply().await,
        "503 5.5.1 Bad sequence of commands\r\n"
    );
    client
        .send("MAIL FROM:<sender@example.com> BODY=BINARYMIME\r\n")
        .await;
    assert_eq!(client.reply().await, "250 2.1.0 OK\r\n");
    client.send("RCPT TO:<chunk@box.test>\r\n").await;
    assert_eq!(client.reply().await, "250 2.1.5 OK\r\n");
    client.send("BDAT nope\r\n").await;
    assert_eq!(
        client.reply().await,
        "501 5.5.4 Syntax error in parameters\r\n"
    );
    client.send("BDAT 52428801\r\n").await;
    assert_eq!(
        client.reply().await,
        "501 5.5.4 Syntax error in parameters\r\n"
    );
    let mut first = b"BDAT 6\r\n".to_vec();
    first.extend_from_slice(b"..hi\r\n");
    client.send_bytes(&first).await;
    assert_eq!(client.reply().await, "250 2.0.0 OK\r\n");
    client.send("DATA\r\n").await;
    assert_eq!(
        client.reply().await,
        "503 5.5.1 Bad sequence of commands\r\n"
    );
    let mut second = b"BDAT 6 LAST\r\n".to_vec();
    second.extend_from_slice(b".\r\nend");
    client.send_bytes(&second).await;
    assert_eq!(client.reply().await, "250 2.0.0 Message accepted\r\n");
    let mut redis = test_redis().await;
    let listed = archive::list_messages(&mut redis, "chunk@box.test", 10)
        .await
        .unwrap();
    let raw = archive::load_raw(&mut redis, &listed[0].id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(raw, b"..hi\r\n.\r\nend");
    client.send("NOOP\r\n").await;
    assert_eq!(client.reply().await, "250 2.0.0 OK\r\n");
}

#[tokio::test]
async fn smtp_session_stores_dsn_parameters_without_sending_a_report() {
    let mut client = SmtpClient::connect(test_config(2)).await;
    let _ = client.reply().await;
    client.send("EHLO client.example\r\n").await;
    let _ = client.reply_text().await;
    client
        .send("MAIL FROM:<sender@example.com> ENVID=abc RET=HDRS\r\n")
        .await;
    assert_eq!(client.reply().await, "250 2.1.0 OK\r\n");
    client
        .send("RCPT TO:<dsn@box.test> NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;dsn@box.test\r\n")
        .await;
    assert_eq!(client.reply().await, "250 2.1.5 OK\r\n");
    client.send("DATA\r\n").await;
    assert_eq!(
        client.reply().await,
        "354 End data with <CR><LF>.<CR><LF>\r\n"
    );
    client.send("Subject: dsn\r\n\nhello\r\n.\r\n").await;
    assert_eq!(client.reply().await, "250 2.0.0 Message accepted\r\n");
    let mut redis = test_redis().await;
    let listed = archive::list_messages(&mut redis, "dsn@box.test", 10)
        .await
        .unwrap();
    let meta = archive::load_meta(&mut redis, &listed[0].id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(meta.envelope_id.as_deref(), Some("abc"));
    assert_eq!(meta.ret.as_deref(), Some("HDRS"));
    assert_eq!(meta.recipient_dsn.len(), 1);
    assert_eq!(meta.recipient_dsn[0].notify, ["SUCCESS", "FAILURE"]);
    assert_eq!(
        meta.recipient_dsn[0].orcpt.as_deref(),
        Some("rfc822;dsn@box.test")
    );
    client
        .send("MAIL FROM:<sender@example.com> RET=BOTH\r\n")
        .await;
    assert_eq!(
        client.reply().await,
        "501 5.5.4 Syntax error in parameters\r\n"
    );
    client.send("MAIL FROM:<sender@example.com>\r\n").await;
    assert_eq!(client.reply().await, "250 2.1.0 OK\r\n");
    client
        .send("RCPT TO:<dsn@box.test> NOTIFY=NEVER,FAILURE\r\n")
        .await;
    assert_eq!(
        client.reply().await,
        "501 5.5.4 Syntax error in parameters\r\n"
    );
    client.send("RCPT TO:<plain@box.test>\r\n").await;
    assert_eq!(client.reply().await, "250 2.1.5 OK\r\n");
    client.send("DATA\r\n").await;
    let _ = client.reply().await;
    client.send("Subject: plain\r\n\nno dsn\r\n.\r\n").await;
    assert_eq!(client.reply().await, "250 2.0.0 Message accepted\r\n");
    let plain = archive::list_messages(&mut redis, "plain@box.test", 10)
        .await
        .unwrap();
    let plain_meta = archive::load_meta(&mut redis, &plain[0].id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(plain_meta.envelope_id, None);
    assert!(plain_meta.recipient_dsn[0].notify.is_empty());
}

#[tokio::test]
async fn smtp_session_enforces_inbound_extension_limits() {
    let mut client = SmtpClient::connect(test_config(2)).await;
    let _ = client.reply().await;
    client.send("EHLO client.example\r\n").await;
    let ehlo = client.reply_text().await;
    assert!(
        ehlo.contains("250-LIMITS MAILMAX=52428800 RCPTMAX=100\r\n"),
        "{ehlo}"
    );
    client
        .send("MAIL FROM:<sender@example.com> REQUIRETLS\r\n")
        .await;
    assert_eq!(client.reply().await, "530 5.7.4 REQUIRETLS required\r\n");
    client
        .send("MAIL FROM:<sender@example.com> BY=-1\r\n")
        .await;
    assert_eq!(client.reply().await, "550 5.4.7 Delivery time expired\r\n");
    client
        .send("MAIL FROM:<sender@example.com> MT-PRIORITY=10\r\n")
        .await;
    assert_eq!(
        client.reply().await,
        "501 5.5.4 Syntax error in parameters\r\n"
    );
    client
        .send("MAIL FROM:<sender@example.com> BY=60 MT-PRIORITY=2\r\n")
        .await;
    assert_eq!(client.reply().await, "250 2.1.0 OK\r\n");
    client
        .send("RCPT TO:<user@box.test> RRVS=not-a-time\r\n")
        .await;
    assert_eq!(
        client.reply().await,
        "501 5.5.4 Syntax error in parameters\r\n"
    );
    client
        .send("RCPT TO:<limits@box.test> RRVS=2020-01-01T00:00:00Z\r\n")
        .await;
    assert_eq!(client.reply().await, "250 2.1.5 OK\r\n");

    let mut limited = test_config(2);
    limited.max_recipients = 1;
    let mut limited = SmtpClient::connect(limited).await;
    let _ = limited.reply().await;
    limited.send("EHLO client.example\r\n").await;
    let limited_ehlo = limited.reply_text().await;
    assert!(
        limited_ehlo.contains("250-LIMITS MAILMAX=52428800 RCPTMAX=1\r\n"),
        "{limited_ehlo}"
    );
    limited.send("MAIL FROM:<sender@example.com>\r\n").await;
    assert_eq!(limited.reply().await, "250 2.1.0 OK\r\n");
    limited.send("RCPT TO:<one@box.test>\r\n").await;
    assert_eq!(limited.reply().await, "250 2.1.5 OK\r\n");
    limited.send("RCPT TO:<two@box.test>\r\n").await;
    assert_eq!(limited.reply().await, "452 4.5.3 Too many recipients\r\n");

    let (server, client_config) = test_tls_pair();
    let mut secure = test_config(2);
    secure.tls = Some(server);
    let mut secure = SmtpClient::connect(secure).await;
    let _ = secure.reply().await;
    secure.send("EHLO client.example\r\n").await;
    let _ = secure.reply_text().await;
    secure.send("STARTTLS\r\n").await;
    assert_eq!(secure.reply().await, "220 2.0.0 Ready to start TLS\r\n");
    let raw_reader = secure.reader.into_inner();
    let tcp = raw_reader.reunite(secure.writer).unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_config);
    let name = tokio_rustls::rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(name, tcp).await.unwrap();
    let (reader, mut writer) = tokio::io::split(tls);
    let mut reader = BufReader::new(reader);
    writer.write_all(b"EHLO client.example\r\n").await.unwrap();
    writer.flush().await.unwrap();
    let again = read_tls_reply(&mut reader).await;
    assert!(
        again.contains("250-LIMITS MAILMAX=52428800 RCPTMAX=100\r\n"),
        "{again}"
    );
    writer
        .write_all(b"MAIL FROM:<sender@example.com> REQUIRETLS\r\n")
        .await
        .unwrap();
    writer.flush().await.unwrap();
    assert_eq!(read_tls_reply(&mut reader).await, "250 2.1.0 OK\r\n");
    writer
        .write_all(b"RCPT TO:<secure@box.test>\r\n")
        .await
        .unwrap();
    writer.flush().await.unwrap();
    assert_eq!(read_tls_reply(&mut reader).await, "250 2.1.5 OK\r\n");
    writer.write_all(b"DATA\r\n").await.unwrap();
    writer.flush().await.unwrap();
    assert_eq!(
        read_tls_reply(&mut reader).await,
        "354 End data with <CR><LF>.<CR><LF>\r\n"
    );
    writer
        .write_all(b"Subject: tls-required\r\n\r\nbody\r\n.\r\n")
        .await
        .unwrap();
    writer.flush().await.unwrap();
    assert_eq!(
        read_tls_reply(&mut reader).await,
        "250 2.0.0 Message accepted\r\n"
    );
    let mut redis = test_redis().await;
    let listed = archive::list_messages(&mut redis, "secure@box.test", 10)
        .await
        .unwrap();
    let meta = archive::load_meta(&mut redis, &listed[0].id)
        .await
        .unwrap()
        .unwrap();
    assert!(meta.require_tls);
}

#[tokio::test]
async fn smtp_session_answers_vrfy_expn_and_help() {
    let mut client = SmtpClient::connect(test_config(2)).await;
    let _ = client.reply().await;
    client.send("EHLO client.example\r\n").await;
    let _ = client.reply_text().await;
    client.send("VRFY\r\n").await;
    assert_eq!(
        client.reply().await,
        "501 5.5.4 Syntax error in parameters\r\n"
    );
    client.send("VRFY user@box.test\r\n").await;
    assert_eq!(
        client.reply().await,
        "252 2.1.5 Cannot VRFY user, but will accept message\r\n"
    );
    client.send("VRFY <user@other.test>\r\n").await;
    assert_eq!(client.reply().await, "551 5.1.1 User not local\r\n");
    client.send("EXPN list\r\n").await;
    assert_eq!(
        client.reply().await,
        "502 5.5.1 Command not implemented\r\n"
    );
    client.send("HELP\r\n").await;
    let help = client.reply_text().await;
    for command in [
        "EHLO", "HELO", "STARTTLS", "MAIL", "RCPT", "DATA", "BDAT", "RSET", "NOOP", "VRFY", "EXPN",
        "HELP", "QUIT",
    ] {
        assert!(help.contains(command), "{help}");
    }
}

#[tokio::test]
async fn lmtp_session_replies_once_per_recipient() {
    let mut conn = test_redis().await;
    let one = format!("one-{}@box.test", uuid::Uuid::new_v4().simple());
    let two = format!("two-{}@box.test", uuid::Uuid::new_v4().simple());
    let mut config = test_config(20);
    let mut client = SmtpClient::connect_lmtp(config.clone()).await;
    let greeting = client.reply().await;
    assert!(greeting.starts_with("220 "), "{greeting}");
    client.send("LHLO client.example\r\n").await;
    let hello = client.reply_text().await;
    assert!(hello.contains("250-ENHANCEDSTATUSCODES\r\n"), "{hello}");
    client.send("MAIL FROM:<sender@example.com>\r\n").await;
    assert_eq!(client.reply().await, "250 2.1.0 OK\r\n");
    client.send(&format!("RCPT TO:<{one}>\r\n")).await;
    assert_eq!(client.reply().await, "250 2.1.5 OK\r\n");
    client.send(&format!("RCPT TO:<{two}>\r\n")).await;
    assert_eq!(client.reply().await, "250 2.1.5 OK\r\n");
    client.send("DATA\r\n").await;
    assert_eq!(
        client.reply().await,
        "354 End data with <CR><LF>.<CR><LF>\r\n"
    );
    client.send("Subject: both\r\n\r\nboth\r\n.\r\n").await;
    assert_eq!(client.reply().await, format!("250 2.1.5 <{one}> OK\r\n"));
    assert_eq!(client.reply().await, format!("250 2.1.5 <{two}> OK\r\n"));

    config.delivery_failures = vec![two.clone()];
    let mut client = SmtpClient::connect_lmtp(config).await;
    let _ = client.reply().await;
    client.send("LHLO client.example\r\n").await;
    let _ = client.reply_text().await;
    client.send("MAIL FROM:<sender@example.com>\r\n").await;
    let _ = client.reply().await;
    client.send(&format!("RCPT TO:<{one}>\r\n")).await;
    let _ = client.reply().await;
    client.send(&format!("RCPT TO:<{two}>\r\n")).await;
    let _ = client.reply().await;
    client.send("DATA\r\n").await;
    let _ = client.reply().await;
    client.send("Subject: one\r\n\r\none\r\n.\r\n").await;
    assert_eq!(client.reply().await, format!("250 2.1.5 <{one}> OK\r\n"));
    let failed = client.reply().await;
    assert!(failed.starts_with("451 "), "{failed}");
    assert!(failed.contains(&two), "{failed}");

    let one_messages = archive::list_messages(&mut conn, &one, 20).await.unwrap();
    let two_messages = archive::list_messages(&mut conn, &two, 20).await.unwrap();
    assert_eq!(one_messages.len(), 2);
    assert_eq!(two_messages.len(), 1);
    assert_eq!(two_messages[0].subject, "both");
}

#[tokio::test]
async fn submission_requires_tls_before_auth_and_delivers() {
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    let (server, client_config) = test_tls_pair();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = listener.local_addr().unwrap();
    let received = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let slot = received.clone();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        writer.write_all(b"220 mock ESMTP\r\n").await.unwrap();
        let _ = read_smtp_line(&mut reader).await;
        writer.write_all(b"250-mock\r\n250 OK\r\n").await.unwrap();
        let _ = read_smtp_line(&mut reader).await;
        writer.write_all(b"250 2.1.0 OK\r\n").await.unwrap();
        let _ = read_smtp_line(&mut reader).await;
        writer.write_all(b"250 2.1.5 OK\r\n").await.unwrap();
        let _ = read_smtp_line(&mut reader).await;
        writer
            .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
            .await
            .unwrap();
        let body = read_unstuffed_data(&mut reader).await;
        slot.lock().unwrap().push(body);
        writer.write_all(b"250 2.0.0 OK\r\n").await.unwrap();
    });

    let mut config = test_config(20);
    config.tls = Some(server);
    config.mailbox_password = Some("mailbox-secret".into());
    config.outbound_smarthost = Some(relay);
    let local = format!("local-{}@box.test", uuid::Uuid::new_v4().simple());
    let sender = format!("sender-{}@box.test", uuid::Uuid::new_v4().simple());
    let mut client = SmtpClient::connect_submission(config.clone(), false).await;
    let _ = client.reply().await;
    client.send("EHLO client.example\r\n").await;
    let clear = client.reply_text().await;
    assert!(!clear.to_ascii_uppercase().contains("AUTH"), "{clear}");
    client.send("STARTTLS\r\n").await;
    assert_eq!(client.reply().await, "220 2.0.0 Ready to start TLS\r\n");
    let raw_reader = client.reader.into_inner();
    let tcp = raw_reader.reunite(client.writer).unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_config.clone());
    let name = tokio_rustls::rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(name.clone(), tcp).await.unwrap();
    let (reader, mut writer) = tokio::io::split(tls);
    let mut reader = BufReader::new(reader);
    writer.write_all(b"EHLO client.example\r\n").await.unwrap();
    writer.flush().await.unwrap();
    let ehlo = read_tls_reply(&mut reader).await;
    assert!(ehlo.contains("AUTH PLAIN"), "{ehlo}");
    let wrong = auth_plain(&sender, "wrong-secret");
    writer
        .write_all(format!("AUTH PLAIN {wrong}\r\n").as_bytes())
        .await
        .unwrap();
    writer.flush().await.unwrap();
    let denied = read_tls_reply(&mut reader).await;
    assert!(denied.starts_with("535 "), "{denied}");
    let good = auth_plain(&sender, "mailbox-secret");
    writer
        .write_all(format!("AUTH PLAIN {good}\r\n").as_bytes())
        .await
        .unwrap();
    writer.flush().await.unwrap();
    let accepted = read_tls_reply(&mut reader).await;
    assert!(accepted.starts_with("235 "), "{accepted}");
    writer
        .write_all(b"MAIL FROM:<other@box.test>\r\n")
        .await
        .unwrap();
    writer.flush().await.unwrap();
    let mismatch = read_tls_reply(&mut reader).await;
    assert!(mismatch.starts_with("550 "), "{mismatch}");
    writer
        .write_all(format!("MAIL FROM:<{sender}>\r\nRCPT TO:<{local}>\r\nDATA\r\n").as_bytes())
        .await
        .unwrap();
    writer.flush().await.unwrap();
    assert_eq!(read_tls_reply(&mut reader).await, "250 2.1.0 OK\r\n");
    assert_eq!(read_tls_reply(&mut reader).await, "250 2.1.5 OK\r\n");
    assert_eq!(
        read_tls_reply(&mut reader).await,
        "354 End data with <CR><LF>.<CR><LF>\r\n"
    );
    writer
        .write_all(b"Subject: local\r\n\r\nkept\r\n.\r\n")
        .await
        .unwrap();
    writer.flush().await.unwrap();
    assert_eq!(
        read_tls_reply(&mut reader).await,
        "250 2.0.0 Message accepted\r\n"
    );
    let mut conn = test_redis().await;
    let messages = archive::list_messages(&mut conn, &local, 20).await.unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].subject, "local");

    writer
        .write_all(
            format!("MAIL FROM:<{sender}>\r\nRCPT TO:<out@example.com>\r\nDATA\r\n").as_bytes(),
        )
        .await
        .unwrap();
    writer.flush().await.unwrap();
    assert_eq!(read_tls_reply(&mut reader).await, "250 2.1.0 OK\r\n");
    assert_eq!(read_tls_reply(&mut reader).await, "250 2.1.5 OK\r\n");
    assert_eq!(
        read_tls_reply(&mut reader).await,
        "354 End data with <CR><LF>.<CR><LF>\r\n"
    );
    writer
        .write_all(b"Subject: out\r\n\r\noutside\r\n.\r\n")
        .await
        .unwrap();
    writer.flush().await.unwrap();
    assert_eq!(
        read_tls_reply(&mut reader).await,
        "250 2.0.0 Message accepted\r\n"
    );
    let relayed = received.lock().unwrap().clone();
    assert_eq!(relayed.len(), 1);
    assert_eq!(relayed[0], b"Subject: out\r\n\r\noutside\r\n");

    let implicit = SmtpClient::connect_submission(config, true).await;
    let raw_reader = implicit.reader.into_inner();
    let tcp = raw_reader.reunite(implicit.writer).unwrap();
    let tls = tokio_rustls::TlsConnector::from(client_config)
        .connect(name, tcp)
        .await
        .expect("465 must speak TLS before the SMTP greeting");
    let (reader, mut writer) = tokio::io::split(tls);
    let mut reader = BufReader::new(reader);
    let greeting = read_tls_reply(&mut reader).await;
    assert!(greeting.starts_with("220 "), "{greeting}");
    writer.write_all(b"EHLO client.example\r\n").await.unwrap();
    writer.flush().await.unwrap();
    let again = read_tls_reply(&mut reader).await;
    assert!(again.contains("AUTH PLAIN"), "{again}");
}

fn auth_plain(username: &str, password: &str) -> String {
    let mut raw = vec![0];
    raw.extend_from_slice(username.as_bytes());
    raw.push(0);
    raw.extend_from_slice(password.as_bytes());
    mail_view::base64_encode(&raw)
}

#[tokio::test]
async fn failure_report_goes_to_the_reverse_path() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let slot = received.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(value) => value,
                Err(_) => return,
            };
            let (reader, mut writer) = stream.into_split();
            let mut reader = BufReader::new(reader);
            writer.write_all(b"220 mock ESMTP\r\n").await.unwrap();
            let _ = read_smtp_line(&mut reader).await;
            writer.write_all(b"250-mock\r\n250 OK\r\n").await.unwrap();
            let mail = read_smtp_line(&mut reader).await;
            assert!(
                mail.to_ascii_uppercase().starts_with("MAIL FROM:<>"),
                "{mail}"
            );
            writer.write_all(b"250 2.1.0 OK\r\n").await.unwrap();
            let _ = read_smtp_line(&mut reader).await;
            writer.write_all(b"250 2.1.5 OK\r\n").await.unwrap();
            let _ = read_smtp_line(&mut reader).await;
            writer
                .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await
                .unwrap();
            let body = read_unstuffed_data(&mut reader).await;
            slot.lock().unwrap().push(body);
            writer.write_all(b"250 2.0.0 OK\r\n").await.unwrap();
        }
    });

    let failed = format!("failed-{}@box.test", uuid::Uuid::new_v4().simple());
    let kept = format!("kept-{}@box.test", uuid::Uuid::new_v4().simple());
    let mut config = test_config(20);
    config.outbound_smarthost = Some(addr);
    config.delivery_failures = vec![failed.clone()];

    deliver_lmtp(
        &config,
        "sender@example.com",
        &[(&failed, "NOTIFY=FAILURE"), (&kept, "NOTIFY=FAILURE")],
    )
    .await;
    let reports = received.lock().unwrap().clone();
    assert_eq!(reports.len(), 1, "NOTIFY=FAILURE should send one report");
    let report = String::from_utf8(reports[0].clone()).unwrap();
    let parsed = parse_mail(report.as_bytes()).unwrap();
    assert_eq!(parsed.ctype.mimetype, "multipart/report");
    assert!(
        report
            .to_ascii_lowercase()
            .contains("report-type=delivery-status")
            || report
                .to_ascii_lowercase()
                .contains("report-type=\"delivery-status\""),
        "{report}"
    );
    assert!(report.contains(&failed), "{report}");
    assert!(!report.contains(&kept), "{report}");

    deliver_lmtp(&config, "sender@example.com", &[(&failed, "NOTIFY=NEVER")]).await;
    assert_eq!(received.lock().unwrap().len(), 1);

    deliver_lmtp(&config, "", &[(&failed, "NOTIFY=FAILURE")]).await;
    assert_eq!(received.lock().unwrap().len(), 1);
}

async fn deliver_lmtp(config: &Config, mail_from: &str, recipients: &[(&str, &str)]) {
    let mut client = SmtpClient::connect_lmtp(config.clone()).await;
    let _ = client.reply().await;
    client.send("LHLO client.example\r\n").await;
    let _ = client.reply_text().await;
    client.send(&format!("MAIL FROM:<{mail_from}>\r\n")).await;
    assert_eq!(client.reply().await, "250 2.1.0 OK\r\n");
    for (recipient, notify) in recipients {
        client
            .send(&format!("RCPT TO:<{recipient}> {notify}\r\n"))
            .await;
        assert_eq!(client.reply().await, "250 2.1.5 OK\r\n");
    }
    client.send("DATA\r\n").await;
    assert_eq!(
        client.reply().await,
        "354 End data with <CR><LF>.<CR><LF>\r\n"
    );
    client.send("Subject: dsn\r\n\r\nhello\r\n.\r\n").await;
    for _ in recipients {
        let _ = client.reply().await;
    }
}

async fn read_smtp_line(reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
    let mut line = String::new();
    tokio::io::AsyncBufReadExt::read_line(reader, &mut line)
        .await
        .unwrap();
    line
}

async fn read_unstuffed_data(reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> Vec<u8> {
    let mut raw = Vec::new();
    loop {
        let mut line = Vec::new();
        loop {
            let mut byte = [0u8; 1];
            let n = reader.read(&mut byte).await.unwrap();
            assert_eq!(n, 1);
            line.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
        }
        if line == b".\r\n" {
            break;
        }
        if line.starts_with(b"..") {
            raw.extend_from_slice(&line[1..]);
        } else {
            raw.extend_from_slice(&line);
        }
    }
    raw
}

#[tokio::test]
async fn smtp_session_hides_starttls_without_a_certificate() {
    let mut client = SmtpClient::connect(test_config(2)).await;
    let _ = client.reply().await;
    client.send("EHLO client.example\r\n").await;
    let ehlo = client.reply_text().await;
    assert!(!ehlo.contains("STARTTLS"), "{ehlo}");
}

#[tokio::test]
async fn smtp_session_delivers_a_message_after_starttls() {
    let (server, client_config) = test_tls_pair();
    let mut config = test_config(2);
    config.tls = Some(server);
    let mut client = SmtpClient::connect(config).await;
    let _ = client.reply().await;
    client.send("EHLO client.example\r\n").await;
    let ehlo = client.reply_text().await;
    assert!(ehlo.contains("250-STARTTLS\r\n"), "{ehlo}");
    client.send("STARTTLS\r\n").await;
    assert_eq!(client.reply().await, "220 2.0.0 Ready to start TLS\r\n");
    let raw_reader = client.reader.into_inner();
    let tcp = raw_reader.reunite(client.writer).unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_config);
    let name = tokio_rustls::rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(name, tcp).await.unwrap();
    let (reader, mut writer) = tokio::io::split(tls);
    let mut reader = BufReader::new(reader);
    writer
        .write_all(b"MAIL FROM:<sender@example.com>\r\n")
        .await
        .unwrap();
    writer.flush().await.unwrap();
    let early = read_tls_reply(&mut reader).await;
    assert_eq!(early, "503 5.5.1 Bad sequence of commands\r\n");
    writer.write_all(b"EHLO client.example\r\n").await.unwrap();
    writer.flush().await.unwrap();
    let again = read_tls_reply(&mut reader).await;
    assert!(again.contains("250-SIZE 52428800\r\n"), "{again}");
    assert!(!again.contains("STARTTLS"), "{again}");
    writer
        .write_all(b"MAIL FROM:<sender@example.com>\r\nRCPT TO:<user@box.test>\r\nDATA\r\n")
        .await
        .unwrap();
    writer.flush().await.unwrap();
    assert_eq!(read_tls_reply(&mut reader).await, "250 2.1.0 OK\r\n");
    assert_eq!(read_tls_reply(&mut reader).await, "250 2.1.5 OK\r\n");
    assert_eq!(
        read_tls_reply(&mut reader).await,
        "354 End data with <CR><LF>.<CR><LF>\r\n"
    );
    writer
        .write_all(b"Subject: tls\r\n\r\nthrough tls\r\n.\r\n")
        .await
        .unwrap();
    writer.flush().await.unwrap();
    assert_eq!(
        read_tls_reply(&mut reader).await,
        "250 2.0.0 Message accepted\r\n"
    );
    writer.write_all(b"STARTTLS\r\n").await.unwrap();
    writer.flush().await.unwrap();
    assert_eq!(
        read_tls_reply(&mut reader).await,
        "554 5.7.1 TLS already active\r\n"
    );
}

#[tokio::test]
async fn smtp_session_closes_when_starttls_handshake_fails() {
    let (server, _) = test_tls_pair();
    let mut config = test_config(2);
    config.tls = Some(server);
    let mut client = SmtpClient::connect(config).await;
    let _ = client.reply().await;
    client.send("EHLO client.example\r\n").await;
    let _ = client.reply_text().await;
    client.send("STARTTLS\r\n").await;
    assert_eq!(client.reply().await, "220 2.0.0 Ready to start TLS\r\n");
    client.send("this is not a client hello\r\n").await;
    let mut buf = [0u8; 64];
    let mut received = Vec::new();
    loop {
        let n = tokio::time::timeout(Duration::from_secs(2), client.reader.read(&mut buf))
            .await
            .expect("server kept the failed STARTTLS session open")
            .unwrap();
        if n == 0 {
            break;
        }
        received.extend_from_slice(&buf[..n]);
        assert!(
            received.len() < 64,
            "server answered the failed handshake with SMTP"
        );
    }
    assert!(!received.windows(3).any(|window| window == b"500"));
}

#[test]
fn load_tls_server_reads_a_generated_certificate() {
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let dir = std::env::temp_dir().join(format!("simple-mail-tls-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    let loaded = load_tls_server(cert_path.to_str().unwrap(), key_path.to_str().unwrap()).unwrap();
    assert!(loaded.alpn_protocols.is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

async fn read_tls_reply<R>(reader: &mut R) -> String
where
    R: AsyncBufRead + Unpin,
{
    let mut all = String::new();
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
        .await
        .expect("timed out waiting for a TLS SMTP reply")
        .unwrap();
    assert!(n > 0, "connection closed before a TLS SMTP reply");
    all.push_str(&line);
    while line.chars().nth(3) == Some('-') {
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        all.push_str(&line);
    }
    all
}

#[tokio::test]
async fn smtp_session_rejects_commands_out_of_order() {
    let mut client = SmtpClient::connect(test_config(2)).await;
    let greeting = client.reply().await;
    assert!(greeting.starts_with("220"), "{greeting}");
    client.send("MAIL FROM:<sender@example.com>\r\n").await;
    let mail = client.reply().await;
    assert_eq!(mail, "503 5.5.1 Bad sequence of commands\r\n");
    client.send("EHLO client.example\r\n").await;
    let ehlo = client.reply().await;
    assert_eq!(ehlo, "250 2.0.0 OK\r\n");
    client.send("RCPT TO:<user@box.test>\r\n").await;
    let rcpt = client.reply().await;
    assert_eq!(rcpt, "503 5.5.1 Bad sequence of commands\r\n");
    client.send("MAIL FROM:<sender@example.com>\r\n").await;
    let accepted = client.reply().await;
    assert_eq!(accepted, "250 2.1.0 OK\r\n");
    client.send("DATA\r\n").await;
    let data = client.reply().await;
    assert_eq!(data, "503 5.5.1 Bad sequence of commands\r\n");
}

#[tokio::test]
async fn smtp_session_rejects_long_command_and_stays_open() {
    let mut client = SmtpClient::connect(test_config(2)).await;
    let _ = client.reply().await;
    let mut command = b"EHLO ".to_vec();
    command.extend(std::iter::repeat_n(b'a', 600));
    command.extend_from_slice(b"\r\n");
    client.send_bytes(&command).await;
    let rejected = client.reply().await;
    assert_eq!(rejected, "500 5.5.2 Command line too long\r\n");
    client.send("NOOP\r\n").await;
    let noop = client.reply().await;
    assert_eq!(noop, "250 2.0.0 OK\r\n");
}

#[tokio::test]
async fn smtp_session_rejects_oversize_envelope_and_body() {
    let mut client = SmtpClient::connect(test_config(2)).await;
    let _ = client.reply().await;
    client.send("EHLO client.example\r\n").await;
    let _ = client.reply().await;
    client
        .send("MAIL FROM:<sender@example.com> SIZE=52428801\r\n")
        .await;
    let too_big = client.reply().await;
    assert_eq!(too_big, "552 5.3.4 Message size exceeds fixed maximum\r\n");
    client
        .send("MAIL FROM:<sender@example.com> SIZE=30\r\n")
        .await;
    let mail = client.reply().await;
    assert_eq!(mail, "250 2.1.0 OK\r\n");
    client.send("RCPT TO:<user@box.test>\r\n").await;
    let rcpt = client.reply().await;
    assert_eq!(rcpt, "250 2.1.5 OK\r\n");
    client.send("DATA\r\n").await;
    let data = client.reply().await;
    assert_eq!(data, "354 End data with <CR><LF>.<CR><LF>\r\n");
    client
        .send("Subject: too-big\r\n\r\nthis body exceeds thirty bytes\r\n.\r\n")
        .await;
    let rejected = client.reply().await;
    assert_eq!(rejected, "552 5.3.4 Message size exceeds fixed maximum\r\n");
}

#[tokio::test]
async fn smtp_session_rejects_long_data_line() {
    let mut client = SmtpClient::connect(test_config(2)).await;
    let _ = client.reply().await;
    client.send("EHLO client.example\r\n").await;
    let _ = client.reply().await;
    client.send("MAIL FROM:<sender@example.com>\r\n").await;
    let _ = client.reply().await;
    client.send("RCPT TO:<user@box.test>\r\n").await;
    let _ = client.reply().await;
    client.send("DATA\r\n").await;
    let data = client.reply().await;
    assert_eq!(data, "354 End data with <CR><LF>.<CR><LF>\r\n");
    let mut line = vec![b'x'; 65_537];
    line.extend_from_slice(b"\r\n.\r\n");
    client.send_bytes(&line).await;
    let rejected = client.reply().await;
    assert_eq!(rejected, "552 5.3.4 Message size exceeds fixed maximum\r\n");
}

#[tokio::test]
async fn smtp_session_closes_when_command_times_out() {
    let mut config = test_config(2);
    config.smtp_command_timeout = std::time::Duration::from_secs(1);
    let mut client = SmtpClient::connect(config).await;
    let _ = client.reply().await;
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    let mut buf = [0u8; 8];
    let n = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        client.reader.read(&mut buf),
    )
    .await
    .expect("server kept the timed-out session open")
    .unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn read_smtp_data_keeps_binary_and_unstuffs_dots() {
    let mut payload = Vec::new();
    payload.extend_from_slice(b"Subject: t\r\n\r\n");
    payload.extend_from_slice(&[0xff, 0x00]);
    payload.extend_from_slice(b"\r\n..line\r\n.\r\nAFTER\r\n");
    let mut reader = BufReader::new(std::io::Cursor::new(payload));
    let data = read_smtp_data(&mut reader, SMTP_MAX_MESSAGE_BYTES)
        .await
        .unwrap();
    assert!(data.windows(2).any(|window| window == [0xff, 0x00]));
    assert!(data.windows(7).any(|window| window == b".line\r\n"));
    assert!(!data.windows(5).any(|window| window == b"AFTER"));
}

#[tokio::test]
async fn process_data_archives_every_recipient_and_keeps_legacy_primary() {
    let conn = test_redis().await;
    let primary = format!("one-{}@box.test", uuid::Uuid::new_v4().simple());
    let secondary = format!("two-{}@box.test", uuid::Uuid::new_v4().simple());
    let mut raw = format!(
        "From: Sender <sender@example.com>\r\nTo: {primary}\r\nSubject: Hello\r\nContent-Type: multipart/mixed; boundary=mix\r\n\r\n--mix\r\nContent-Type: text/plain; charset=iso-8859-1\r\n\r\ncode 123456 "
    )
    .into_bytes();
    raw.push(0xe9);
    raw.extend_from_slice(b"\r\n--mix\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"notes.txt\"\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n--mix--\r\n");
    let session = SmtpSession {
        peer: "203.0.113.8:2525".parse().unwrap(),
        mail_from: Some("sender@example.com".into()),
        rcpt_to: vec![primary.clone(), secondary.clone(), primary.clone()],
        greeted: true,
        extended: true,
        lmtp: false,
        submission: false,
        authenticated: None,
        smtp_utf8: false,
        body_binary: false,
        bdat_started: false,
        chunks: Vec::new(),
        dsn: EnvelopeDsn::default(),
        message_limit: SMTP_MAX_MESSAGE_BYTES,
        config: test_config(50),
        redis: conn.clone(),
        code_patterns: Arc::new(vec![Regex::new(r"\b\d{6}\b").unwrap()]),
        stats: Arc::new(Stats::default()),
    };
    session.process_data(&raw).await.unwrap();

    let mut conn = conn;
    let primary_messages = archive::list_messages(&mut conn, &primary, 50)
        .await
        .unwrap();
    let secondary_messages = archive::list_messages(&mut conn, &secondary, 50)
        .await
        .unwrap();
    assert_eq!(primary_messages.len(), 1);
    assert_eq!(secondary_messages.len(), 1);
    assert_eq!(primary_messages[0].id, secondary_messages[0].id);
    assert_eq!(primary_messages[0].subject, "Hello");
    assert!(primary_messages[0].has_attachment);
    assert_eq!(primary_messages[0].peer, "203.0.113.8:2525");
    assert_eq!(
        primary_messages[0].rcpt_to,
        vec![primary.clone(), secondary.clone()]
    );

    let primary_raw: HashMap<String, String> = conn
        .hgetall(format!("simple:mail:raw:{primary}"))
        .await
        .unwrap();
    let secondary_raw: HashMap<String, String> = conn
        .hgetall(format!("simple:mail:raw:{secondary}"))
        .await
        .unwrap();
    assert!(!primary_raw.is_empty());
    assert!(secondary_raw.is_empty());
    let primary_code: HashMap<String, String> = conn
        .hgetall(format!("simple:mail:code:{primary}"))
        .await
        .unwrap();
    let secondary_code: HashMap<String, String> = conn
        .hgetall(format!("simple:mail:code:{secondary}"))
        .await
        .unwrap();
    assert_eq!(primary_code.get("code").map(String::as_str), Some("123456"));
    assert!(secondary_code.is_empty());

    let stored = archive::load_raw(&mut conn, &primary_messages[0].id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored, raw);

    let state = Arc::new(ApiState {
        config: test_config(50),
        redis: conn,
        stats: Arc::new(Stats::default()),
    });
    let app = Router::new().merge(inbox::routes()).with_state(state);
    let id = &primary_messages[0].id;

    let denied = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/inbox?email={primary}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

    let foreign = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/inbox?email=person@other.test&id={id}"))
                .header("authorization", "Bearer test-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(foreign.status(), StatusCode::BAD_REQUEST);

    let message = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/email/message?email={primary}&id={id}"))
                .header("authorization", "Bearer test-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(message.status(), StatusCode::OK);
    let body = axum::body::to_bytes(message.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["message"]["plain"], "code 123456 \u{e9}\r\n");
    assert_eq!(json["envelope"]["mail_from"], "sender@example.com");
    assert_eq!(json["envelope"]["rcpt_to"][1], secondary);

    let part = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/email/part?email={secondary}&id={id}&path=1"))
                .header("authorization", "Bearer test-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(part.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(part.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(&bytes[..], b"hello");

    let missing = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/email/message?email={primary}&id={}",
                    uuid::Uuid::nil()
                ))
                .header("authorization", "Bearer test-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn mailbox_retains_only_the_newest_messages() {
    let mut conn = test_redis().await;
    let email = format!("trim-{}@box.test", uuid::Uuid::new_v4().simple());
    for index in 0..3 {
        let raw = format!("Subject: {index}\r\n\r\nbody {index}\r\n");
        let document = mail_view::inspect(raw.as_bytes()).unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        let meta = archive::MessageMeta::from_document(
            id.clone(),
            "2026-10-16T00:00:00+00:00".into(),
            raw.len() as u64,
            "sender@example.com".into(),
            vec![email.clone()],
            "127.0.0.1:1".into(),
            &document,
        );
        archive::record_message(
            &mut conn,
            120,
            2,
            &id,
            raw.as_bytes(),
            &meta,
            std::slice::from_ref(&email),
        )
        .await
        .unwrap();
    }
    let messages = archive::list_messages(&mut conn, &email, 2).await.unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0].subject, "2");
    assert_eq!(messages[1].subject, "1");
}

#[tokio::test]
async fn mailbox_submit_is_readable_on_the_same_path() {
    let source = include_str!("web/inbox.rs");
    assert!(
        !source.contains("simple:mail:"),
        "the reader must not assemble Redis keys"
    );

    let conn = test_redis().await;
    let config = test_config(50);
    let local = format!("box-{}@box.test", uuid::Uuid::new_v4().simple());
    let listed_raw = format!(
        "From: Sender <sender@example.com>\r\nTo: {local}\r\nSubject: Listed\r\n\r\nlisted body\r\n"
    );
    let session = SmtpSession {
        peer: "203.0.113.9:2525".parse().unwrap(),
        mail_from: Some("sender@example.com".into()),
        rcpt_to: vec![local.clone()],
        greeted: true,
        extended: true,
        lmtp: false,
        submission: false,
        authenticated: None,
        smtp_utf8: false,
        body_binary: false,
        bdat_started: false,
        chunks: Vec::new(),
        dsn: EnvelopeDsn::default(),
        message_limit: SMTP_MAX_MESSAGE_BYTES,
        config: config.clone(),
        redis: conn.clone(),
        code_patterns: Arc::new(Vec::new()),
        stats: Arc::new(Stats::default()),
    };
    session.process_data(listed_raw.as_bytes()).await.unwrap();

    let mut conn = conn;
    let listed = mailbox::list(&mut conn, &local, 50)
        .await
        .expect("mailbox list");
    let state = Arc::new(ApiState {
        config: config.clone(),
        redis: conn.clone(),
        stats: Arc::new(Stats::default()),
    });
    let app = Router::new().merge(inbox::routes()).with_state(state);
    let inbox = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/inbox?email={local}"))
                .header("authorization", "Bearer test-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(inbox.status(), StatusCode::OK);
    let inbox_body = axum::body::to_bytes(inbox.into_body(), usize::MAX)
        .await
        .unwrap();
    let inbox_json: serde_json::Value = serde_json::from_slice(&inbox_body).unwrap();
    assert_eq!(inbox_json["messages"][0]["id"], listed[0].id);
    assert_eq!(inbox_json["messages"][0]["subject"], "Listed");

    let stored = mailbox::message(&mut conn, &local, &listed[0].id, 50)
        .await
        .unwrap();
    assert_eq!(stored.raw, listed_raw.as_bytes());
    let part = mailbox::part(&mut conn, &local, &listed[0].id, "", 50)
        .await
        .unwrap();
    assert_eq!(part.bytes, b"listed body\r\n");
    let flags = mailbox::set_flags(
        &mut conn,
        &local,
        &listed[0].id,
        50,
        &["\\Seen".to_string()],
    )
    .await
    .unwrap();
    assert_eq!(flags, vec!["\\Seen".to_string()]);
    let flagged = mailbox::message(&mut conn, &local, &listed[0].id, 50)
        .await
        .unwrap();
    assert_eq!(flagged.meta.flags, vec!["\\Seen".to_string()]);

    let sent_raw = format!(
        "From: Sender <sender@box.test>\r\nTo: {local}\r\nSubject: Sent\r\n\r\nsent body\r\n"
    );
    let delivery = mailbox::Delivery {
        domain: config.domain.clone(),
        ttl_seconds: config.archive_ttl as i64,
        max_messages: config.archive_max_messages as isize,
        smarthost: None,
        tls: None,
        dkim_selector: None,
        dkim_domain: None,
        dkim_private_key: None,
        quota_max_bytes: 0,
    };
    let sent_id = mailbox::submit(
        &mut conn,
        &delivery,
        "sender@box.test",
        std::slice::from_ref(&local),
        sent_raw.as_bytes(),
    )
    .await
    .expect("local submit")
    .id
    .expect("local submit returns an id");
    let message = app
        .oneshot(
            Request::builder()
                .uri(format!("/v1/email/message?email={local}&id={sent_id}"))
                .header("authorization", "Bearer test-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(message.status(), StatusCode::OK);
    let message_body = axum::body::to_bytes(message.into_body(), usize::MAX)
        .await
        .unwrap();
    let message_json: serde_json::Value = serde_json::from_slice(&message_body).unwrap();
    assert_eq!(message_json["message"]["plain"], "sent body\r\n");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = listener.local_addr().unwrap();
    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    let slot = received.clone();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        writer.write_all(b"220 mock ESMTP\r\n").await.unwrap();
        let _ = read_mock_line(&mut reader).await;
        writer.write_all(b"250 OK\r\n").await.unwrap();
        let _ = read_mock_line(&mut reader).await;
        writer.write_all(b"250 2.1.0 OK\r\n").await.unwrap();
        let _ = read_mock_line(&mut reader).await;
        writer.write_all(b"250 2.1.5 OK\r\n").await.unwrap();
        let _ = read_mock_line(&mut reader).await;
        writer
            .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
            .await
            .unwrap();
        let body = read_mock_data(&mut reader).await;
        *slot.lock().unwrap() = body;
        writer.write_all(b"250 2.0.0 OK\r\n").await.unwrap();
    });
    let foreign = "user@other.test".to_string();
    let foreign_raw = b"Subject: foreign\r\n\r\nforeign body\r\n".to_vec();
    let mut foreign_delivery = delivery;
    foreign_delivery.smarthost = Some(relay);
    let foreign_id = mailbox::submit(
        &mut conn,
        &foreign_delivery,
        "sender@box.test",
        std::slice::from_ref(&foreign),
        &foreign_raw,
    )
    .await
    .expect("foreign submit");
    assert!(foreign_id.id.is_none());
    assert!(!foreign_id.queued);
    assert_eq!(received.lock().unwrap().as_slice(), foreign_raw.as_slice());
}

async fn read_mock_line(reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
    let mut line = String::new();
    tokio::io::AsyncBufReadExt::read_line(reader, &mut line)
        .await
        .unwrap();
    line
}

async fn read_mock_data(reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> Vec<u8> {
    let mut raw = Vec::new();
    loop {
        let mut line = String::new();
        tokio::io::AsyncBufReadExt::read_line(reader, &mut line)
            .await
            .unwrap();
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

#[tokio::test]
async fn reader_sends_plain_text_from_the_page() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = listener.local_addr().unwrap();
    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    let slot = received.clone();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        writer.write_all(b"220 mock ESMTP\r\n").await.unwrap();
        let _ = read_mock_line(&mut reader).await;
        writer.write_all(b"250 OK\r\n").await.unwrap();
        let _ = read_mock_line(&mut reader).await;
        writer.write_all(b"250 2.1.0 OK\r\n").await.unwrap();
        let _ = read_mock_line(&mut reader).await;
        writer.write_all(b"250 2.1.5 OK\r\n").await.unwrap();
        let _ = read_mock_line(&mut reader).await;
        writer
            .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
            .await
            .unwrap();
        let body = read_mock_data(&mut reader).await;
        *slot.lock().unwrap() = body;
        writer.write_all(b"250 2.0.0 OK\r\n").await.unwrap();
    });

    let mut config = test_config(50);
    config.outbound_smarthost = Some(relay);
    let state = Arc::new(ApiState {
        config,
        redis: test_redis().await,
        stats: Arc::new(Stats::default()),
    });
    let app = Router::new().merge(inbox::routes()).with_state(state);
    let page = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let html = String::from_utf8(
        axum::body::to_bytes(page.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        html.contains("id=\"reader\""),
        "the existing reader stays on the page"
    );
    assert!(
        html.contains("id=\"send-to\""),
        "the page needs a recipient field"
    );
    assert!(html.contains("id=\"send-subject\""));
    assert!(html.contains("id=\"send-text\""));
    let script = include_str!("web/assets/app.js");
    assert!(script.contains("/v1/email/send"));
    assert!(script.contains("errorMessage"));
    assert!(script.contains("正在发送"));
    assert!(html.contains("id=\"send-button\""));

    let denied = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/email/send")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"from":"sender@box.test","to":"user@box.test","subject":"Hi","text":"hello"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

    let missing = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/email/send")
                .header("content-type", "application/json")
                .header("authorization", "Bearer test-token")
                .body(Body::from(
                    r#"{"from":"sender@box.test","to":"","subject":"Hi","text":"hello"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::BAD_REQUEST);
    let missing_body = axum::body::to_bytes(missing.into_body(), usize::MAX)
        .await
        .unwrap();
    let missing_json: serde_json::Value = serde_json::from_slice(&missing_body).unwrap();
    assert!(
        missing_json["message"]
            .as_str()
            .unwrap_or("")
            .contains("收件人"),
        "{missing_json}"
    );

    let local = format!("to-{}@box.test", uuid::Uuid::new_v4().simple());
    let sent = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/email/send")
                .header("content-type", "application/json")
                .header("authorization", "Bearer test-token")
                .body(Body::from(format!(
                    r#"{{"from":"sender@box.test","to":"{local}","subject":"Local","text":"sent body"}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sent.status(), StatusCode::OK);
    let sent_body = axum::body::to_bytes(sent.into_body(), usize::MAX)
        .await
        .unwrap();
    let sent_json: serde_json::Value = serde_json::from_slice(&sent_body).unwrap();
    let id = sent_json["id"].as_str().unwrap();
    let message = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/email/message?email={local}&id={id}"))
                .header("authorization", "Bearer test-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(message.status(), StatusCode::OK);
    let message_body = axum::body::to_bytes(message.into_body(), usize::MAX)
        .await
        .unwrap();
    let message_json: serde_json::Value = serde_json::from_slice(&message_body).unwrap();
    assert_eq!(message_json["message"]["plain"], "sent body\r\n");

    let foreign = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/email/send")
                .header("content-type", "application/json")
                .header("authorization", "Bearer test-token")
                .body(Body::from(
                    r#"{"from":"sender@box.test","to":"user@other.test","subject":"Foreign","text":"foreign body"}"#.replace(
                        "foreign body",
                        &format!("foreign body {}", uuid::Uuid::new_v4().simple()),
                    ),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(foreign.status(), StatusCode::OK);
    let delivered = String::from_utf8(received.lock().unwrap().clone()).unwrap();
    assert!(delivered.contains("Subject: Foreign\r\n"), "{delivered}");
    assert!(delivered.contains("foreign body"), "{delivered}");
    assert!(!delivered.contains("MAIL FROM"), "{delivered}");
}

#[tokio::test]
async fn reader_send_same_content_once() {
    let state = Arc::new(ApiState {
        config: test_config(50),
        redis: test_redis().await,
        stats: Arc::new(Stats::default()),
    });
    let app = Router::new()
        .merge(inbox::routes())
        .with_state(state.clone());
    let local = format!("once-{}@box.test", uuid::Uuid::new_v4().simple());
    let body = format!(
        r#"{{"from":"sender@box.test","to":"{local}","subject":"Once","text":"same body"}}"#
    );
    let first = post_plain_send(app.clone(), &body).await;
    assert_eq!(first.0, StatusCode::OK);
    assert_eq!(first.1["duplicate"], false);
    let second = post_plain_send(app.clone(), &body).await;
    assert_eq!(second.0, StatusCode::OK);
    assert_eq!(second.1["duplicate"], true);
    assert_eq!(second.1["id"], first.1["id"]);
    assert_eq!(second.1["digest"], first.1["digest"]);
    let changed = body.replace("same body", "other body");
    let third = post_plain_send(app.clone(), &changed).await;
    assert_eq!(third.0, StatusCode::OK);
    assert_eq!(third.1["duplicate"], false);
    assert_ne!(third.1["id"], first.1["id"]);

    let listed = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/inbox?email={local}"))
                .header("authorization", "Bearer test-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(listed.status(), StatusCode::OK);
    let listed_body = axum::body::to_bytes(listed.into_body(), usize::MAX)
        .await
        .unwrap();
    let listed_json: serde_json::Value = serde_json::from_slice(&listed_body).unwrap();
    assert_eq!(listed_json["messages"].as_array().map(Vec::len), Some(2));

    let digest = mailbox::message_digest("sender@box.test", &local, "Pending", "wait");
    let mut conn = state.redis.clone();
    redis::cmd("SET")
        .arg(format!("simple:mail:send:{digest}"))
        .arg("pending")
        .arg("EX")
        .arg(60)
        .query_async::<_, ()>(&mut conn)
        .await
        .unwrap();
    let pending = post_plain_send(
        app,
        &format!(
            r#"{{"from":"sender@box.test","to":"{local}","subject":"Pending","text":"wait"}}"#
        ),
    )
    .await;
    assert_eq!(pending.0, StatusCode::CONFLICT);
    assert_eq!(pending.1["message"], "这封邮件正在发送");
}

#[tokio::test]
async fn delivery_queue_retries_a_temporary_rejection_once() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = listener.local_addr().unwrap();
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = attempts.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let attempt = count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let (reader, mut writer) = stream.into_split();
                let mut reader = tokio::io::BufReader::new(reader);
                let _ = writer.write_all(b"220 ready\r\n").await;
                let mut line = String::new();
                let _ = reader.read_line(&mut line).await;
                let _ = writer.write_all(b"250 EHLO\r\n").await;
                line.clear();
                let _ = reader.read_line(&mut line).await;
                let _ = writer.write_all(b"250 MAIL\r\n").await;
                line.clear();
                let _ = reader.read_line(&mut line).await;
                if attempt == 0 {
                    let _ = writer.write_all(b"450 4.7.1 try later\r\n").await;
                    return;
                }
                let _ = writer.write_all(b"250 RCPT\r\n").await;
                line.clear();
                let _ = reader.read_line(&mut line).await;
                let _ = writer.write_all(b"354 Go\r\n").await;
                loop {
                    line.clear();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 || line.trim() == "." {
                        break;
                    }
                }
                let _ = writer.write_all(b"250 queued\r\n").await;
            });
        }
    });
    let mut config = test_config(50);
    config.outbound_smarthost = Some(relay);
    let state = Arc::new(ApiState {
        config,
        redis: test_redis().await,
        stats: Arc::new(Stats::default()),
    });
    let app = Router::new()
        .merge(inbox::routes())
        .with_state(state.clone());
    let local = format!("queue-{}@other.test", uuid::Uuid::new_v4().simple());
    let body =
        format!(r#"{{"from":"sender@box.test","to":"{local}","subject":"Queue","text":"later"}}"#);
    let first = post_plain_send(app.clone(), &body).await;
    assert_eq!(first.0, StatusCode::OK, "{:?}", first.1);
    assert_eq!(first.1["queued"], true);
    let second = post_plain_send(app, &body).await;
    assert_eq!(second.1["duplicate"], true);
    assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
    let mut conn = state.redis.clone();
    let ids: Vec<String> = redis::cmd("ZRANGE")
        .arg("simple:mail:queue")
        .arg(0)
        .arg(-1)
        .query_async(&mut conn)
        .await
        .unwrap();
    assert_eq!(ids.len(), 1);
    queue::make_due(&mut conn, &ids[0]).await.unwrap();
    queue::pump(
        &mut conn,
        &queue::Pump {
            smarthost: Some(relay),
            tls: None,
            reporting_domain: "box.test".into(),
        },
    )
    .await
    .unwrap();
    assert_eq!(queue::pending(&mut conn).await.unwrap(), 0);
    assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[tokio::test]
async fn archive_without_ttl_does_not_expire() {
    let mut conn = test_redis().await;
    let id = format!("keep-{}", uuid::Uuid::new_v4().simple());
    let email = format!("{id}@box.test");
    let meta = archive::MessageMeta {
        id: id.clone(),
        received_at: "2026-11-09T00:00:00Z".into(),
        size: 3,
        mail_from: "sender@box.test".into(),
        rcpt_to: vec![email.clone()],
        peer: "submission".into(),
        subject: "Keep".into(),
        from: "sender@box.test".into(),
        date: String::new(),
        has_attachment: false,
        content_type: "text/plain".into(),
        preview: "raw".into(),
        envelope_id: None,
        ret: None,
        recipient_dsn: Vec::new(),
        require_tls: false,
        flags: Vec::new(),
        uid: 0,
        mdn_sent: false,
    };
    archive::record_message(&mut conn, 0, 10, &id, b"raw", &meta, &[email])
        .await
        .unwrap();
    let ttl: i64 = redis::cmd("TTL")
        .arg(archive::message_key(&id))
        .query_async(&mut conn)
        .await
        .unwrap();
    assert_eq!(ttl, -1);
}

async fn post_plain_send(app: Router, body: &str) -> (StatusCode, serde_json::Value) {
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/email/send")
                .header("content-type", "application/json")
                .header("authorization", "Bearer test-token")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn reader_send_uses_the_configured_trust() {
    let (server_tls, trust) = test_tls_pair();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = listener.local_addr().unwrap();
    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    let slot = received.clone();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        writer.write_all(b"220 mock ESMTP\r\n").await.unwrap();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            if line.to_ascii_uppercase().starts_with("EHLO") {
                writer
                    .write_all(b"250-mock\r\n250-STARTTLS\r\n250 OK\r\n")
                    .await
                    .unwrap();
                continue;
            }
            if line.to_ascii_uppercase().starts_with("STARTTLS") {
                writer
                    .write_all(b"220 2.0.0 Ready to start TLS\r\n")
                    .await
                    .unwrap();
                break;
            }
            writer
                .write_all(b"530 5.7.0 Must issue STARTTLS first\r\n")
                .await
                .unwrap();
        }
        let tcp = reader.into_inner().reunite(writer).unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(server_tls)
            .accept(tcp)
            .await
            .unwrap();
        let (reader, mut writer) = tokio::io::split(tls);
        let mut reader = BufReader::new(reader);
        let _ = tls_line(&mut reader).await;
        writer.write_all(b"250-mock\r\n250 OK\r\n").await.unwrap();
        let _ = tls_line(&mut reader).await;
        writer.write_all(b"250 2.1.0 OK\r\n").await.unwrap();
        let _ = tls_line(&mut reader).await;
        writer.write_all(b"250 2.1.5 OK\r\n").await.unwrap();
        let _ = tls_line(&mut reader).await;
        writer
            .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
            .await
            .unwrap();
        let body = tls_data(&mut reader).await;
        *slot.lock().unwrap() = body;
        writer.write_all(b"250 2.0.0 OK\r\n").await.unwrap();
    });

    let mut config = test_config(50);
    config.outbound_smarthost = Some(relay);
    config.outbound_tls = Some(trust);
    let state = Arc::new(ApiState {
        config,
        redis: test_redis().await,
        stats: Arc::new(Stats::default()),
    });
    let app = Router::new().merge(inbox::routes()).with_state(state);
    let sent = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/email/send")
                .header("content-type", "application/json")
                .header("authorization", "Bearer test-token")
                .body(Body::from(
                    r#"{"from":"sender@box.test","to":"user@localhost","subject":"Trusted","text":"trusted body"}"#.replace(
                        "trusted body",
                        &format!("trusted body {}", uuid::Uuid::new_v4().simple()),
                    ),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = sent.status();
    let sent_body = axum::body::to_bytes(sent.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK, "{sent_body:?}");
    let delivered = String::from_utf8(received.lock().unwrap().clone()).unwrap();
    assert!(delivered.contains("Subject: Trusted\r\n"), "{delivered}");
    assert!(delivered.contains("trusted body"), "{delivered}");
}

#[tokio::test]
async fn imap_fetches_the_delivered_body_and_expunges() {
    let source = include_str!("protocols/imap.rs");
    assert!(
        !source.contains("simple:mail:"),
        "imap must use the mailbox module"
    );

    let (server_tls, client_tls) = test_tls_pair();
    let mut config = test_config(50);
    config.tls = Some(server_tls);
    config.mailbox_password = Some("mailbox-secret".into());
    let local = format!("imap-{}@box.test", uuid::Uuid::new_v4().simple());
    let raw = format!(
        "From: Sender <sender@example.com>\r\nTo: {local}\r\nSubject: Imap\r\n\r\nimap body\r\n"
    );
    let session = SmtpSession {
        peer: "203.0.113.40:2525".parse().unwrap(),
        mail_from: Some("sender@example.com".into()),
        rcpt_to: vec![local.clone()],
        greeted: true,
        extended: true,
        lmtp: false,
        submission: false,
        authenticated: None,
        smtp_utf8: false,
        body_binary: false,
        bdat_started: false,
        chunks: Vec::new(),
        dsn: EnvelopeDsn::default(),
        message_limit: SMTP_MAX_MESSAGE_BYTES,
        config: config.clone(),
        redis: test_redis().await,
        code_patterns: Arc::new(Vec::new()),
        stats: Arc::new(Stats::default()),
    };
    session.process_data(raw.as_bytes()).await.unwrap();

    let (mut reader, mut writer) = connect_imap(config).await;
    let greeting = imap_line(&mut reader).await;
    assert!(greeting.starts_with("* OK"), "{greeting}");
    let before = imap_exchange(&mut writer, &mut reader, "A1", "CAPABILITY").await;
    assert!(before.contains("STARTTLS"), "{before}");
    assert!(!before.to_ascii_uppercase().contains("AUTH"), "{before}");
    let early = imap_exchange(
        &mut writer,
        &mut reader,
        "A2",
        &format!("LOGIN {local} mailbox-secret"),
    )
    .await;
    assert!(early.starts_with("A2 NO"), "{early}");
    assert!(!early.contains("mailbox-secret"), "{early}");

    let ready = imap_exchange(&mut writer, &mut reader, "A3", "STARTTLS").await;
    assert!(ready.starts_with("A3 OK"), "{ready}");
    let raw_reader = reader.into_inner();
    let tcp = raw_reader.reunite(writer).unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_tls);
    let name = tokio_rustls::rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(name, tcp).await.unwrap();
    let (tls_reader, mut writer) = tokio::io::split(tls);
    let mut reader = BufReader::new(tls_reader);
    let secure = imap_exchange(&mut writer, &mut reader, "A4", "CAPABILITY").await;
    assert!(
        secure.to_ascii_uppercase().contains("AUTH=PLAIN"),
        "{secure}"
    );
    assert!(
        !secure.to_ascii_uppercase().contains("STARTTLS"),
        "{secure}"
    );
    let wrong = imap_exchange(
        &mut writer,
        &mut reader,
        "A5",
        &format!("LOGIN {local} wrong-password"),
    )
    .await;
    assert!(wrong.starts_with("A5 NO"), "{wrong}");
    assert!(!wrong.contains("wrong-password"), "{wrong}");

    let mut token = Vec::new();
    token.push(0);
    token.extend(local.as_bytes());
    token.push(0);
    token.extend(b"mailbox-secret");
    let encoded = mail_view::base64_encode(&token);
    let authed = imap_exchange(
        &mut writer,
        &mut reader,
        "A6",
        &format!("AUTHENTICATE PLAIN {encoded}"),
    )
    .await;
    assert!(authed.starts_with("A6 OK"), "{authed}");
    assert!(!authed.contains("mailbox-secret"), "{authed}");

    let listed = imap_exchange(&mut writer, &mut reader, "A7", "LIST \"\" \"*\"").await;
    assert!(listed.contains("INBOX"), "{listed}");
    assert!(!listed.to_ascii_uppercase().contains("SENT"), "{listed}");
    let created = imap_exchange(&mut writer, &mut reader, "A8", "CREATE Sent").await;
    assert!(created.starts_with("A8 OK"), "{created}");
    let examined = imap_exchange(&mut writer, &mut reader, "A9", "EXAMINE INBOX").await;
    assert!(examined.contains("READ-ONLY"), "{examined}");
    let refused = imap_exchange(&mut writer, &mut reader, "A10", "STORE 1 +FLAGS (\\Seen)").await;
    assert!(refused.starts_with("A10 NO"), "{refused}");
    let closed = imap_exchange(&mut writer, &mut reader, "A11", "CLOSE").await;
    assert!(closed.starts_with("A11 OK"), "{closed}");
    let missing = imap_exchange(&mut writer, &mut reader, "A12", "SELECT Other").await;
    assert!(missing.starts_with("A12 NO"), "{missing}");
    let selected = imap_exchange(&mut writer, &mut reader, "A13", "SELECT INBOX").await;
    assert!(selected.contains("A13 OK"), "{selected}");
    assert!(selected.contains("EXISTS"), "{selected}");
    let status = imap_exchange(
        &mut writer,
        &mut reader,
        "A14",
        "STATUS INBOX (MESSAGES UNSEEN)",
    )
    .await;
    assert!(status.contains("MESSAGES"), "{status}");
    let found = imap_exchange(&mut writer, &mut reader, "A15", "SEARCH SUBJECT Imap").await;
    assert!(found.contains("* SEARCH 1"), "{found}");
    let uids = imap_exchange(&mut writer, &mut reader, "A16", "UID SEARCH ALL").await;
    assert!(uids.contains("* SEARCH "), "{uids}");

    let fetched = imap_exchange(&mut writer, &mut reader, "A17", "FETCH 1 (BODY[] FLAGS)").await;
    assert!(fetched.contains("imap body"), "{fetched}");
    let stored = imap_exchange(&mut writer, &mut reader, "A18", "STORE 1 +FLAGS (\\Seen)").await;
    assert!(stored.contains("\\Seen"), "{stored}");
    let mut redis = test_redis().await;
    let messages = mailbox::list(&mut redis, &local, 50).await.unwrap();
    assert!(
        messages
            .iter()
            .any(|message| message.flags.iter().any(|flag| flag == "\\Seen")),
        "{messages:?}"
    );

    let deleted = imap_exchange(
        &mut writer,
        &mut reader,
        "A19",
        "STORE 1 +FLAGS (\\Deleted)",
    )
    .await;
    assert!(deleted.contains("\\Deleted"), "{deleted}");
    let expunged = imap_exchange(&mut writer, &mut reader, "A20", "EXPUNGE").await;
    assert!(expunged.contains("EXPUNGE"), "{expunged}");
    assert!(
        expunged.starts_with("* ") || expunged.contains("\r\n* "),
        "{expunged}"
    );
    let left = mailbox::list(&mut redis, &local, 50).await.unwrap();
    assert!(left.is_empty(), "{left:?}");

    writer
        .write_all(b"A21 APPEND INBOX (\\Seen) {11}\r\n")
        .await
        .unwrap();
    writer.flush().await.unwrap();
    let continued = imap_line(&mut reader).await;
    assert!(continued.starts_with('+'), "{continued}");
    writer.write_all(b"append body").await.unwrap();
    writer.flush().await.unwrap();
    let appended = imap_until_tag(&mut reader, "A21").await;
    assert!(appended.starts_with("A21 OK"), "{appended}");
    let again = mailbox::list(&mut redis, &local, 50).await.unwrap();
    assert_eq!(again.len(), 1, "{again:?}");
    let copied = imap_exchange(&mut writer, &mut reader, "A22", "COPY 1 Sent").await;
    assert!(copied.starts_with("A22 OK"), "{copied}");
    let sent = imap_exchange(&mut writer, &mut reader, "A23", "SELECT Sent").await;
    assert!(sent.contains("1 EXISTS"), "{sent}");
    let idle = imap_exchange(&mut writer, &mut reader, "A24", "NOOP").await;
    assert!(idle.starts_with("A24 OK"), "{idle}");
    let _ = imap_exchange(&mut writer, &mut reader, "A25", "LOGOUT").await;
}

#[tokio::test]
async fn imap_folder_can_be_selected_and_idle_sees_new_mail() {
    let (server_tls, client_tls) = test_tls_pair();
    let mut config = test_config(50);
    config.tls = Some(server_tls);
    config.mailbox_password = Some("mailbox-secret".into());
    let local = format!("idle-{}@box.test", uuid::Uuid::new_v4().simple());
    let (mut reader, mut writer) = connect_imap(config).await;
    let greeting = imap_line(&mut reader).await;
    assert!(greeting.starts_with("* OK"), "{greeting}");
    let ready = imap_exchange(&mut writer, &mut reader, "B1", "STARTTLS").await;
    assert!(ready.starts_with("B1 OK"), "{ready}");
    let raw_reader = reader.into_inner();
    let tcp = raw_reader.reunite(writer).unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_tls);
    let name = tokio_rustls::rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(name, tcp).await.unwrap();
    let (tls_reader, mut writer) = tokio::io::split(tls);
    let mut reader = BufReader::new(tls_reader);
    let authed = imap_exchange(
        &mut writer,
        &mut reader,
        "B2",
        &format!("LOGIN {local} mailbox-secret"),
    )
    .await;
    assert!(authed.starts_with("B2 OK"), "{authed}");
    let created = imap_exchange(&mut writer, &mut reader, "B3", "CREATE Work").await;
    assert!(created.starts_with("B3 OK"), "{created}");
    let listed = imap_exchange(&mut writer, &mut reader, "B4", "LIST \"\" \"*\"").await;
    assert!(listed.contains("work"), "{listed}");
    let missing = imap_exchange(&mut writer, &mut reader, "B5", "SELECT Missing").await;
    assert!(missing.starts_with("B5 NO"), "{missing}");
    let empty = imap_exchange(&mut writer, &mut reader, "B6", "SELECT Work").await;
    assert!(empty.contains("0 EXISTS"), "{empty}");
    let closed = imap_exchange(&mut writer, &mut reader, "B7", "CLOSE").await;
    assert!(closed.starts_with("B7 OK"), "{closed}");
    let inbox = imap_exchange(&mut writer, &mut reader, "B8", "SELECT INBOX").await;
    assert!(inbox.contains("B8 OK"), "{inbox}");
    writer.write_all(b"B9 IDLE\r\n").await.unwrap();
    writer.flush().await.unwrap();
    let plus = imap_line(&mut reader).await;
    assert!(plus.starts_with('+'), "{plus}");
    let raw = format!(
        "From: Sender <sender@example.com>\r\nTo: {local}\r\nSubject: Ping\r\n\r\nhello idle\r\n"
    );
    let document = mail_view::inspect(raw.as_bytes()).unwrap();
    let id = uuid::Uuid::new_v4().to_string();
    let meta = archive::MessageMeta::from_document(
        id.clone(),
        chrono::Utc::now().to_rfc3339(),
        raw.len() as u64,
        "sender@example.com".into(),
        vec![local.clone()],
        "test".into(),
        &document,
    );
    let mut redis = test_redis().await;
    archive::record_message(
        &mut redis,
        60,
        50,
        &id,
        raw.as_bytes(),
        &meta,
        std::slice::from_ref(&local),
    )
    .await
    .unwrap();
    let arrived = imap_line(&mut reader).await;
    assert!(arrived.contains("EXISTS"), "{arrived}");
    writer.write_all(b"DONE\r\n").await.unwrap();
    writer.flush().await.unwrap();
    let done = imap_until_tag(&mut reader, "B9").await;
    assert!(done.contains("B9 OK"), "{done}");
    let copied = imap_exchange(&mut writer, &mut reader, "B10", "COPY 1 Work").await;
    assert!(copied.starts_with("B10 OK"), "{copied}");
    let work = imap_exchange(&mut writer, &mut reader, "B11", "SELECT Work").await;
    assert!(work.contains("1 EXISTS"), "{work}");
    let body = imap_exchange(&mut writer, &mut reader, "B12", "FETCH 1 (BODY.PEEK[])").await;
    assert!(body.contains("hello idle"), "{body}");
    let removed = imap_exchange(&mut writer, &mut reader, "B13", "DELETE Work").await;
    assert!(removed.starts_with("B13 OK"), "{removed}");
    let gone = imap_exchange(&mut writer, &mut reader, "B14", "SELECT Work").await;
    assert!(gone.starts_with("B14 NO"), "{gone}");
}

async fn connect_imap(config: Config) -> (BufReader<OwnedReadHalf>, OwnedWriteHalf) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let redis = test_redis().await;
    tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.unwrap();
        let _ = imap::serve(config, redis, peer, stream).await;
    });
    let stream = TcpStream::connect(addr).await.unwrap();
    stream.set_nodelay(true).unwrap();
    let (reader, writer) = stream.into_split();
    (BufReader::new(reader), writer)
}

async fn imap_line<R>(reader: &mut R) -> String
where
    R: AsyncBufRead + Unpin,
{
    let mut line = String::new();
    let read = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line)).await;
    assert!(read.is_ok(), "timed out waiting for IMAP");
    line
}

async fn imap_exchange<W, R>(writer: &mut W, reader: &mut R, tag: &str, command: &str) -> String
where
    W: AsyncWrite + Unpin,
    R: AsyncBufRead + Unpin,
{
    writer
        .write_all(format!("{tag} {command}\r\n").as_bytes())
        .await
        .unwrap();
    writer.flush().await.unwrap();
    imap_until_tag(reader, tag).await
}

async fn imap_until_tag<R>(reader: &mut R, tag: &str) -> String
where
    R: AsyncBufRead + Unpin,
{
    let mut out = Vec::new();
    let prefix = format!("{tag} ");
    loop {
        let mut line = String::new();
        let read = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line)).await;
        assert!(
            read.is_ok(),
            "timed out waiting for {tag}: {}",
            text_of(&out)
        );
        if line.is_empty() {
            break;
        }
        let literal = imap_literal_len(&line);
        out.extend_from_slice(line.as_bytes());
        if let Some(count) = literal {
            let mut body = vec![0; count];
            let read =
                tokio::time::timeout(Duration::from_secs(2), reader.read_exact(&mut body)).await;
            assert!(read.is_ok(), "timed out reading an IMAP literal");
            out.extend_from_slice(&body);
        }
        if line.starts_with(&prefix) || line.starts_with(&format!("{tag}\r")) {
            break;
        }
    }
    text_of(&out)
}

fn imap_literal_len(line: &str) -> Option<usize> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let start = trimmed.rfind('{')?;
    let end = trimmed.rfind('}')?;
    if end <= start || end + 1 != trimmed.len() {
        return None;
    }
    let number = trimmed[start + 1..end].trim_end_matches('+');
    number.parse().ok()
}

fn text_of(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[tokio::test]
async fn pop3_retrieves_the_original_bytes_and_deletes_on_quit() {
    let source = include_str!("protocols/pop3.rs");
    assert!(
        !source.contains("simple:mail:"),
        "pop3 must use the mailbox module"
    );

    let (server_tls, client_tls) = test_tls_pair();
    let mut config = test_config(50);
    config.tls = Some(server_tls);
    config.mailbox_password = Some("mailbox-secret".into());
    let local = format!("pop-{}@box.test", uuid::Uuid::new_v4().simple());
    let raw = format!(
        "From: Sender <sender@example.com>\r\nTo: {local}\r\nSubject: Pop\r\n\r\npop body\r\n"
    );
    let session = SmtpSession {
        peer: "203.0.113.41:2525".parse().unwrap(),
        mail_from: Some("sender@example.com".into()),
        rcpt_to: vec![local.clone()],
        greeted: true,
        extended: true,
        lmtp: false,
        submission: false,
        authenticated: None,
        smtp_utf8: false,
        body_binary: false,
        bdat_started: false,
        chunks: Vec::new(),
        dsn: EnvelopeDsn::default(),
        message_limit: SMTP_MAX_MESSAGE_BYTES,
        config: config.clone(),
        redis: test_redis().await,
        code_patterns: Arc::new(Vec::new()),
        stats: Arc::new(Stats::default()),
    };
    session.process_data(raw.as_bytes()).await.unwrap();

    let (mut reader, mut writer) = connect_pop(config.clone()).await;
    let greeting = pop_line(&mut reader).await;
    assert!(greeting.starts_with("+OK"), "{greeting}");
    let caps = pop_multiline(&mut writer, &mut reader, "CAPABILITY").await;
    assert!(caps.contains("STLS"), "{caps}");
    let early = pop_command(&mut writer, &mut reader, &format!("USER {local}")).await;
    assert!(early.starts_with("-ERR"), "{early}");

    let ready = pop_command(&mut writer, &mut reader, "STLS").await;
    assert!(ready.starts_with("+OK"), "{ready}");
    let raw_reader = reader.into_inner();
    let tcp = raw_reader.reunite(writer).unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_tls.clone());
    let name = tokio_rustls::rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(name.clone(), tcp).await.unwrap();
    let (tls_reader, mut writer) = tokio::io::split(tls);
    let mut reader = BufReader::new(tls_reader);
    let secure = pop_multiline(&mut writer, &mut reader, "CAPABILITY").await;
    assert!(
        secure.contains("UIDL") && secure.contains("TOP"),
        "{secure}"
    );
    assert!(!secure.contains("STLS"), "{secure}");
    let _ = pop_command(&mut writer, &mut reader, &format!("USER {local}")).await;
    let wrong = pop_command(&mut writer, &mut reader, "PASS wrong-password").await;
    assert!(wrong.starts_with("-ERR"), "{wrong}");
    assert!(!wrong.contains("wrong-password"), "{wrong}");
    let _ = pop_command(&mut writer, &mut reader, &format!("USER {local}")).await;
    let authed = pop_command(&mut writer, &mut reader, "PASS mailbox-secret").await;
    assert!(authed.starts_with("+OK"), "{authed}");
    assert!(!authed.contains("mailbox-secret"), "{authed}");

    let got = pop_retrieve(&mut writer, &mut reader, "RETR 1").await;
    assert_eq!(got, raw.as_bytes());
    let mut redis = test_redis().await;
    let messages = mailbox::list(&mut redis, &local, 50).await.unwrap();
    let uidl = pop_command(&mut writer, &mut reader, "UIDL 1").await;
    assert!(
        uidl.starts_with("+OK") && uidl.contains(&messages[0].uid.to_string()),
        "{uidl}"
    );
    let stat = pop_command(&mut writer, &mut reader, "STAT").await;
    assert!(stat.contains(" 1 "), "{stat}");
    let listed = pop_multiline(&mut writer, &mut reader, "LIST").await;
    assert!(listed.contains("1 "), "{listed}");
    let top = pop_multiline(&mut writer, &mut reader, "TOP 1 0").await;
    assert!(top.contains("Subject: Pop"), "{top}");
    let idle = pop_command(&mut writer, &mut reader, "NOOP").await;
    assert!(idle.starts_with("+OK"), "{idle}");
    let deleted = pop_command(&mut writer, &mut reader, "DELE 1").await;
    assert!(deleted.starts_with("+OK"), "{deleted}");
    drop(writer);
    drop(reader);
    let still = mailbox::list(&mut redis, &local, 50).await.unwrap();
    assert_eq!(still.len(), 1, "{still:?}");

    let (mut reader, mut writer) = connect_pop(config).await;
    let _ = pop_line(&mut reader).await;
    let ready = pop_command(&mut writer, &mut reader, "STLS").await;
    assert!(ready.starts_with("+OK"), "{ready}");
    let raw_reader = reader.into_inner();
    let tcp = raw_reader.reunite(writer).unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_tls);
    let tls = connector.connect(name, tcp).await.unwrap();
    let (tls_reader, mut writer) = tokio::io::split(tls);
    let mut reader = BufReader::new(tls_reader);
    let _ = pop_command(&mut writer, &mut reader, &format!("USER {local}")).await;
    let authed = pop_command(&mut writer, &mut reader, "PASS mailbox-secret").await;
    assert!(authed.starts_with("+OK"), "{authed}");
    let _ = pop_command(&mut writer, &mut reader, "DELE 1").await;
    let reset = pop_command(&mut writer, &mut reader, "RSET").await;
    assert!(reset.starts_with("+OK"), "{reset}");
    let listed = pop_multiline(&mut writer, &mut reader, "LIST").await;
    assert!(listed.contains("1 "), "{listed}");
    let _ = pop_command(&mut writer, &mut reader, "DELE 1").await;
    let quit = pop_command(&mut writer, &mut reader, "QUIT").await;
    assert!(quit.starts_with("+OK"), "{quit}");
    let left = mailbox::list(&mut redis, &local, 50).await.unwrap();
    assert!(left.is_empty(), "{left:?}");
}

async fn connect_pop(config: Config) -> (BufReader<OwnedReadHalf>, OwnedWriteHalf) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let redis = test_redis().await;
    tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.unwrap();
        let _ = pop3::serve(config, redis, peer, stream).await;
    });
    let stream = TcpStream::connect(addr).await.unwrap();
    stream.set_nodelay(true).unwrap();
    let (reader, writer) = stream.into_split();
    (BufReader::new(reader), writer)
}

async fn pop_line<R>(reader: &mut R) -> String
where
    R: AsyncBufRead + Unpin,
{
    let mut line = String::new();
    let read = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line)).await;
    assert!(read.is_ok(), "timed out waiting for POP3");
    line
}

async fn pop_command<W, R>(writer: &mut W, reader: &mut R, command: &str) -> String
where
    W: AsyncWrite + Unpin,
    R: AsyncBufRead + Unpin,
{
    writer
        .write_all(format!("{command}\r\n").as_bytes())
        .await
        .unwrap();
    writer.flush().await.unwrap();
    pop_line(reader).await
}

async fn pop_multiline<W, R>(writer: &mut W, reader: &mut R, command: &str) -> String
where
    W: AsyncWrite + Unpin,
    R: AsyncBufRead + Unpin,
{
    writer
        .write_all(format!("{command}\r\n").as_bytes())
        .await
        .unwrap();
    writer.flush().await.unwrap();
    let mut out = String::new();
    loop {
        let line = pop_line(reader).await;
        let done = line == ".\r\n";
        out.push_str(&line);
        if done {
            break;
        }
    }
    out
}

async fn pop_retrieve<W, R>(writer: &mut W, reader: &mut R, command: &str) -> Vec<u8>
where
    W: AsyncWrite + Unpin,
    R: AsyncBufRead + Unpin,
{
    let status = pop_command(writer, reader, command).await;
    assert!(status.starts_with("+OK"), "{status}");
    let mut raw = Vec::new();
    loop {
        let line = pop_line(reader).await;
        if line == ".\r\n" {
            break;
        }
        let body = line.strip_prefix('.').unwrap_or(&line);
        raw.extend_from_slice(body.as_bytes());
    }
    raw
}

#[tokio::test]
async fn jmap_reads_the_delivered_message_and_rejects_the_api_token() {
    let source = include_str!("protocols/jmap.rs");
    assert!(
        !source.contains("simple:mail:"),
        "jmap must use the mailbox module"
    );
    let mut config = test_config(50);
    config.mailbox_password = Some("mailbox-secret".into());
    let local = format!("jmap-{}@box.test", uuid::Uuid::new_v4().simple());
    let raw = format!(
        "From: Sender <sender@example.com>\r\nTo: {local}\r\nSubject: Jmap\r\n\r\njmap body\r\n"
    );
    let session = SmtpSession {
        peer: "203.0.113.41:2525".parse().unwrap(),
        mail_from: Some("sender@example.com".into()),
        rcpt_to: vec![local.clone()],
        greeted: true,
        extended: true,
        lmtp: false,
        submission: false,
        authenticated: None,
        smtp_utf8: false,
        body_binary: false,
        bdat_started: false,
        chunks: Vec::new(),
        dsn: EnvelopeDsn::default(),
        message_limit: SMTP_MAX_MESSAGE_BYTES,
        config: config.clone(),
        redis: test_redis().await,
        code_patterns: Arc::new(Vec::new()),
        stats: Arc::new(Stats::default()),
    };
    session.process_data(raw.as_bytes()).await.unwrap();

    let state = Arc::new(ApiState {
        config: config.clone(),
        redis: test_redis().await,
        stats: Arc::new(Stats::default()),
    });
    let app = api_router(state);
    let wrong = mail_view::base64_encode(format!("{local}:wrong-password").as_bytes());
    let denied = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/jmap/session")
                .header("authorization", format!("Basic {wrong}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    let token = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/jmap/session")
                .header("authorization", "Bearer test-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(token.status(), StatusCode::UNAUTHORIZED);
    let bearer = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/code?email={local}"))
                .header("authorization", "Bearer mailbox-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bearer.status(), StatusCode::UNAUTHORIZED);

    let basic = mail_view::base64_encode(format!("{local}:mailbox-secret").as_bytes());
    let session_response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/jmap/session")
                .header("authorization", format!("Basic {basic}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(session_response.status(), StatusCode::OK);
    let session_body = axum::body::to_bytes(session_response.into_body(), usize::MAX)
        .await
        .unwrap();
    let session_json: serde_json::Value = serde_json::from_slice(&session_body).unwrap();
    assert_eq!(session_json["username"], local);
    assert!(
        session_json["apiUrl"]
            .as_str()
            .unwrap_or("")
            .contains("/jmap"),
        "{session_json}"
    );
    let account = session_json["primaryAccounts"]["urn:ietf:params:jmap:mail"]
        .as_str()
        .unwrap()
        .to_string();

    let query = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/jmap")
                .header("authorization", format!("Basic {basic}"))
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],"methodCalls":[["Email/query",{{"accountId":"{account}","filter":{{"inMailbox":"INBOX"}}}},"q"]]}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(query.status(), StatusCode::OK);
    let query_body = axum::body::to_bytes(query.into_body(), usize::MAX)
        .await
        .unwrap();
    let query_json: serde_json::Value = serde_json::from_slice(&query_body).unwrap();
    let id = query_json["methodResponses"][0][1]["ids"][0]
        .as_str()
        .unwrap()
        .to_string();

    let fetched = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/jmap")
                .header("authorization", format!("Basic {basic}"))
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],"methodCalls":[["Email/get",{{"accountId":"{account}","ids":["{id}"],"properties":["subject","bodyValues"]}},"g"]]}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fetched.status(), StatusCode::OK);
    let fetched_body = axum::body::to_bytes(fetched.into_body(), usize::MAX)
        .await
        .unwrap();
    let fetched_text = String::from_utf8(fetched_body.to_vec()).unwrap();
    assert!(fetched_text.contains("jmap body"), "{fetched_text}");
    assert!(fetched_text.contains("Jmap"), "{fetched_text}");

    let seen = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/jmap")
                .header("authorization", format!("Basic {basic}"))
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],"methodCalls":[["Email/set",{{"accountId":"{account}","update":{{"{id}":{{"keywords":{{"$seen":true}}}}}}}},"s"]]}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(seen.status(), StatusCode::OK);
    let mut redis = test_redis().await;
    let messages = mailbox::list(&mut redis, &local, 50).await.unwrap();
    assert!(
        messages
            .iter()
            .any(|message| message.flags.iter().any(|flag| flag == "\\Seen")),
        "{messages:?}"
    );

    let removed = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/jmap")
                .header("authorization", format!("Basic {basic}"))
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],"methodCalls":[["Email/set",{{"accountId":"{account}","destroy":["{id}"]}},"d"],["Mailbox/get",{{"accountId":"{account}"}},"m"]]}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(removed.status(), StatusCode::OK);
    let removed_body = axum::body::to_bytes(removed.into_body(), usize::MAX)
        .await
        .unwrap();
    let removed_text = String::from_utf8(removed_body.to_vec()).unwrap();
    assert!(removed_text.contains("INBOX"), "{removed_text}");
    let left = mailbox::list(&mut redis, &local, 50).await.unwrap();
    assert!(left.is_empty(), "{left:?}");
}

#[tokio::test]
async fn mdn_goes_to_the_sender_once() {
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    let (server_tls, client_tls) = test_tls_pair();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = listener.local_addr().unwrap();
    let received = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let slot = received.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(value) => value,
                Err(_) => return,
            };
            let (reader, mut writer) = stream.into_split();
            let mut reader = BufReader::new(reader);
            writer.write_all(b"220 mock ESMTP\r\n").await.unwrap();
            let _ = read_smtp_line(&mut reader).await;
            writer.write_all(b"250-mock\r\n250 OK\r\n").await.unwrap();
            let _ = read_smtp_line(&mut reader).await;
            writer.write_all(b"250 2.1.0 OK\r\n").await.unwrap();
            let _ = read_smtp_line(&mut reader).await;
            writer.write_all(b"250 2.1.5 OK\r\n").await.unwrap();
            let _ = read_smtp_line(&mut reader).await;
            writer
                .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await
                .unwrap();
            let body = read_unstuffed_data(&mut reader).await;
            slot.lock().unwrap().push(body);
            writer.write_all(b"250 2.0.0 OK\r\n").await.unwrap();
        }
    });

    let mut config = test_config(50);
    config.tls = Some(server_tls);
    config.mailbox_password = Some("mailbox-secret".into());
    config.outbound_smarthost = Some(relay);
    let local = format!("mdn-{}@box.test", uuid::Uuid::new_v4().simple());
    let notice_id = format!("notice-{}@example.com", uuid::Uuid::new_v4().simple());
    let jmap_id = format!("jmap-{}@example.com", uuid::Uuid::new_v4().simple());
    deliver_local(
        &config,
        &local,
        &format!(
            "From: Sender <sender@example.com>\r\nTo: {local}\r\nSubject: Notice\r\nMessage-ID: <{notice_id}>\r\nDisposition-Notification-To: notify@other.test\r\n\r\nnotice body\r\n"
        ),
    )
    .await;
    deliver_local(
        &config,
        &local,
        &format!("From: Sender <sender@example.com>\r\nTo: {local}\r\nSubject: Quiet\r\n\r\nquiet body\r\n"),
    )
    .await;
    deliver_local(
        &config,
        &local,
        &format!(
            "From: Sender <sender@example.com>\r\nTo: {local}\r\nSubject: Jmap notice\r\nMessage-ID: <{jmap_id}>\r\nDisposition-Notification-To: notify@other.test\r\n\r\njmap notice\r\n"
        ),
    )
    .await;

    let (mut reader, mut writer) = connect_imap(config.clone()).await;
    let _ = imap_line(&mut reader).await;
    let ready = imap_exchange(&mut writer, &mut reader, "A1", "STARTTLS").await;
    assert!(ready.starts_with("A1 OK"), "{ready}");
    let raw_reader = reader.into_inner();
    let tcp = raw_reader.reunite(writer).unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_tls);
    let name = tokio_rustls::rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(name, tcp).await.unwrap();
    let (tls_reader, mut writer) = tokio::io::split(tls);
    let mut reader = BufReader::new(tls_reader);
    let mut token = Vec::new();
    token.push(0);
    token.extend(local.as_bytes());
    token.push(0);
    token.extend(b"mailbox-secret");
    let encoded = mail_view::base64_encode(&token);
    let authed = imap_exchange(
        &mut writer,
        &mut reader,
        "A2",
        &format!("AUTHENTICATE PLAIN {encoded}"),
    )
    .await;
    assert!(authed.starts_with("A2 OK"), "{authed}");
    let selected = imap_exchange(&mut writer, &mut reader, "A3", "SELECT INBOX").await;
    assert!(selected.contains("A3 OK"), "{selected}");
    let stored = imap_exchange(&mut writer, &mut reader, "A4", "STORE 1 +FLAGS (\\Seen)").await;
    assert!(stored.contains("\\Seen"), "{stored}");

    let reports = received.lock().unwrap().clone();
    assert_eq!(reports.len(), 1, "the first seen flag sends one receipt");
    let report = String::from_utf8(reports[0].clone()).unwrap();
    let lowered = report.to_ascii_lowercase();
    assert!(
        lowered.contains("report-type=disposition-notification")
            || lowered.contains("report-type=\"disposition-notification\""),
        "{report}"
    );
    assert!(report.contains(&local), "{report}");
    assert!(report.contains(&notice_id), "{report}");
    assert!(report.contains("notify@other.test"), "{report}");

    let again = imap_exchange(&mut writer, &mut reader, "A5", "STORE 1 +FLAGS (\\Seen)").await;
    assert!(again.contains("\\Seen"), "{again}");
    let quiet = imap_exchange(&mut writer, &mut reader, "A6", "STORE 2 +FLAGS (\\Seen)").await;
    assert!(quiet.contains("\\Seen"), "{quiet}");
    assert_eq!(
        received.lock().unwrap().len(),
        1,
        "a repeated seen flag and a message without the header send nothing"
    );

    let messages = mailbox::list(&mut test_redis().await, &local, 50)
        .await
        .unwrap();
    let jmap_message = messages
        .iter()
        .find(|message| message.subject == "Jmap notice")
        .unwrap();
    let state = Arc::new(ApiState {
        config: config.clone(),
        redis: test_redis().await,
        stats: Arc::new(Stats::default()),
    });
    let app = api_router(state);
    let basic = mail_view::base64_encode(format!("{local}:mailbox-secret").as_bytes());
    let seen = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/jmap")
                .header("authorization", format!("Basic {basic}"))
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],"methodCalls":[["Email/set",{{"accountId":"{local}","update":{{"{}":{{"keywords":{{"$seen":true}}}}}}}},"s"]]}}"#,
                    jmap_message.id
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(seen.status(), StatusCode::OK);
    let reports = received.lock().unwrap().clone();
    assert_eq!(reports.len(), 2, "JMAP seen sends one receipt");
    let second = String::from_utf8(reports[1].clone()).unwrap();
    assert!(second.contains(&jmap_id), "{second}");
    let repeated = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/jmap")
                .header("authorization", format!("Basic {basic}"))
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],"methodCalls":[["Email/set",{{"accountId":"{local}","update":{{"{}":{{"keywords":{{"$seen":true}}}}}}}},"s"]]}}"#,
                    jmap_message.id
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(repeated.status(), StatusCode::OK);
    assert_eq!(
        received.lock().unwrap().len(),
        2,
        "a second JMAP seen sends nothing"
    );
}

async fn deliver_local(config: &Config, local: &str, raw: &str) {
    let session = SmtpSession {
        peer: "203.0.113.41:2525".parse().unwrap(),
        mail_from: Some("sender@example.com".into()),
        rcpt_to: vec![local.to_string()],
        greeted: true,
        extended: true,
        lmtp: false,
        submission: false,
        authenticated: None,
        smtp_utf8: false,
        body_binary: false,
        bdat_started: false,
        chunks: Vec::new(),
        dsn: EnvelopeDsn::default(),
        message_limit: SMTP_MAX_MESSAGE_BYTES,
        config: config.clone(),
        redis: test_redis().await,
        code_patterns: Arc::new(Vec::new()),
        stats: Arc::new(Stats::default()),
    };
    session.process_data(raw.as_bytes()).await.unwrap();
}

#[tokio::test]
async fn managesieve_discards_redirects_and_rejects_fileinto() {
    let source = include_str!("protocols/sieve.rs");
    assert!(
        !source.contains("simple:mail:"),
        "managesieve must not assemble Redis keys"
    );

    let (server_tls, client_tls) = test_tls_pair();
    let (mock_server, mock_trust) = tls_named("other.test");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = listener.local_addr().unwrap();
    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    let slot = received.clone();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        writer.write_all(b"220 mock ESMTP\r\n").await.unwrap();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            if line.to_ascii_uppercase().starts_with("EHLO") {
                writer
                    .write_all(b"250-mock\r\n250-STARTTLS\r\n250 OK\r\n")
                    .await
                    .unwrap();
                continue;
            }
            if line.to_ascii_uppercase().starts_with("STARTTLS") {
                writer
                    .write_all(b"220 2.0.0 Ready to start TLS\r\n")
                    .await
                    .unwrap();
                break;
            }
            writer
                .write_all(b"530 5.7.0 Must issue STARTTLS first\r\n")
                .await
                .unwrap();
        }
        let tcp = reader.into_inner().reunite(writer).unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(mock_server)
            .accept(tcp)
            .await
            .unwrap();
        let (reader, mut writer) = tokio::io::split(tls);
        let mut reader = BufReader::new(reader);
        let _ = tls_line(&mut reader).await;
        writer.write_all(b"250-mock\r\n250 OK\r\n").await.unwrap();
        let _ = tls_line(&mut reader).await;
        writer.write_all(b"250 2.1.0 OK\r\n").await.unwrap();
        let _ = tls_line(&mut reader).await;
        writer.write_all(b"250 2.1.5 OK\r\n").await.unwrap();
        let _ = tls_line(&mut reader).await;
        writer
            .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
            .await
            .unwrap();
        let body = tls_data(&mut reader).await;
        *slot.lock().unwrap() = body;
        writer.write_all(b"250 2.0.0 OK\r\n").await.unwrap();
    });

    let mut config = test_config(50);
    config.tls = Some(server_tls);
    config.mailbox_password = Some("mailbox-secret".into());
    config.outbound_smarthost = Some(relay);
    config.outbound_tls = Some(mock_trust);
    let owner = format!("sieve-{}@box.test", uuid::Uuid::new_v4().simple());
    let other = format!("kept-{}@box.test", uuid::Uuid::new_v4().simple());

    let (mut reader, mut writer) = connect_sieve(config.clone()).await;
    let greeting = sieve_reply(&mut reader).await;
    assert!(greeting.contains("keep"), "{greeting}");
    assert!(greeting.contains("discard"), "{greeting}");
    assert!(greeting.contains("redirect"), "{greeting}");
    assert!(greeting.contains("STARTTLS"), "{greeting}");
    assert!(greeting.contains("fileinto"), "{greeting}");
    assert!(!greeting.contains("SASL"), "{greeting}");
    let early = sieve_command(
        &mut writer,
        &mut reader,
        &format!(
            "AUTHENTICATE \"PLAIN\" \"{}\"",
            plain_token(&owner, "mailbox-secret")
        ),
    )
    .await;
    assert!(early.starts_with("NO"), "{early}");
    assert!(!early.contains("mailbox-secret"), "{early}");

    let ready = sieve_command(&mut writer, &mut reader, "STARTTLS").await;
    assert!(ready.starts_with("OK"), "{ready}");
    let raw_reader = reader.into_inner();
    let tcp = raw_reader.reunite(writer).unwrap();
    let tls = tokio_rustls::TlsConnector::from(client_tls.clone())
        .connect(
            tokio_rustls::rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            tcp,
        )
        .await
        .unwrap();
    let (tls_reader, mut writer) = tokio::io::split(tls);
    let mut reader = BufReader::new(tls_reader);
    let secure = sieve_command(&mut writer, &mut reader, "CAPABILITY").await;
    assert!(
        secure.contains("SASL") && secure.contains("PLAIN"),
        "{secure}"
    );
    assert!(!secure.contains("STARTTLS"), "{secure}");
    assert!(secure.contains("fileinto"), "{secure}");
    let wrong = sieve_command(
        &mut writer,
        &mut reader,
        &format!(
            "AUTHENTICATE \"PLAIN\" \"{}\"",
            plain_token(&owner, "wrong-password")
        ),
    )
    .await;
    assert!(wrong.starts_with("NO"), "{wrong}");
    assert!(!wrong.contains("wrong-password"), "{wrong}");
    let authed = sieve_command(
        &mut writer,
        &mut reader,
        &format!(
            "AUTHENTICATE \"PLAIN\" \"{}\"",
            plain_token(&owner, "mailbox-secret")
        ),
    )
    .await;
    assert!(authed.starts_with("OK"), "{authed}");
    assert!(!authed.contains("mailbox-secret"), "{authed}");

    let rejected = sieve_command(
        &mut writer,
        &mut reader,
        "CHECKSCRIPT \"fileinto \\\"Sent\\\";\"",
    )
    .await;
    assert!(rejected.starts_with("OK"), "{rejected}");
    let extra = sieve_literal(&mut writer, &mut reader, "PUTSCRIPT \"extra\"", "keep;").await;
    assert!(extra.starts_with("OK"), "{extra}");
    let deleted = sieve_command(&mut writer, &mut reader, "DELETESCRIPT \"extra\"").await;
    assert!(deleted.starts_with("OK"), "{deleted}");
    let stored = sieve_literal(&mut writer, &mut reader, "PUTSCRIPT \"drop\"", "discard;").await;
    assert!(stored.starts_with("OK"), "{stored}");
    let active = sieve_command(&mut writer, &mut reader, "SETACTIVE \"drop\"").await;
    assert!(active.starts_with("OK"), "{active}");
    let listed = sieve_command(&mut writer, &mut reader, "LISTSCRIPTS").await;
    assert!(listed.contains("drop"), "{listed}");
    assert!(listed.contains("ACTIVE"), "{listed}");
    assert!(!listed.contains("extra"), "{listed}");
    let bye = sieve_command(&mut writer, &mut reader, "LOGOUT").await;
    assert!(bye.starts_with("OK"), "{bye}");

    let discarded = format!(
        "From: Sender <sender@example.com>\r\nTo: {owner}\r\nSubject: Discard\r\n\r\ndiscard body\r\n"
    );
    deliver_smtp(&config, &discarded, &[owner.clone(), other.clone()]).await;
    let mut redis = test_redis().await;
    let owner_mail = mailbox::list(&mut redis, &owner, 50).await.unwrap();
    assert!(owner_mail.is_empty(), "{owner_mail:?}");
    let other_mail = mailbox::list(&mut redis, &other, 50).await.unwrap();
    assert_eq!(other_mail.len(), 1, "{other_mail:?}");
    assert_eq!(other_mail[0].subject, "Discard");

    let (mut reader, mut writer) = connect_sieve(config.clone()).await;
    let _ = sieve_reply(&mut reader).await;
    let ready = sieve_command(&mut writer, &mut reader, "STARTTLS").await;
    assert!(ready.starts_with("OK"), "{ready}");
    let raw_reader = reader.into_inner();
    let tcp = raw_reader.reunite(writer).unwrap();
    let tls = tokio_rustls::TlsConnector::from(client_tls)
        .connect(
            tokio_rustls::rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            tcp,
        )
        .await
        .unwrap();
    let (tls_reader, mut writer) = tokio::io::split(tls);
    let mut reader = BufReader::new(tls_reader);
    let authed = sieve_command(
        &mut writer,
        &mut reader,
        &format!(
            "AUTHENTICATE \"PLAIN\" \"{}\"",
            plain_token(&owner, "mailbox-secret")
        ),
    )
    .await;
    assert!(authed.starts_with("OK"), "{authed}");
    let redirect = "redirect \"user@other.test\";";
    let stored = sieve_literal(&mut writer, &mut reader, "PUTSCRIPT \"go\"", redirect).await;
    assert!(stored.starts_with("OK"), "{stored}");
    let active = sieve_command(&mut writer, &mut reader, "SETACTIVE \"go\"").await;
    assert!(active.starts_with("OK"), "{active}");

    let redirected = format!(
        "From: Sender <sender@example.com>\r\nTo: {owner}\r\nSubject: Redirect\r\n\r\n.redirected\r\n"
    );
    deliver_smtp(&config, &redirected, std::slice::from_ref(&owner)).await;
    let delivered = received.lock().unwrap().clone();
    assert_eq!(delivered, redirected.as_bytes());
    let owner_mail = mailbox::list(&mut redis, &owner, 50).await.unwrap();
    assert!(owner_mail.is_empty(), "{owner_mail:?}");
}

fn tls_named(
    name: &str,
) -> (
    Arc<tokio_rustls::rustls::ServerConfig>,
    Arc<tokio_rustls::rustls::ClientConfig>,
) {
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec![name.into()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_der = cert.der().clone();
    let key_der = tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
    let server = tokio_rustls::rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let client = tokio_rustls::rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (Arc::new(server), Arc::new(client))
}

fn plain_token(username: &str, password: &str) -> String {
    let mut token = Vec::new();
    token.push(0);
    token.extend(username.as_bytes());
    token.push(0);
    token.extend(password.as_bytes());
    mail_view::base64_encode(&token)
}

#[tokio::test]
async fn sieve_files_a_matching_subject_outside_inbox() {
    let config = test_config(50);
    let owner = format!("file-{}@box.test", uuid::Uuid::new_v4().simple());
    let script = "if header :contains \"Subject\" \"x\" { fileinto \"Work\"; }";
    let mut redis = test_redis().await;
    archive::save_script(&mut redis, &owner, "work", script, 60)
        .await
        .unwrap();
    archive::set_active_script(&mut redis, &owner, "work", 60)
        .await
        .unwrap();
    let matched = format!(
        "From: Sender <sender@example.com>\r\nTo: {owner}\r\nSubject: box x\r\n\r\nfiled\r\n"
    );
    deliver_smtp(&config, &matched, std::slice::from_ref(&owner)).await;
    let inbox = mailbox::list(&mut redis, &owner, 50).await.unwrap();
    assert!(inbox.is_empty(), "{inbox:?}");
    let work = archive::list_folder(&mut redis, &owner, "work", 50)
        .await
        .unwrap();
    assert_eq!(work.len(), 1, "{work:?}");
    assert_eq!(work[0].subject, "box x");
    let plain = format!(
        "From: Sender <sender@example.com>\r\nTo: {owner}\r\nSubject: plain\r\n\r\nstay\r\n"
    );
    deliver_smtp(&config, &plain, std::slice::from_ref(&owner)).await;
    let inbox = mailbox::list(&mut redis, &owner, 50).await.unwrap();
    assert_eq!(inbox.len(), 1, "{inbox:?}");
    assert_eq!(inbox[0].subject, "plain");
}

#[tokio::test]
async fn mailbox_password_overrides_the_shared_secret() {
    let (server_tls, client_tls) = test_tls_pair();
    let mut config = test_config(50);
    config.tls = Some(server_tls);
    config.mailbox_password = Some("mailbox-secret".into());
    let local = format!("auth-{}@box.test", uuid::Uuid::new_v4().simple());
    let state = Arc::new(ApiState {
        config: config.clone(),
        redis: test_redis().await,
        stats: Arc::new(Stats::default()),
    });
    let app = Router::new().merge(inbox::routes()).with_state(state);
    let created = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/mailbox/password")
                .header("content-type", "application/json")
                .header("authorization", "Bearer test-token")
                .body(Body::from(format!(
                    r#"{{"email":"{local}","password":"personal-secret"}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::NO_CONTENT);
    let (mut reader, mut writer) = connect_imap(config).await;
    let _ = imap_line(&mut reader).await;
    let ready = imap_exchange(&mut writer, &mut reader, "C1", "STARTTLS").await;
    assert!(ready.starts_with("C1 OK"), "{ready}");
    let raw_reader = reader.into_inner();
    let tcp = raw_reader.reunite(writer).unwrap();
    let tls = tokio_rustls::TlsConnector::from(client_tls)
        .connect(
            tokio_rustls::rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            tcp,
        )
        .await
        .unwrap();
    let (tls_reader, mut writer) = tokio::io::split(tls);
    let mut reader = BufReader::new(tls_reader);
    let shared = imap_exchange(
        &mut writer,
        &mut reader,
        "C2",
        &format!("LOGIN {local} mailbox-secret"),
    )
    .await;
    assert!(shared.starts_with("C2 NO"), "{shared}");
    let personal = imap_exchange(
        &mut writer,
        &mut reader,
        "C3",
        &format!("LOGIN {local} personal-secret"),
    )
    .await;
    assert!(personal.starts_with("C3 OK"), "{personal}");
}

#[tokio::test]
async fn quota_rejects_mail_past_the_byte_cap() {
    let mut config = test_config(50);
    let owner = format!("quota-{}@box.test", uuid::Uuid::new_v4().simple());
    let first = format!(
        "From: Sender <sender@example.com>\r\nTo: {owner}\r\nSubject: One\r\n\r\nsmall\r\n"
    );
    config.quota_max_bytes = first.len() as u64 + 10;
    deliver_smtp(&config, &first, std::slice::from_ref(&owner)).await;
    let mut redis = test_redis().await;
    let stored = mailbox::list(&mut redis, &owner, 50).await.unwrap();
    assert_eq!(stored.len(), 1, "{stored:?}");
    let second = format!(
        "From: Sender <sender@example.com>\r\nTo: {owner}\r\nSubject: Two\r\n\r\n{}{}\r\n",
        "y".repeat(40),
        "z".repeat(40)
    );
    deliver_smtp(&config, &second, std::slice::from_ref(&owner)).await;
    let stored = mailbox::list(&mut redis, &owner, 50).await.unwrap();
    assert_eq!(stored.len(), 1, "{stored:?}");
    assert_eq!(stored[0].subject, "One");
}

async fn deliver_smtp(config: &Config, raw: &str, recipients: &[String]) {
    let session = SmtpSession {
        peer: "203.0.113.42:2525".parse().unwrap(),
        mail_from: Some("sender@example.com".into()),
        rcpt_to: recipients.to_vec(),
        greeted: true,
        extended: true,
        lmtp: false,
        submission: false,
        authenticated: None,
        smtp_utf8: false,
        body_binary: false,
        bdat_started: false,
        chunks: Vec::new(),
        dsn: EnvelopeDsn::default(),
        message_limit: SMTP_MAX_MESSAGE_BYTES,
        config: config.clone(),
        redis: test_redis().await,
        code_patterns: Arc::new(Vec::new()),
        stats: Arc::new(Stats::default()),
    };
    session.process_data(raw.as_bytes()).await.unwrap();
}

async fn connect_sieve(config: Config) -> (BufReader<OwnedReadHalf>, OwnedWriteHalf) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let redis = test_redis().await;
    tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.unwrap();
        let _ = sieve::serve(config, redis, peer, stream).await;
    });
    let stream = TcpStream::connect(addr).await.unwrap();
    stream.set_nodelay(true).unwrap();
    let (reader, writer) = stream.into_split();
    (BufReader::new(reader), writer)
}

async fn sieve_reply<R>(reader: &mut R) -> String
where
    R: AsyncBufRead + Unpin,
{
    let mut out = String::new();
    loop {
        let mut line = String::new();
        let read = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line)).await;
        assert!(read.is_ok(), "timed out waiting for ManageSieve");
        let count = read.unwrap().unwrap();
        assert!(count > 0, "ManageSieve closed");
        out.push_str(&line);
        let word = line.split_whitespace().next().unwrap_or("");
        if word.eq_ignore_ascii_case("OK")
            || word.eq_ignore_ascii_case("NO")
            || word.eq_ignore_ascii_case("BYE")
        {
            break;
        }
    }
    out
}

async fn sieve_command<W, R>(writer: &mut W, reader: &mut R, command: &str) -> String
where
    W: AsyncWrite + Unpin,
    R: AsyncBufRead + Unpin,
{
    writer
        .write_all(format!("{command}\r\n").as_bytes())
        .await
        .unwrap();
    writer.flush().await.unwrap();
    sieve_reply(reader).await
}

async fn sieve_literal<W, R>(writer: &mut W, reader: &mut R, command: &str, script: &str) -> String
where
    W: AsyncWrite + Unpin,
    R: AsyncBufRead + Unpin,
{
    writer
        .write_all(format!("{command} {{{}+}}\r\n", script.len()).as_bytes())
        .await
        .unwrap();
    writer.write_all(script.as_bytes()).await.unwrap();
    writer.flush().await.unwrap();
    sieve_reply(reader).await
}

async fn tls_line<R>(reader: &mut R) -> String
where
    R: AsyncBufRead + Unpin,
{
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
        .await
        .expect("tls line timed out")
        .unwrap();
    line
}

async fn tls_data<R>(reader: &mut R) -> Vec<u8>
where
    R: AsyncBufRead + Unpin,
{
    let mut raw = Vec::new();
    loop {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
            .await
            .expect("tls data timed out")
            .unwrap();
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

fn test_database() -> String {
    std::env::var("SIMPLE_MAIL_TEST_REDIS_URL")
        .unwrap_or_else(|_| "redis://127.0.0.1:6379/15".to_owned())
}

#[tokio::test]
async fn web_inbox_serves_its_logo_before_login() {
    let app = api_router(Arc::new(ApiState {
        config: test_config(50),
        redis: test_redis().await,
        stats: Arc::new(Stats::default()),
    }));
    let get = |path: &str| Request::builder().uri(path).body(Body::empty()).unwrap();
    let page = app.clone().oneshot(get("/")).await.unwrap();
    let bytes = axum::body::to_bytes(page.into_body(), 65536).await.unwrap();
    let page = std::str::from_utf8(&bytes).unwrap();
    assert!(page.contains("href=\"/assets/logo.svg\""));
    assert!(page.contains("src=\"/assets/logo.svg\""));
    let logo = app.oneshot(get("/assets/logo.svg")).await.unwrap();
    assert_eq!(logo.status(), StatusCode::OK);
    assert_eq!(
        logo.headers()["content-type"],
        "image/svg+xml; charset=utf-8"
    );
    let svg = axum::body::to_bytes(logo.into_body(), 8192).await.unwrap();
    assert_eq!(&svg[..], include_bytes!("web/assets/logo.svg"));
}
