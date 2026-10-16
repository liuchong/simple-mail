use anyhow::{Context, Result};
use axum::{
    body::Body,
    extract::{Query, State},
    http::{Request, StatusCode},
    middleware::{self, Next},
    response::{Json as JsonRes, Response},
    routing::{get, post},
    Router,
};
use chrono::Utc;
use mailparse::parse_mail;
use redis::AsyncCommands;
use regex::Regex;
use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{Implementation, ServerCapabilities, ServerInfo},
    tool, tool_handler, tool_router,
    transport::streamable_http_server::{
        session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
    },
    Json, ServerHandler,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::env;
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, error, info, warn};

mod archive;
mod inbox;
mod mail_view;

// ---------------------------------------------------------------------------
// 配置
// ---------------------------------------------------------------------------
#[derive(Clone)]
struct Config {
    domain: String,
    redis_url: String,
    api_token: String,
    code_ttl: usize,
    archive_ttl: usize,
    archive_max_messages: usize,
    smtp_bind: SocketAddr,
    api_bind: SocketAddr,
}

impl Config {
    fn from_env() -> Result<Self> {
        Ok(Config {
            domain: env::var("MAIL_DOMAIN").unwrap_or_else(|_| "mail.example.test".into()),
            redis_url: env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".into()),
            api_token: env::var("API_TOKEN")
                .ok()
                .filter(|token| !token.trim().is_empty())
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
            api_bind: env::var("API_BIND")
                .unwrap_or_else(|_| "127.0.0.1:8080".into())
                .parse()?,
        })
    }
}

// ---------------------------------------------------------------------------
// 全局统计
// ---------------------------------------------------------------------------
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

// ---------------------------------------------------------------------------
// SMTP 会话状态
// ---------------------------------------------------------------------------
struct SmtpSession {
    peer: SocketAddr,
    mail_from: Option<String>,
    rcpt_to: Vec<String>,
    config: Config,
    redis: redis::aio::MultiplexedConnection,
    code_patterns: Arc<Vec<Regex>>,
    stats: Arc<Stats>,
}

impl SmtpSession {
    async fn handle(mut self, stream: TcpStream) -> Result<()> {
        self.stats.incr_sessions();

        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        let mut line = String::new();

        self.reply(&mut writer, "220 simple-mail-server ESMTP\r\n")
            .await?;

        loop {
            line.clear();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                break; // 连接断开
            }
            let cmd = line.trim_end();
            debug!(peer = %self.peer, "SMTP command: {}", cmd);

            if cmd.is_empty() {
                continue;
            }

            let (verb, args) = split_command(cmd);

            match verb.as_str() {
                "EHLO" | "HELO" => {
                    self.reply(&mut writer, "250-simple-mail-server\r\n")
                        .await?;
                    self.reply(&mut writer, "250 SIZE 52428800\r\n").await?;
                }
                "MAIL" => {
                    if let Some(addr) = extract_angle_addr(args) {
                        self.mail_from = Some(addr.to_string());
                        self.reply(&mut writer, "250 OK\r\n").await?;
                    } else {
                        self.reply(&mut writer, "501 Syntax error in parameters\r\n")
                            .await?;
                    }
                }
                "RCPT" => {
                    if let Some(addr) = extract_angle_addr(args) {
                        if self.is_our_domain(addr) {
                            self.rcpt_to.push(addr.to_string());
                            self.reply(&mut writer, "250 OK\r\n").await?;
                            info!(peer = %self.peer, rcpt = addr, "Accepted RCPT TO");
                        } else {
                            warn!(peer = %self.peer, rcpt = addr, "Reject foreign domain");
                            self.reply(&mut writer, "550 Relay not permitted\r\n")
                                .await?;
                        }
                    } else {
                        self.reply(&mut writer, "501 Syntax error in parameters\r\n")
                            .await?;
                    }
                }
                "DATA" => {
                    if self.rcpt_to.is_empty() {
                        self.reply(&mut writer, "503 Bad sequence of commands\r\n")
                            .await?;
                        continue;
                    }
                    self.reply(&mut writer, "354 End data with <CR><LF>.<CR><LF>\r\n")
                        .await?;
                    let data = self.read_data(&mut reader).await?;
                    let result = self.process_data(&data).await;
                    match result {
                        Ok(_) => {
                            self.reply(&mut writer, "250 Message accepted\r\n").await?;
                        }
                        Err(e) => {
                            error!(peer = %self.peer, error = %e, "Failed to process DATA");
                            self.reply(&mut writer, "451 Local error in processing\r\n")
                                .await?;
                        }
                    }
                    // 无论成功失败都重置会话
                    self.mail_from = None;
                    self.rcpt_to.clear();
                }
                "RSET" => {
                    self.reset_session();
                    self.reply(&mut writer, "250 OK\r\n").await?;
                }
                "QUIT" => {
                    self.reply(&mut writer, "221 Bye\r\n").await?;
                    break;
                }
                "NOOP" => {
                    self.reply(&mut writer, "250 OK\r\n").await?;
                }
                _ => {
                    self.reply(&mut writer, "500 Command not recognized\r\n")
                        .await?;
                }
            }
        }

        Ok(())
    }

    fn reset_session(&mut self) {
        self.mail_from = None;
        self.rcpt_to.clear();
    }

    async fn reply(&self, writer: &mut tokio::net::tcp::OwnedWriteHalf, msg: &str) -> Result<()> {
        writer.write_all(msg.as_bytes()).await?;
        Ok(())
    }

    fn is_our_domain(&self, addr: &str) -> bool {
        is_domain_match(addr, &self.config.domain)
    }

    async fn read_data(
        &self,
        reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    ) -> Result<Vec<u8>> {
        read_smtp_data(reader).await
    }

    async fn process_data(&self, data: &[u8]) -> Result<()> {
        let recipients = archive::canonical_recipients(&self.rcpt_to);
        let primary = recipients.first().cloned().unwrap_or_default();
        self.stats.incr_emails();

        let parsed = parse_mail(data).context("Failed to parse mail")?;
        let body = extract_body(&parsed);
        let code = extract_code(&body, &self.code_patterns);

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

        let document = mail_view::inspect_parsed(&parsed);
        let id = uuid::Uuid::new_v4().to_string();
        let received_at = Utc::now().to_rfc3339();
        let meta = archive::MessageMeta::from_document(
            id.clone(),
            received_at,
            data.len() as u64,
            self.mail_from.clone().unwrap_or_default(),
            recipients.clone(),
            self.peer.to_string(),
            &document,
        );
        let mut conn = self.redis.clone();
        archive::record_message(
            &mut conn,
            self.config.archive_ttl as i64,
            self.config.archive_max_messages as isize,
            &id,
            data,
            &meta,
            &recipients,
        )
        .await?;
        info!(
            id = %id,
            to = %primary,
            bytes = data.len(),
            recipients = recipients.len(),
            "Message archived"
        );
        Ok(())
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

async fn read_smtp_data<R>(reader: &mut R) -> Result<Vec<u8>>
where
    R: AsyncBufRead + Unpin,
{
    let mut data = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line).await?;
        if n == 0 || !line.ends_with(b"\n") {
            anyhow::bail!("Connection closed during DATA");
        }
        if line == b".\r\n" {
            break;
        }
        if line.starts_with(b"..") {
            data.extend_from_slice(&line[1..]);
        } else {
            data.extend_from_slice(&line);
        }
    }
    Ok(data)
}

fn extract_body(parsed: &mailparse::ParsedMail) -> String {
    let mut plain_texts = Vec::new();
    let mut html_texts = Vec::new();
    collect_body_parts(parsed, &mut plain_texts, &mut html_texts);

    if plain_texts.is_empty() {
        html_texts.join("\n")
    } else {
        plain_texts.join("\n")
    }
}

fn collect_body_parts(
    parsed: &mailparse::ParsedMail,
    plain_texts: &mut Vec<String>,
    html_texts: &mut Vec<String>,
) {
    let ctype = parsed.ctype.mimetype.to_lowercase();
    if parsed.subparts.is_empty() {
        if ctype == "text/plain" {
            if let Ok(body) = parsed.get_body() {
                plain_texts.push(body);
            }
        } else if ctype == "text/html" {
            if let Ok(html) = parsed.get_body() {
                html_texts.push(strip_html(&html));
            }
        } else if ctype.is_empty() {
            if let Ok(body) = parsed.get_body() {
                plain_texts.push(body);
            }
        }
        return;
    }

    for part in &parsed.subparts {
        collect_body_parts(part, plain_texts, html_texts);
    }
}

fn strip_html(html: &str) -> String {
    let re = Regex::new(r"<[^>]+>").unwrap();
    let text = re.replace_all(html, " ");
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn extract_code(body: &str, patterns: &[Regex]) -> Option<String> {
    for pat in patterns {
        if let Some(cap) = pat.captures(body) {
            if let Some(m) = cap.get(1) {
                return Some(m.as_str().to_string());
            }
        }
        if let Some(m) = pat.find(body) {
            return Some(m.as_str().to_string());
        }
    }
    None
}

// ---------------------------------------------------------------------------
// SMTP 协议辅助函数
// ---------------------------------------------------------------------------
fn split_command(cmd: &str) -> (String, &str) {
    let cmd = cmd.trim();
    if let Some(pos) = cmd.find(' ') {
        (cmd[..pos].to_uppercase(), &cmd[pos + 1..])
    } else {
        (cmd.to_uppercase(), "")
    }
}

fn is_domain_match(addr: &str, domain: &str) -> bool {
    addr.split('@')
        .nth(1)
        .map(|d| d.eq_ignore_ascii_case(domain))
        .unwrap_or(false)
}

fn extract_angle_addr(s: &str) -> Option<&str> {
    let start = s.find('<')?;
    let end = s.find('>')?;
    if start < end {
        Some(&s[start + 1..end])
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// HTTP API 状态与类型
// ---------------------------------------------------------------------------
struct ApiState {
    config: Config,
    redis: redis::aio::MultiplexedConnection,
    stats: Arc<Stats>,
}

#[derive(Clone, Serialize, JsonSchema)]
struct CodeResponse {
    email: String,
    code: String,
    received_at: String,
    ttl_seconds: i64,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: &'static str,
    message: &'static str,
}

#[derive(Clone, Deserialize, JsonSchema)]
struct CodeQuery {
    email: String,
}

#[derive(Clone, Serialize, JsonSchema)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    smtp_sessions: u64,
    emails_received: u64,
    codes_extracted: u64,
    codes_missed: u64,
}

#[derive(Clone, Deserialize, JsonSchema)]
struct BatchCodeRequest {
    emails: Vec<String>,
    wait_mode: String,
    #[serde(default)]
    timeout_seconds: Option<u64>,
}

#[derive(Clone, Serialize, JsonSchema)]
struct SingleCodeResult {
    code: String,
    received_at: String,
    ttl_seconds: i64,
}

#[derive(Clone, Serialize, JsonSchema)]
struct BatchCodeResponse {
    codes: HashMap<String, SingleCodeResult>,
    pending: Vec<String>,
    timed_out: bool,
}

#[derive(Clone, Serialize, JsonSchema)]
struct EmailBodyResponse {
    email: String,
    body: String,
    received_at: String,
}

#[derive(Clone, Serialize, JsonSchema)]
struct EmailRawResponse {
    email: String,
    raw: String,
    received_at: String,
}

#[cfg(test)]
#[derive(Clone)]
struct McpToolDefinition {
    name: String,
}

#[derive(Clone, Deserialize, JsonSchema)]
struct McpGenerateEmailRequest {
    #[serde(default)]
    prefix: Option<String>,
}

#[derive(Clone, Serialize, JsonSchema)]
struct McpGenerateEmailResponse {
    email: String,
}

#[derive(Clone, Deserialize, JsonSchema)]
struct McpCodeRequest {
    email: String,
    #[serde(default)]
    timeout_seconds: Option<u64>,
    #[serde(default)]
    exclude_code: Option<String>,
}

#[derive(Clone, Deserialize, JsonSchema)]
struct McpCodesRequest {
    emails: Vec<String>,
    wait_mode: String,
    #[serde(default)]
    timeout_seconds: Option<u64>,
    #[serde(default)]
    exclude_codes: HashMap<String, String>,
}

// ---------------------------------------------------------------------------
// HTTP Handlers
// ---------------------------------------------------------------------------

async fn health_handler(
    axum::extract::State(state): axum::extract::State<Arc<ApiState>>,
) -> JsonRes<HealthResponse> {
    JsonRes(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        smtp_sessions: state.stats.sessions_accepted.load(Ordering::Relaxed),
        emails_received: state.stats.emails_received.load(Ordering::Relaxed),
        codes_extracted: state.stats.codes_extracted.load(Ordering::Relaxed),
        codes_missed: state.stats.codes_missed.load(Ordering::Relaxed),
    })
}

async fn get_code_handler(
    Query(params): Query<CodeQuery>,
    axum::extract::State(state): axum::extract::State<Arc<ApiState>>,
    auth_header: axum::http::HeaderMap,
) -> Result<JsonRes<CodeResponse>, (StatusCode, JsonRes<ErrorResponse>)> {
    // 认证检查
    let auth = auth_header
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth != format!("Bearer {}", state.config.api_token) {
        return Err((
            StatusCode::UNAUTHORIZED,
            JsonRes(ErrorResponse {
                error: "unauthorized",
                message: "Invalid or missing Bearer token",
            }),
        ));
    }

    let email = params.email.trim().to_lowercase();
    let domain_suffix = format!("@{}", state.config.domain.to_lowercase());
    if !email.ends_with(&domain_suffix) {
        return Err((
            StatusCode::BAD_REQUEST,
            JsonRes(ErrorResponse {
                error: "invalid_email",
                message: "Email must belong to the configured domain",
            }),
        ));
    }

    let key = format!("simple:mail:code:{}", email);
    let mut conn = state.redis.clone();

    let data: HashMap<String, String> = conn.hgetall(&key).await.map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            JsonRes(ErrorResponse {
                error: "internal_error",
                message: "Redis query failed",
            }),
        )
    })?;

    if data.is_empty() {
        return Err((
            StatusCode::NOT_FOUND,
            JsonRes(ErrorResponse {
                error: "code_not_found",
                message: "验证码尚未到达或已过期",
            }),
        ));
    }

    let ttl: i64 = conn.ttl(&key).await.unwrap_or(-1);

    Ok(JsonRes(CodeResponse {
        email,
        code: data.get("code").cloned().unwrap_or_default(),
        received_at: data.get("received_at").cloned().unwrap_or_default(),
        ttl_seconds: ttl,
    }))
}

fn validate_batch_request(
    emails: &[&str],
    wait_mode: &str,
    timeout_seconds: u64,
    domain: &str,
) -> Result<(), (&'static str, &'static str)> {
    if emails.is_empty() {
        return Err(("invalid_request", "emails cannot be empty"));
    }
    if emails.len() > 50 {
        return Err(("invalid_request", "emails cannot exceed 50"));
    }
    if !["none", "any", "all"].contains(&wait_mode) {
        return Err(("invalid_request", "invalid wait_mode"));
    }
    if timeout_seconds > 60 {
        return Err(("invalid_request", "timeout_seconds cannot exceed 60"));
    }
    let domain_suffix = format!("@{}", domain.to_lowercase());
    for email in emails {
        if !email.ends_with(&domain_suffix) {
            return Err((
                "invalid_email",
                "Email must belong to the configured domain",
            ));
        }
    }
    Ok(())
}

fn should_return(wait_mode: &str, found: usize, total: usize) -> bool {
    match wait_mode {
        "none" => true,
        "any" => found > 0,
        "all" => found == total,
        _ => true,
    }
}

#[cfg(test)]
fn mcp_tool_definitions() -> Vec<McpToolDefinition> {
    [
        "generate_email",
        "get_code",
        "get_codes",
        "get_email_body",
        "get_email_raw",
        "health",
    ]
    .into_iter()
    .map(|name| McpToolDefinition {
        name: name.to_string(),
    })
    .collect()
}

fn normalized_batch_parts(
    emails: &[String],
    wait_mode: &str,
    timeout_seconds: Option<u64>,
) -> (Vec<String>, String, u64) {
    let mut seen = std::collections::HashSet::new();
    let emails = emails
        .iter()
        .map(|email| email.trim().to_lowercase())
        .filter(|email| seen.insert(email.clone()))
        .collect();
    (
        emails,
        wait_mode.trim().to_lowercase(),
        timeout_seconds.unwrap_or(10).min(60),
    )
}

fn validate_mcp_codes_request(
    request: &McpCodesRequest,
    domain: &str,
) -> Result<(), (&'static str, &'static str)> {
    let (emails, wait_mode, timeout_seconds) =
        normalized_batch_parts(&request.emails, &request.wait_mode, request.timeout_seconds);
    let emails_ref: Vec<&str> = emails.iter().map(|email| email.as_str()).collect();
    validate_batch_request(&emails_ref, &wait_mode, timeout_seconds, domain)
}

fn mcp_visible_codes(
    codes: HashMap<String, SingleCodeResult>,
    exclude_codes: &HashMap<String, String>,
) -> HashMap<String, SingleCodeResult> {
    let excludes: HashMap<String, String> = exclude_codes
        .iter()
        .map(|(email, code)| (email.trim().to_lowercase(), code.clone()))
        .collect();
    codes
        .into_iter()
        .filter(|(email, result)| {
            excludes
                .get(&email.trim().to_lowercase())
                .map(|code| code != &result.code)
                .unwrap_or(true)
        })
        .collect()
}

fn is_valid_bearer(auth: &str, api_token: &str) -> bool {
    auth == format!("Bearer {}", api_token)
}

async fn load_batch_codes(
    state: &ApiState,
    emails: Vec<String>,
    wait_mode: String,
    timeout_seconds: u64,
    exclude_codes: &HashMap<String, String>,
) -> Result<BatchCodeResponse, String> {
    let mut conn = state.redis.clone();
    let deadline = if wait_mode == "none" {
        tokio::time::Instant::now()
    } else {
        tokio::time::Instant::now() + std::time::Duration::from_secs(timeout_seconds)
    };
    let mut codes: HashMap<String, SingleCodeResult> = HashMap::new();
    let mut timed_out = false;

    loop {
        for email in &emails {
            if codes.contains_key(email) {
                continue;
            }
            let key = format!("simple:mail:code:{}", email);
            let data: HashMap<String, String> = conn
                .hgetall(&key)
                .await
                .map_err(|_| "Redis query failed".to_string())?;
            if !data.is_empty() {
                let ttl: i64 = conn.ttl(&key).await.unwrap_or(-1);
                let result = SingleCodeResult {
                    code: data.get("code").cloned().unwrap_or_default(),
                    received_at: data.get("received_at").cloned().unwrap_or_default(),
                    ttl_seconds: ttl,
                };
                let mut single = HashMap::new();
                single.insert(email.clone(), result);
                if let Some((visible_email, visible_result)) =
                    mcp_visible_codes(single, exclude_codes).into_iter().next()
                {
                    codes.insert(visible_email, visible_result);
                }
            }
        }

        if should_return(&wait_mode, codes.len(), emails.len()) {
            break;
        }

        if tokio::time::Instant::now() >= deadline {
            timed_out = true;
            break;
        }

        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }

    let pending = emails
        .into_iter()
        .filter(|email| !codes.contains_key(email))
        .collect();

    Ok(BatchCodeResponse {
        codes,
        pending,
        timed_out,
    })
}

async fn mcp_auth_middleware(
    State(api_token): State<String>,
    req: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    let auth = req
        .headers()
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if !is_valid_bearer(auth, &api_token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(next.run(req).await)
}

fn mcp_allowed_hosts(domain: &str) -> Vec<String> {
    vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
        "127.0.0.1:8080".to_string(),
        domain.to_string(),
        format!("{domain}:443"),
    ]
}

#[derive(Clone)]
struct MailTools {
    state: Arc<ApiState>,
    tool_router: ToolRouter<Self>,
}

#[tool_router(router = tool_router)]
impl MailTools {
    fn new(state: Arc<ApiState>) -> Self {
        Self {
            state,
            tool_router: Self::tool_router(),
        }
    }

    #[tool(
        name = "generate_email",
        description = "Generate a disposable catch-all mailbox address"
    )]
    async fn generate_email(
        &self,
        params: Parameters<McpGenerateEmailRequest>,
    ) -> Result<Json<McpGenerateEmailResponse>, String> {
        let prefix = params
            .0
            .prefix
            .unwrap_or_else(|| "test".to_string())
            .chars()
            .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '-')
            .collect::<String>();
        let prefix = if prefix.trim().is_empty() {
            "test".to_string()
        } else {
            prefix
        };
        let suffix = uuid::Uuid::new_v4().to_string().replace('-', "");
        Ok(Json(McpGenerateEmailResponse {
            email: format!("{}_{}@{}", prefix, &suffix[..12], self.state.config.domain),
        }))
    }

    #[tool(
        name = "get_code",
        description = "Poll one mailbox for a verification code"
    )]
    async fn get_code(
        &self,
        params: Parameters<McpCodeRequest>,
    ) -> Result<Json<CodeResponse>, String> {
        let email = params.0.email.trim().to_lowercase();
        let mut exclude_codes = HashMap::new();
        if let Some(code) = params.0.exclude_code {
            exclude_codes.insert(email.clone(), code);
        }
        let request = McpCodesRequest {
            emails: vec![email.clone()],
            wait_mode: "any".to_string(),
            timeout_seconds: params.0.timeout_seconds.or(Some(30)),
            exclude_codes,
        };
        validate_mcp_codes_request(&request, &self.state.config.domain)
            .map_err(|(_, message)| message.to_string())?;
        let (emails, wait_mode, timeout_seconds) =
            normalized_batch_parts(&request.emails, &request.wait_mode, request.timeout_seconds);
        let response = load_batch_codes(
            &self.state,
            emails,
            wait_mode,
            timeout_seconds,
            &request.exclude_codes,
        )
        .await?;
        let result = response
            .codes
            .get(&email)
            .ok_or_else(|| "code not found".to_string())?;
        Ok(Json(CodeResponse {
            email,
            code: result.code.clone(),
            received_at: result.received_at.clone(),
            ttl_seconds: result.ttl_seconds,
        }))
    }

    #[tool(
        name = "get_codes",
        description = "Poll multiple mailboxes for verification codes"
    )]
    async fn get_codes(
        &self,
        params: Parameters<McpCodesRequest>,
    ) -> Result<Json<BatchCodeResponse>, String> {
        let request = params.0;
        validate_mcp_codes_request(&request, &self.state.config.domain)
            .map_err(|(_, message)| message.to_string())?;
        let (emails, wait_mode, timeout_seconds) =
            normalized_batch_parts(&request.emails, &request.wait_mode, request.timeout_seconds);
        load_batch_codes(
            &self.state,
            emails,
            wait_mode,
            timeout_seconds,
            &request.exclude_codes,
        )
        .await
        .map(Json)
    }

    #[tool(
        name = "get_email_body",
        description = "Read the latest plain text email body"
    )]
    async fn get_email_body(
        &self,
        params: Parameters<CodeQuery>,
    ) -> Result<Json<EmailBodyResponse>, String> {
        let email = params.0.email.trim().to_lowercase();
        let domain_suffix = format!("@{}", self.state.config.domain.to_lowercase());
        if !email.ends_with(&domain_suffix) {
            return Err("Email must belong to the configured domain".to_string());
        }
        let key = format!("simple:mail:body:{}", email);
        let mut conn = self.state.redis.clone();
        let data: HashMap<String, String> = conn
            .hgetall(&key)
            .await
            .map_err(|_| "Redis query failed".to_string())?;
        if data.is_empty() {
            return Err("email body not found".to_string());
        }
        Ok(Json(EmailBodyResponse {
            email,
            body: data.get("body").cloned().unwrap_or_default(),
            received_at: data.get("received_at").cloned().unwrap_or_default(),
        }))
    }

    #[tool(name = "get_email_raw", description = "Read the latest raw email")]
    async fn get_email_raw(
        &self,
        params: Parameters<CodeQuery>,
    ) -> Result<Json<EmailRawResponse>, String> {
        let email = params.0.email.trim().to_lowercase();
        let domain_suffix = format!("@{}", self.state.config.domain.to_lowercase());
        if !email.ends_with(&domain_suffix) {
            return Err("Email must belong to the configured domain".to_string());
        }
        let key = format!("simple:mail:raw:{}", email);
        let mut conn = self.state.redis.clone();
        let data: HashMap<String, String> = conn
            .hgetall(&key)
            .await
            .map_err(|_| "Redis query failed".to_string())?;
        if data.is_empty() {
            return Err("raw email not found".to_string());
        }
        Ok(Json(EmailRawResponse {
            email,
            raw: data.get("raw").cloned().unwrap_or_default(),
            received_at: data.get("received_at").cloned().unwrap_or_default(),
        }))
    }

    #[tool(
        name = "health",
        description = "Read mail receiver health and counters"
    )]
    async fn health(&self) -> Json<HealthResponse> {
        Json(HealthResponse {
            status: "ok",
            version: env!("CARGO_PKG_VERSION"),
            smtp_sessions: self.state.stats.sessions_accepted.load(Ordering::Relaxed),
            emails_received: self.state.stats.emails_received.load(Ordering::Relaxed),
            codes_extracted: self.state.stats.codes_extracted.load(Ordering::Relaxed),
            codes_missed: self.state.stats.codes_missed.load(Ordering::Relaxed),
        })
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for MailTools {
    fn get_info(&self) -> ServerInfo {
        ServerInfo::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "simple-mail-server",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions("Use Bearer auth and disposable mail.example.test addresses")
    }
}

async fn get_codes_handler(
    axum::extract::State(state): axum::extract::State<Arc<ApiState>>,
    auth_header: axum::http::HeaderMap,
    axum::extract::Json(request): axum::extract::Json<BatchCodeRequest>,
) -> Result<JsonRes<BatchCodeResponse>, (StatusCode, JsonRes<ErrorResponse>)> {
    let auth = auth_header
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth != format!("Bearer {}", state.config.api_token) {
        return Err((
            StatusCode::UNAUTHORIZED,
            JsonRes(ErrorResponse {
                error: "unauthorized",
                message: "Invalid or missing Bearer token",
            }),
        ));
    }

    let (emails, wait_mode, timeout_seconds) =
        normalized_batch_parts(&request.emails, &request.wait_mode, request.timeout_seconds);
    let emails_ref: Vec<&str> = emails.iter().map(|e| e.as_str()).collect();

    if let Err((error, message)) = validate_batch_request(
        &emails_ref,
        &wait_mode,
        timeout_seconds,
        &state.config.domain,
    ) {
        return Err((
            StatusCode::BAD_REQUEST,
            JsonRes(ErrorResponse { error, message }),
        ));
    }

    let empty_excludes = HashMap::new();
    load_batch_codes(&state, emails, wait_mode, timeout_seconds, &empty_excludes)
        .await
        .map(JsonRes)
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                JsonRes(ErrorResponse {
                    error: "internal_error",
                    message: "Redis query failed",
                }),
            )
        })
}

async fn get_email_body_handler(
    Query(params): Query<CodeQuery>,
    axum::extract::State(state): axum::extract::State<Arc<ApiState>>,
    auth_header: axum::http::HeaderMap,
) -> Result<JsonRes<EmailBodyResponse>, (StatusCode, JsonRes<ErrorResponse>)> {
    let auth = auth_header
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth != format!("Bearer {}", state.config.api_token) {
        return Err((
            StatusCode::UNAUTHORIZED,
            JsonRes(ErrorResponse {
                error: "unauthorized",
                message: "Invalid or missing Bearer token",
            }),
        ));
    }

    let email = params.email.trim().to_lowercase();
    let domain_suffix = format!("@{}", state.config.domain.to_lowercase());
    if !email.ends_with(&domain_suffix) {
        return Err((
            StatusCode::BAD_REQUEST,
            JsonRes(ErrorResponse {
                error: "invalid_email",
                message: "Email must belong to the configured domain",
            }),
        ));
    }

    let key = format!("simple:mail:body:{}", email);
    let mut conn = state.redis.clone();

    let data: HashMap<String, String> = conn.hgetall(&key).await.map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            JsonRes(ErrorResponse {
                error: "internal_error",
                message: "Redis query failed",
            }),
        )
    })?;

    if data.is_empty() {
        return Err((
            StatusCode::NOT_FOUND,
            JsonRes(ErrorResponse {
                error: "body_not_found",
                message: "邮件正文尚未到达或已过期",
            }),
        ));
    }

    Ok(JsonRes(EmailBodyResponse {
        email,
        body: data.get("body").cloned().unwrap_or_default(),
        received_at: data.get("received_at").cloned().unwrap_or_default(),
    }))
}

async fn get_email_raw_handler(
    Query(params): Query<CodeQuery>,
    axum::extract::State(state): axum::extract::State<Arc<ApiState>>,
    auth_header: axum::http::HeaderMap,
) -> Result<JsonRes<EmailRawResponse>, (StatusCode, JsonRes<ErrorResponse>)> {
    let auth = auth_header
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth != format!("Bearer {}", state.config.api_token) {
        return Err((
            StatusCode::UNAUTHORIZED,
            JsonRes(ErrorResponse {
                error: "unauthorized",
                message: "Invalid or missing Bearer token",
            }),
        ));
    }

    let email = params.email.trim().to_lowercase();
    let domain_suffix = format!("@{}", state.config.domain.to_lowercase());
    if !email.ends_with(&domain_suffix) {
        return Err((
            StatusCode::BAD_REQUEST,
            JsonRes(ErrorResponse {
                error: "invalid_email",
                message: "Email must belong to the configured domain",
            }),
        ));
    }

    let key = format!("simple:mail:raw:{}", email);
    let mut conn = state.redis.clone();

    let data: HashMap<String, String> = conn.hgetall(&key).await.map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            JsonRes(ErrorResponse {
                error: "internal_error",
                message: "Redis query failed",
            }),
        )
    })?;

    if data.is_empty() {
        return Err((
            StatusCode::NOT_FOUND,
            JsonRes(ErrorResponse {
                error: "raw_not_found",
                message: "邮件尚未到达或已过期",
            }),
        ));
    }

    Ok(JsonRes(EmailRawResponse {
        email,
        raw: data.get("raw").cloned().unwrap_or_default(),
        received_at: data.get("received_at").cloned().unwrap_or_default(),
    }))
}

// ---------------------------------------------------------------------------
// 主函数
// ---------------------------------------------------------------------------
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

    // Redis 连接
    let redis_client = redis::Client::open(config.redis_url.as_str())?;
    let redis_conn = redis_client.get_multiplexed_tokio_connection().await?;

    // 验证码匹配模式
    let code_patterns = Arc::new(vec![
        Regex::new(r"\b\d{6}\b").unwrap(),           // 6 位
        Regex::new(r"\b\d{4}\b").unwrap(),           // 4 位
        Regex::new(r"(?i)code[:\s]+(\d+)").unwrap(), // "code: 123456"
        Regex::new(r"(?i)verification[:\s]+(\d+)").unwrap(),
    ]);

    let stats = Arc::new(Stats::default());

    // 启动 SMTP 服务器
    let smtp_listener = TcpListener::bind(config.smtp_bind).await?;
    info!(addr = %config.smtp_bind, "SMTP server listening");

    let smtp_config = config.clone();
    let smtp_redis = redis_conn.clone();
    let smtp_patterns = code_patterns.clone();
    let smtp_stats = stats.clone();
    let smtp_handle = tokio::spawn(async move {
        loop {
            let (stream, peer) = match smtp_listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    error!("SMTP accept error: {}", e);
                    continue;
                }
            };

            let session = SmtpSession {
                peer,
                mail_from: None,
                rcpt_to: Vec::new(),
                config: smtp_config.clone(),
                redis: smtp_redis.clone(),
                code_patterns: smtp_patterns.clone(),
                stats: smtp_stats.clone(),
            };

            tokio::spawn(async move {
                if let Err(e) = session.handle(stream).await {
                    debug!(peer = %peer, error = %e, "SMTP session ended");
                }
            });
        }
    });

    // 启动 HTTP API
    let api_state = Arc::new(ApiState {
        config: config.clone(),
        redis: redis_conn,
        stats: stats.clone(),
    });

    let mcp_state = api_state.clone();
    let mcp_service = StreamableHttpService::new(
        move || Ok(MailTools::new(mcp_state.clone())),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default()
            .with_stateful_mode(false)
            .with_json_response(true)
            .with_allowed_hosts(mcp_allowed_hosts(&config.domain)),
    );
    let mcp_router =
        Router::new()
            .nest_service("/", mcp_service)
            .route_layer(middleware::from_fn_with_state(
                config.api_token.clone(),
                mcp_auth_middleware,
            ));

    let app = Router::new()
        .merge(inbox::routes())
        .route("/health", get(health_handler))
        .route("/v1/code", get(get_code_handler))
        .route("/v1/codes", post(get_codes_handler))
        .route("/v1/email/body", get(get_email_body_handler))
        .route("/v1/email/raw", get(get_email_raw_handler))
        .nest("/mcp", mcp_router)
        .with_state(api_state);

    let api_listener = TcpListener::bind(config.api_bind).await?;
    info!(addr = %config.api_bind, "HTTP API listening");

    let api_handle = tokio::spawn(async move {
        let result = axum::serve(api_listener, app).await;
        if let Err(e) = result {
            error!("API server error: {}", e);
        }
    });

    // 等待任一任务结束（通常不会，除非出错）
    tokio::select! {
        _ = smtp_handle => {},
        _ = api_handle => {},
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;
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
        assert!(
            validate_batch_request(&["a@box.test", "b@box.test"], "any", 30, "box.test").is_ok()
        );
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
            redis_url: "redis://127.0.0.1:6379/15".into(),
            api_token: "test-token".into(),
            code_ttl: 300,
            archive_ttl: 120,
            archive_max_messages: max_messages,
            smtp_bind: "127.0.0.1:0".parse().unwrap(),
            api_bind: "127.0.0.1:0".parse().unwrap(),
        }
    }

    async fn test_redis() -> redis::aio::MultiplexedConnection {
        let client = redis::Client::open("redis://127.0.0.1:6379/15").unwrap();
        client.get_multiplexed_tokio_connection().await.unwrap()
    }

    #[tokio::test]
    async fn read_smtp_data_keeps_binary_and_unstuffs_dots() {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"Subject: t\r\n\r\n");
        payload.extend_from_slice(&[0xff, 0x00]);
        payload.extend_from_slice(b"\r\n..line\r\n.\r\nAFTER\r\n");
        let mut reader = BufReader::new(std::io::Cursor::new(payload));
        let data = read_smtp_data(&mut reader).await.unwrap();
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
}
