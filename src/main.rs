use anyhow::{Context, Result};
use axum::{
    extract::Query,
    http::StatusCode,
    response::Json as JsonRes,
    routing::{get, post},
    Router,
};
use chrono::Utc;
use mailparse::{parse_mail, MailHeaderMap};
use redis::AsyncCommands;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::env;
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, error, info, warn};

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
            smtp_bind: "0.0.0.0:25".parse()?,
            api_bind: "127.0.0.1:8080".parse()?,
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
        let mut data = Vec::new();
        let mut line = String::new();

        loop {
            line.clear();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                anyhow::bail!("Connection closed during DATA");
            }
            if line == ".\r\n" {
                break;
            }
            // 去掉行首的 dot-stuffing
            if line.starts_with("..") {
                data.extend_from_slice(&line.as_bytes()[1..]);
            } else {
                data.extend_from_slice(line.as_bytes());
            }
        }

        Ok(data)
    }

    async fn process_data(&self, data: &[u8]) -> Result<()> {
        let to_addr = self.rcpt_to.first().cloned().unwrap_or_default();
        self.stats.incr_emails();

        // 解析邮件
        let parsed = parse_mail(data).context("Failed to parse mail")?;

        // 提取正文
        let body = extract_body(&parsed);

        // 提取验证码
        let code = extract_code(&body, &self.code_patterns);

        if let Some(ref code) = code {
            let start = code.len().saturating_sub(2);
            info!(
                to = %to_addr,
                code_last2 = &code[start..],
                "Code extracted"
            );
            self.stats.incr_codes();
            self.store_code(&to_addr, code).await?;
        } else {
            info!(to = %to_addr, "No code found, email discarded");
            self.stats.incr_missed();
        }

        // 存档正文和原始邮件
        self.store_body(&to_addr, &body).await?;
        self.archive_email(&to_addr, data).await?;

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

// ---------------------------------------------------------------------------
// 邮件解析工具
// ---------------------------------------------------------------------------
fn extract_body(parsed: &mailparse::ParsedMail) -> String {
    let mut texts = Vec::new();

    if parsed.subparts.is_empty() {
        if let Ok(body) = parsed.get_body() {
            texts.push(body);
        }
    } else {
        for part in &parsed.subparts {
            let ctype = part
                .headers
                .get_first_value("Content-Type")
                .unwrap_or_default()
                .to_lowercase();

            if ctype.starts_with("text/plain") {
                if let Ok(body) = part.get_body() {
                    texts.push(body);
                }
            } else if ctype.starts_with("text/html") && texts.is_empty() {
                if let Ok(html) = part.get_body() {
                    texts.push(strip_html(&html));
                }
            }
        }
    }

    texts.join("\n")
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

#[derive(Serialize)]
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

#[derive(Deserialize)]
struct CodeQuery {
    email: String,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    smtp_sessions: u64,
    emails_received: u64,
    codes_extracted: u64,
    codes_missed: u64,
}

#[derive(Deserialize)]
struct BatchCodeRequest {
    emails: Vec<String>,
    wait_mode: String,
    #[serde(default)]
    timeout_seconds: Option<u64>,
}

#[derive(Serialize)]
struct SingleCodeResult {
    code: String,
    received_at: String,
    ttl_seconds: i64,
}

#[derive(Serialize)]
struct BatchCodeResponse {
    codes: HashMap<String, SingleCodeResult>,
    pending: Vec<String>,
    timed_out: bool,
}

#[derive(Serialize)]
struct EmailBodyResponse {
    email: String,
    body: String,
    received_at: String,
}

#[derive(Serialize)]
struct EmailRawResponse {
    email: String,
    raw: String,
    received_at: String,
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

    let wait_mode = request.wait_mode.trim().to_lowercase();
    let timeout_seconds = request.timeout_seconds.unwrap_or(10).min(60);

    let mut seen = std::collections::HashSet::new();
    let emails: Vec<String> = request
        .emails
        .iter()
        .map(|e| e.trim().to_lowercase())
        .filter(|e| seen.insert(e.clone()))
        .collect();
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
            let data: HashMap<String, String> = conn.hgetall(&key).await.unwrap_or_default();
            if !data.is_empty() {
                let ttl: i64 = conn.ttl(&key).await.unwrap_or(-1);
                codes.insert(
                    email.clone(),
                    SingleCodeResult {
                        code: data.get("code").cloned().unwrap_or_default(),
                        received_at: data.get("received_at").cloned().unwrap_or_default(),
                        ttl_seconds: ttl,
                    },
                );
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

    let pending: Vec<String> = emails
        .into_iter()
        .filter(|e| !codes.contains_key(e))
        .collect();

    Ok(JsonRes(BatchCodeResponse {
        codes,
        pending,
        timed_out,
    }))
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

    let app = Router::new()
        .route("/health", get(health_handler))
        .route("/v1/code", get(get_code_handler))
        .route("/v1/codes", post(get_codes_handler))
        .route("/v1/email/body", get(get_email_body_handler))
        .route("/v1/email/raw", get(get_email_raw_handler))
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
}
