use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, Response, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tracing::{error, info};
use uuid::Uuid;

use crate::archive::MessageMeta;
use crate::mail_view::{self, MailDocument};
use crate::{is_valid_bearer, mailbox, ApiState, ErrorResponse};

#[derive(Deserialize)]
struct EmailQuery {
    email: String,
}

#[derive(Deserialize)]
struct MessageQuery {
    email: String,
    id: String,
}

#[derive(Deserialize)]
struct SendRequest {
    from: String,
    #[serde(default)]
    to: String,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    text: String,
}

#[derive(Serialize)]
struct SendResponse {
    id: Option<String>,
    message: String,
    digest: String,
    duplicate: bool,
    queued: bool,
}

#[derive(Deserialize)]
struct PartQuery {
    email: String,
    id: String,
    #[serde(default)]
    path: String,
}

#[derive(Serialize)]
struct InboxResponse {
    email: String,
    retained: usize,
    ttl_seconds: u64,
    messages: Vec<MessageMeta>,
}

#[derive(Serialize)]
struct EnvelopeResponse {
    mail_from: String,
    rcpt_to: Vec<String>,
    peer: String,
}

#[derive(Serialize)]
struct MessageResponse {
    email: String,
    id: String,
    size: u64,
    received_at: String,
    envelope: EnvelopeResponse,
    message: Option<MailDocument>,
    parse_error: Option<String>,
}

pub fn routes() -> Router<Arc<ApiState>> {
    Router::new()
        .route("/", get(page))
        .route("/assets/app.css", get(css))
        .route("/assets/app.js", get(js))
        .route("/v1/inbox", get(inbox_handler))
        .route("/v1/email/message", get(message_handler))
        .route("/v1/email/source", get(source_handler))
        .route("/v1/email/part", get(part_handler))
        .route("/v1/email/send", post(send_handler))
        .route("/v1/email/flag", post(flag_handler))
        .route("/v1/mailbox/password", post(password_handler))
}

async fn page() -> Response<Body> {
    asset(
        "text/html; charset=utf-8",
        "no-cache",
        include_str!("assets/index.html"),
    )
}

async fn css() -> Response<Body> {
    asset(
        "text/css; charset=utf-8",
        "no-cache",
        include_str!("assets/app.css"),
    )
}

async fn js() -> Response<Body> {
    asset(
        "text/javascript; charset=utf-8",
        "no-cache",
        include_str!("assets/app.js"),
    )
}

fn asset(content_type: &'static str, cache: &'static str, body: &'static str) -> Response<Body> {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, cache)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; base-uri 'none'; form-action 'none'",
        )
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::from(body)))
}

async fn send_handler(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Json(body): Json<SendRequest>,
) -> Result<Json<SendResponse>, (StatusCode, Json<ErrorResponse>)> {
    authorize(&headers, &state.config.api_token)?;
    let from = normalize_email(&body.from, &state.config.domain)?;
    let to = normalize_recipient(&body.to)?;
    if body.subject.contains(['\r', '\n', '\0']) || body.text.contains('\0') {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "invalid_message",
                message: "主题或正文包含无法发送的字符",
            }),
        ));
    }
    let raw = plain_message(&from, &to, &body.subject, &body.text);
    let delivery = mailbox::Delivery {
        domain: state.config.domain.clone(),
        ttl_seconds: state.config.archive_ttl as i64,
        max_messages: state.config.archive_max_messages as isize,
        smarthost: state.config.outbound_smarthost,
        tls: state.config.outbound_tls.clone(),
        dkim_selector: state.config.dkim_selector.clone(),
        dkim_domain: state.config.dkim_domain.clone(),
        dkim_private_key: state.config.dkim_private_key.clone(),
        quota_max_bytes: state.config.quota_max_bytes,
    };
    let mut conn = state.redis.clone();
    let sent = mailbox::submit_once(
        &mut conn,
        &delivery,
        &from,
        &to,
        &body.subject,
        &body.text,
        &raw,
    )
    .await
    .map_err(|err| send_failed(&from, &to, err))?;
    info!(from = %from, to = %to, duplicate = sent.duplicate, "message accepted");
    Ok(Json(SendResponse {
        id: sent.id,
        message: if sent.duplicate {
            "这封邮件已经发送".to_string()
        } else if sent.queued {
            "已接收，等待再次投递".to_string()
        } else {
            "已发送".to_string()
        },
        digest: sent.digest,
        duplicate: sent.duplicate,
        queued: sent.queued,
    }))
}

#[derive(Deserialize)]
struct FlagRequest {
    email: String,
    id: String,
    #[serde(default)]
    flags: Vec<String>,
}

#[derive(Serialize)]
struct FlagResponse {
    id: String,
    flags: Vec<String>,
}

async fn flag_handler(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Json(body): Json<FlagRequest>,
) -> Result<Json<FlagResponse>, (StatusCode, Json<ErrorResponse>)> {
    authorize(&headers, &state.config.api_token)?;
    let email = normalize_email(&body.email, &state.config.domain)?;
    let id = normalize_id(&body.id)?;
    let mut conn = state.redis.clone();
    let flags = mailbox::set_flags(
        &mut conn,
        &email,
        &id,
        state.config.archive_max_messages as isize,
        &body.flags,
    )
    .await
    .map_err(map_flag)?;
    Ok(Json(FlagResponse { id, flags }))
}

pub(crate) fn plain_message(from: &str, to: &str, subject: &str, text: &str) -> Vec<u8> {
    let domain = from
        .rsplit_once('@')
        .map(|(_, domain)| domain)
        .unwrap_or("localhost");
    let message_id = format!("<{}@{}>", Uuid::new_v4().simple(), domain);
    let date = chrono::Utc::now().format("%a, %d %b %Y %H:%M:%S +0000");
    let mut raw = format!(
        "From: <{from}>\r\nTo: <{to}>\r\nDate: {date}\r\nMessage-ID: {message_id}\r\nSubject: {}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n",
        encoded_subject(subject)
    );
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    if normalized.is_empty() {
        raw.push_str("\r\n");
    } else {
        for line in normalized.split('\n') {
            raw.push_str(line);
            raw.push_str("\r\n");
        }
    }
    raw.into_bytes()
}

fn encoded_subject(subject: &str) -> String {
    if subject.is_ascii() {
        return subject.to_string();
    }
    let mut words = Vec::new();
    let mut chunk = String::new();
    for ch in subject.chars() {
        if !chunk.is_empty() && chunk.len() + ch.len_utf8() > 45 {
            words.push(format!(
                "=?utf-8?B?{}?=",
                mail_view::base64_encode(chunk.as_bytes())
            ));
            chunk.clear();
        }
        chunk.push(ch);
    }
    if !chunk.is_empty() {
        words.push(format!(
            "=?utf-8?B?{}?=",
            mail_view::base64_encode(chunk.as_bytes())
        ));
    }
    words.join(" ")
}

fn normalize_recipient(value: &str) -> Result<String, (StatusCode, Json<ErrorResponse>)> {
    let value = value.trim();
    let invalid = value.is_empty()
        || value.contains([' ', '\r', '\n', '\0', '<', '>'])
        || value.rsplit_once('@').is_none_or(|(local, domain)| {
            local.is_empty() || domain.is_empty() || domain.contains('@')
        });
    if invalid {
        Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "invalid_recipient",
                message: "请填写收件人",
            }),
        ))
    } else {
        Ok(value.to_lowercase())
    }
}

async fn inbox_handler(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Query(query): Query<EmailQuery>,
) -> Result<Json<InboxResponse>, (StatusCode, Json<ErrorResponse>)> {
    authorize(&headers, &state.config.api_token)?;
    let email = normalize_email(&query.email, &state.config.domain)?;
    let mut conn = state.redis.clone();
    let messages = mailbox::list(
        &mut conn,
        &email,
        state.config.archive_max_messages as isize,
    )
    .await
    .map_err(internal)?;
    Ok(Json(InboxResponse {
        email,
        retained: state.config.archive_max_messages,
        ttl_seconds: state.config.archive_ttl as u64,
        messages,
    }))
}

async fn message_handler(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Query(query): Query<MessageQuery>,
) -> Result<Json<MessageResponse>, (StatusCode, Json<ErrorResponse>)> {
    authorize(&headers, &state.config.api_token)?;
    let email = normalize_email(&query.email, &state.config.domain)?;
    let id = normalize_id(&query.id)?;
    let mut conn = state.redis.clone();
    let stored = mailbox::message(
        &mut conn,
        &email,
        &id,
        state.config.archive_max_messages as isize,
    )
    .await
    .map_err(map_mail)?;
    let meta = stored.meta;
    let (message, parse_error) = match mail_view::inspect(&stored.raw) {
        Ok(document) => (Some(document), None),
        Err(err) => {
            error!(id = %id, error = %err, "archived message could not be parsed");
            (None, Some(err))
        }
    };
    Ok(Json(MessageResponse {
        email,
        id,
        size: meta.size,
        received_at: meta.received_at,
        envelope: EnvelopeResponse {
            mail_from: meta.mail_from,
            rcpt_to: meta.rcpt_to,
            peer: meta.peer,
        },
        message,
        parse_error,
    }))
}

async fn source_handler(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Query(query): Query<MessageQuery>,
) -> Result<Response<Body>, (StatusCode, Json<ErrorResponse>)> {
    authorize(&headers, &state.config.api_token)?;
    let email = normalize_email(&query.email, &state.config.domain)?;
    let id = normalize_id(&query.id)?;
    let mut conn = state.redis.clone();
    let stored = mailbox::message(
        &mut conn,
        &email,
        &id,
        state.config.archive_max_messages as isize,
    )
    .await
    .map_err(map_mail)?;
    bytes_response(
        "message/rfc822",
        "attachment; filename=\"message.eml\"",
        stored.raw,
    )
}

async fn part_handler(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Query(query): Query<PartQuery>,
) -> Result<Response<Body>, (StatusCode, Json<ErrorResponse>)> {
    authorize(&headers, &state.config.api_token)?;
    let email = normalize_email(&query.email, &state.config.domain)?;
    let id = normalize_id(&query.id)?;
    let mut conn = state.redis.clone();
    let part = mailbox::part(
        &mut conn,
        &email,
        &id,
        query.path.trim(),
        state.config.archive_max_messages as isize,
    )
    .await
    .map_err(map_part)?;
    bytes_response(
        &part.content_type,
        &mail_view::content_disposition(part.filename.as_deref()),
        part.bytes,
    )
}

fn map_flag(err: anyhow::Error) -> (StatusCode, Json<ErrorResponse>) {
    if err.to_string().contains("unsupported flag") {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "bad_request",
                message: "不支持这个标志",
            }),
        )
    } else {
        map_mail(err)
    }
}

fn map_mail(err: anyhow::Error) -> (StatusCode, Json<ErrorResponse>) {
    if err.to_string().contains("not in this mailbox") {
        not_found()
    } else {
        internal(err)
    }
}

fn map_part(err: anyhow::Error) -> (StatusCode, Json<ErrorResponse>) {
    if err.to_string().contains("part is not in this message") {
        part_not_found()
    } else {
        map_mail(err)
    }
}

fn bytes_response(
    content_type: &str,
    disposition: &str,
    bytes: Vec<u8>,
) -> Result<Response<Body>, (StatusCode, Json<ErrorResponse>)> {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_DISPOSITION, disposition)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Body::from(bytes))
        .map_err(|_| internal_static())
}

#[derive(Deserialize)]
struct PasswordBody {
    email: String,
    password: String,
}

async fn password_handler(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Json(body): Json<PasswordBody>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    authorize(&headers, &state.config.api_token)?;
    let email = body.email.trim().to_lowercase();
    if !crate::is_domain_match(&email, &state.config.domain) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "invalid_email",
                message: "邮箱不属于这个域名",
            }),
        ));
    }
    let mut conn = state.redis.clone();
    crate::archive::set_password(&mut conn, &email, &body.password)
        .await
        .map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "invalid_password",
                    message: "密码需要 8 到 128 个字符",
                }),
            )
        })?;
    Ok(StatusCode::NO_CONTENT)
}

fn authorize(headers: &HeaderMap, token: &str) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if is_valid_bearer(auth, token) {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "unauthorized",
                message: "Invalid or missing Bearer token",
            }),
        ))
    }
}

fn normalize_email(email: &str, domain: &str) -> Result<String, (StatusCode, Json<ErrorResponse>)> {
    let email = email.trim().to_lowercase();
    let domain_suffix = format!("@{}", domain.to_lowercase());
    if email.ends_with(&domain_suffix)
        && email.len() > domain_suffix.len()
        && !email.contains([' ', '\r', '\n', '\0'])
    {
        Ok(email)
    } else {
        Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "invalid_email",
                message: "Email must belong to the configured domain",
            }),
        ))
    }
}

fn normalize_id(id: &str) -> Result<String, (StatusCode, Json<ErrorResponse>)> {
    let id = id.trim();
    if Uuid::parse_str(id).is_ok() {
        Ok(id.to_lowercase())
    } else {
        Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "invalid_message",
                message: "消息标识无效",
            }),
        ))
    }
}

fn not_found() -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::NOT_FOUND,
        Json(ErrorResponse {
            error: "message_not_found",
            message: "邮件尚未到达或已过期",
        }),
    )
}

fn part_not_found() -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::NOT_FOUND,
        Json(ErrorResponse {
            error: "part_not_found",
            message: "邮件中没有这个部分",
        }),
    )
}

fn internal(err: anyhow::Error) -> (StatusCode, Json<ErrorResponse>) {
    error!(error = %err, "mailbox query failed");
    internal_static()
}

fn send_failed(from: &str, to: &str, err: anyhow::Error) -> (StatusCode, Json<ErrorResponse>) {
    let detail = format!("{err:#}");
    error!(from, to, error = %detail, "send failed");
    let (status, message) = if detail.contains("already sending") {
        (StatusCode::CONFLICT, "这封邮件正在发送")
    } else if detail.contains("no outbound route") {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "没有出站 DNS，外域邮件无法投递",
        )
    } else if detail.contains("STARTTLS advertised and no client trust is configured") {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "出站需要证书校验，当前没有信任库",
        )
    } else if detail.contains("TLS handshake failed") {
        (StatusCode::INTERNAL_SERVER_ERROR, "出站证书校验失败")
    } else if detail.contains("rejected:") {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "对方服务器拒绝了这封邮件",
        )
    } else if detail.to_ascii_lowercase().contains("redis") {
        (StatusCode::INTERNAL_SERVER_ERROR, "Redis query failed")
    } else {
        (StatusCode::INTERNAL_SERVER_ERROR, "发送失败")
    };
    (
        status,
        Json(ErrorResponse {
            error: if status == StatusCode::CONFLICT {
                "already_sending"
            } else {
                "internal_error"
            },
            message,
        }),
    )
}

fn internal_static() -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(ErrorResponse {
            error: "internal_error",
            message: "Redis query failed",
        }),
    )
}
