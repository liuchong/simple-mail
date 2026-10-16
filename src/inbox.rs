use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, Response, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tracing::error;
use uuid::Uuid;

use crate::archive::{self, MessageMeta};
use crate::mail_view::{self, MailDocument};
use crate::{is_valid_bearer, ApiState, ErrorResponse};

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

async fn inbox_handler(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Query(query): Query<EmailQuery>,
) -> Result<Json<InboxResponse>, (StatusCode, Json<ErrorResponse>)> {
    authorize(&headers, &state.config.api_token)?;
    let email = normalize_email(&query.email, &state.config.domain)?;
    let mut conn = state.redis.clone();
    let messages = archive::list_messages(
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
    let meta = load_owned_meta(&state, &email, &id).await?;
    let mut conn = state.redis.clone();
    let raw = archive::load_raw(&mut conn, &id)
        .await
        .map_err(internal)?
        .ok_or_else(not_found)?;
    let (message, parse_error) = match mail_view::inspect(&raw) {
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
    let _meta = load_owned_meta(&state, &email, &id).await?;
    let mut conn = state.redis.clone();
    let raw = archive::load_raw(&mut conn, &id)
        .await
        .map_err(internal)?
        .ok_or_else(not_found)?;
    bytes_response(
        "message/rfc822",
        "attachment; filename=\"message.eml\"",
        raw,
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
    let _meta = load_owned_meta(&state, &email, &id).await?;
    let mut conn = state.redis.clone();
    let raw = archive::load_raw(&mut conn, &id)
        .await
        .map_err(internal)?
        .ok_or_else(not_found)?;
    let part = mail_view::read_part(&raw, query.path.trim()).map_err(|_| part_not_found())?;
    bytes_response(
        &part.content_type,
        &mail_view::content_disposition(part.filename.as_deref()),
        part.bytes,
    )
}

async fn load_owned_meta(
    state: &ApiState,
    email: &str,
    id: &str,
) -> Result<MessageMeta, (StatusCode, Json<ErrorResponse>)> {
    let mut conn = state.redis.clone();
    let owned = archive::message_in_box(
        &mut conn,
        email,
        id,
        state.config.archive_max_messages as isize,
    )
    .await
    .map_err(internal)?;
    if !owned {
        return Err(not_found());
    }
    archive::load_meta(&mut conn, id)
        .await
        .map_err(internal)?
        .ok_or_else(not_found)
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

fn internal_static() -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(ErrorResponse {
            error: "internal_error",
            message: "Redis query failed",
        }),
    )
}
