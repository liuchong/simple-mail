use crate::{inbox, jmap, Config, Stats};
use anyhow::Result;
use axum::{
    extract::Query,
    http::StatusCode,
    middleware,
    response::Json as JsonRes,
    routing::{get, post},
    Router,
};
use redis::AsyncCommands;
use rmcp::transport::streamable_http_server::{
    session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{atomic::Ordering, Arc},
};
pub(crate) mod mcp;
use mcp::{mcp_allowed_hosts, mcp_auth_middleware, mcp_visible_codes, MailTools};
pub(crate) struct ApiState {
    pub(crate) config: Config,
    pub(crate) redis: redis::aio::MultiplexedConnection,
    pub(crate) stats: Arc<Stats>,
}

#[derive(Clone, Serialize, JsonSchema)]
struct CodeResponse {
    email: String,
    code: String,
    received_at: String,
    ttl_seconds: i64,
}

#[derive(Serialize)]
pub(crate) struct ErrorResponse {
    pub(crate) error: &'static str,
    pub(crate) message: &'static str,
}

#[derive(Clone, Deserialize, JsonSchema)]
struct CodeQuery {
    #[schemars(
        description = "Full mailbox address on this server. This reads the latest verification message, not an archived message id."
    )]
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
pub(crate) struct BatchCodeRequest {
    pub(crate) emails: Vec<String>,
    pub(crate) wait_mode: String,
    #[serde(default)]
    pub(crate) timeout_seconds: Option<u64>,
}

#[derive(Clone, Serialize, JsonSchema)]
pub(crate) struct SingleCodeResult {
    pub(crate) code: String,
    pub(crate) received_at: String,
    pub(crate) ttl_seconds: i64,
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

pub(crate) fn api_router(api_state: Arc<ApiState>) -> Router {
    let domain = api_state.config.domain.clone();
    let api_token = api_state.config.api_token.clone();
    let mcp_state = api_state.clone();
    let mcp_service = StreamableHttpService::new(
        move || Ok(MailTools::new(mcp_state.clone())),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default()
            .with_stateful_mode(false)
            .with_json_response(true)
            .with_allowed_hosts(mcp_allowed_hosts(&domain)),
    );
    let mcp_router =
        Router::new()
            .nest_service("/", mcp_service)
            .route_layer(middleware::from_fn_with_state(
                api_token,
                mcp_auth_middleware,
            ));

    Router::new()
        .merge(inbox::routes())
        .merge(jmap::routes())
        .route("/health", get(health_handler))
        .route("/v1/code", get(get_code_handler))
        .route("/v1/codes", post(get_codes_handler))
        .route("/v1/email/body", get(get_email_body_handler))
        .route("/v1/email/raw", get(get_email_raw_handler))
        .nest("/mcp", mcp_router)
        .with_state(api_state)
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

pub(crate) fn validate_batch_request(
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

pub(crate) fn should_return(wait_mode: &str, found: usize, total: usize) -> bool {
    match wait_mode {
        "none" => true,
        "any" => found > 0,
        "all" => found == total,
        _ => true,
    }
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
