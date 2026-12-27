use super::{
    load_batch_codes, normalized_batch_parts, validate_batch_request, ApiState, BatchCodeResponse,
    CodeQuery, CodeResponse, EmailBodyResponse, EmailRawResponse, HealthResponse, SingleCodeResult,
};
use crate::{archive, inbox, is_valid_bearer, mail_view, mailbox};
use axum::{
    body::Body,
    extract::State,
    http::{Request, StatusCode},
    middleware::Next,
    response::Response,
};
use redis::AsyncCommands;
use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{
        Implementation, ListResourcesResult, PaginatedRequestParams, ReadResourceRequestParams,
        ReadResourceResult, Resource, ResourceContents, ServerCapabilities, ServerInfo,
    },
    service::RequestContext,
    tool, tool_handler, tool_router, ErrorData, Json, RoleServer, ServerHandler,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{atomic::Ordering, Arc},
};
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct McpToolDefinition {
    pub(crate) name: String,
}

#[derive(Clone, Deserialize, JsonSchema)]
struct McpGenerateEmailRequest {
    #[serde(default)]
    #[schemars(
        description = "Optional local-part prefix. Letters, digits, underscore, and hyphen are kept. Empty or omitted becomes test."
    )]
    prefix: Option<String>,
}

#[derive(Clone, Serialize, JsonSchema)]
struct McpGenerateEmailResponse {
    email: String,
}

#[derive(Clone, Deserialize, JsonSchema)]
struct McpCodeRequest {
    #[serde(default)]
    #[schemars(
        description = "Full mailbox address, including the domain. Required for success. If omitted, the error next_tool is generate_email."
    )]
    email: String,
    #[serde(default)]
    #[schemars(
        description = "Seconds to wait for a code. Omitted means 30. A value above 60 is rejected."
    )]
    timeout_seconds: Option<u64>,
    #[serde(default)]
    #[schemars(
        description = "A code already seen for this mailbox. The same stored code is treated as not found."
    )]
    exclude_code: Option<String>,
}

#[derive(Clone, Deserialize, JsonSchema)]
pub(crate) struct McpCodesRequest {
    #[schemars(description = "One to fifty full mailbox addresses on this server.")]
    pub(crate) emails: Vec<String>,
    #[schemars(
        description = "none returns immediately, any returns when one mailbox has a code, all waits for every mailbox."
    )]
    pub(crate) wait_mode: String,
    #[serde(default)]
    #[schemars(description = "Seconds to wait. Omitted means 10. A value above 60 is rejected.")]
    pub(crate) timeout_seconds: Option<u64>,
    #[serde(default)]
    #[schemars(
        description = "Map of mailbox address to a code already seen. Matching codes stay hidden."
    )]
    pub(crate) exclude_codes: HashMap<String, String>,
}

#[derive(Clone, Deserialize, JsonSchema)]
struct MailListRequest {
    #[serde(default)]
    #[schemars(
        description = "Full mailbox address on this server. If omitted, next_tool is generate_email."
    )]
    email: String,
}

#[derive(Clone, Serialize, JsonSchema)]
struct MailSummary {
    id: String,
    from: String,
    to: String,
    subject: String,
    received_at: String,
    flags: Vec<String>,
}

#[derive(Clone, Serialize, JsonSchema)]
struct MailListResponse {
    email: String,
    messages: Vec<MailSummary>,
}

#[derive(Clone, Deserialize, JsonSchema)]
struct MailGetRequest {
    #[serde(default)]
    #[schemars(
        description = "Full mailbox address on this server. If omitted, next_tool is generate_email."
    )]
    email: String,
    #[serde(default)]
    #[schemars(description = "Message id from mail_list. If omitted, next_tool is mail_list.")]
    id: String,
    #[serde(default)]
    #[schemars(
        description = "Set true to include the original message. Omit it to receive only the plain text."
    )]
    raw: bool,
}

#[derive(Clone, Serialize, JsonSchema)]
struct MailGetResponse {
    id: String,
    from: String,
    to: String,
    subject: String,
    text: String,
    received_at: String,
    flags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    raw: Option<String>,
}

#[derive(Clone, Deserialize, JsonSchema)]
struct MailPartRequest {
    #[serde(default)]
    #[schemars(
        description = "Full mailbox address on this server. If omitted, next_tool is generate_email."
    )]
    email: String,
    #[serde(default)]
    #[schemars(description = "Message id from mail_list. If omitted, next_tool is mail_list.")]
    id: String,
    #[serde(default)]
    #[schemars(
        description = "MIME part path. An empty path is the plain body. A path such as 1 is that part."
    )]
    path: String,
}

#[derive(Clone, Serialize, JsonSchema)]
struct MailPartResponse {
    id: String,
    path: String,
    content_type: String,
    filename: Option<String>,
    text: String,
}

#[derive(Clone, Deserialize, JsonSchema)]
struct MailSendRequest {
    #[serde(default)]
    #[schemars(
        description = "Sender mailbox on this server. If omitted, next_tool is generate_email."
    )]
    from: String,
    #[serde(default)]
    #[schemars(description = "Recipient address. If omitted, next_tool is mail_send.")]
    to: String,
    #[serde(default)]
    #[schemars(description = "Plain subject. Carriage return and line feed are rejected.")]
    subject: String,
    #[serde(default)]
    #[schemars(description = "Plain text body.")]
    text: String,
}

#[derive(Clone, Serialize, JsonSchema)]
struct MailSendResponse {
    #[schemars(
        description = "Archive id when the recipient is on this server. Null when the recipient is outside this server."
    )]
    id: Option<String>,
    #[schemars(
        description = "sent on the first delivery, already sent when the same content was delivered before."
    )]
    message: String,
    #[schemars(
        description = "SHA-256 of from, to, subject, and text. The same digest is one message."
    )]
    digest: String,
    #[schemars(
        description = "True when this call returned the first result and did not send again."
    )]
    duplicate: bool,
    #[schemars(
        description = "True when the recipient server asked for a later retry and the message is queued."
    )]
    queued: bool,
}

#[derive(Clone, Deserialize, JsonSchema)]
struct MailFlagRequest {
    #[serde(default)]
    #[schemars(
        description = "Full mailbox address on this server. If omitted, next_tool is generate_email."
    )]
    email: String,
    #[serde(default)]
    #[schemars(description = "Message id from mail_list. If omitted, next_tool is mail_list.")]
    id: String,
    #[serde(default)]
    #[schemars(
        description = "Replacement flag set. Allowed names are \\Seen, \\Answered, \\Flagged, \\Deleted, and \\Draft."
    )]
    flags: Vec<String>,
}

#[derive(Clone, Serialize, JsonSchema)]
struct MailFlagResponse {
    id: String,
    flags: Vec<String>,
}

#[cfg(test)]
pub(crate) fn mcp_tool_definitions() -> Vec<McpToolDefinition> {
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

pub(crate) fn validate_mcp_codes_request(
    request: &McpCodesRequest,
    domain: &str,
) -> Result<(), (&'static str, &'static str)> {
    let (emails, wait_mode, timeout_seconds) =
        normalized_batch_parts(&request.emails, &request.wait_mode, request.timeout_seconds);
    let emails_ref: Vec<&str> = emails.iter().map(|email| email.as_str()).collect();
    validate_batch_request(&emails_ref, &wait_mode, timeout_seconds, domain)
}

pub(crate) fn mcp_visible_codes(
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

pub(crate) async fn mcp_auth_middleware(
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
        return Ok(mcp_unauthorized());
    }
    Ok(next.run(req).await)
}

fn mcp_unauthorized() -> Response {
    let body = mcp_step(
        "unauthorized",
        "Authorization must be a Bearer token. Send the token on the MCP connection, then retry the same tool.",
        "health",
    );
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::from("unauthorized")))
}

fn mcp_step(code: &str, message: &str, next_tool: &str) -> String {
    serde_json::json!({
        "code": code,
        "message": message,
        "next_tool": next_tool,
    })
    .to_string()
}

fn local_mailbox(email: &str, domain: &str) -> Option<String> {
    let email = email.trim().to_lowercase();
    let suffix = format!("@{}", domain.to_lowercase());
    if email.ends_with(&suffix)
        && email.len() > suffix.len()
        && !email.contains([' ', '\r', '\n', '\0'])
    {
        Some(email)
    } else {
        None
    }
}

fn mail_recipient(value: &str) -> Option<String> {
    let value = value.trim();
    let invalid = value.is_empty()
        || value.contains([' ', '\r', '\n', '\0', '<', '>'])
        || value.rsplit_once('@').is_none_or(|(local, domain)| {
            local.is_empty() || domain.is_empty() || domain.contains('@')
        });
    if invalid {
        None
    } else {
        Some(value.to_lowercase())
    }
}

fn mail_summary(meta: &archive::MessageMeta) -> MailSummary {
    MailSummary {
        id: meta.id.clone(),
        from: if meta.from.is_empty() {
            meta.mail_from.clone()
        } else {
            meta.from.clone()
        },
        to: meta.rcpt_to.join(", "),
        subject: meta.subject.clone(),
        received_at: meta.received_at.clone(),
        flags: meta.flags.clone(),
    }
}

fn plain_text(raw: &[u8]) -> String {
    mail_view::inspect(raw)
        .ok()
        .and_then(|document| document.plain)
        .unwrap_or_default()
}

fn mail_delivery(state: &ApiState) -> mailbox::Delivery {
    mailbox::Delivery {
        domain: state.config.domain.clone(),
        ttl_seconds: state.config.archive_ttl as i64,
        max_messages: state.config.archive_max_messages as isize,
        smarthost: state.config.outbound_smarthost,
        tls: state.config.outbound_tls.clone(),
        dkim_selector: state.config.dkim_selector.clone(),
        dkim_domain: state.config.dkim_domain.clone(),
        dkim_private_key: state.config.dkim_private_key.clone(),
        quota_max_bytes: state.config.quota_max_bytes,
    }
}

fn mcp_mailbox_error(err: anyhow::Error) -> String {
    let detail = err.to_string();
    if detail.contains("not in this mailbox") {
        mcp_step(
            "not_found",
            "This message is not in the mailbox. Call mail_list and choose an id.",
            "mail_list",
        )
    } else if detail.contains("part is not in this message") {
        mcp_step(
            "not_found",
            "This part is not in the message. Call mail_get, then retry mail_part.",
            "mail_get",
        )
    } else if detail.contains("already sending") {
        mcp_step(
            "already_sending",
            "This message is already being sent. Call mail_send again with the same from, to, subject, and text to receive the first result.",
            "mail_send",
        )
    } else if detail.contains("rejected:") {
        mcp_step(
            "rejected",
            "The recipient server refused the message. Change the recipient or the text, then call mail_send.",
            "mail_send",
        )
    } else if detail.contains("unsupported flag") {
        mcp_step(
            "invalid_flag",
            "flags must be \\Seen, \\Answered, \\Flagged, \\Deleted, or \\Draft.",
            "mail_flag",
        )
    } else {
        mcp_step(
            "unavailable",
            "The mailbox operation failed. Call health, then retry the same tool.",
            "health",
        )
    }
}

fn mcp_request_error(code: &str, message: &str) -> String {
    let next_tool = if code == "invalid_email" || message.contains("empty") {
        "generate_email"
    } else {
        "get_codes"
    };
    mcp_step(code, message, next_tool)
}

pub(crate) fn mcp_allowed_hosts(domain: &str) -> Vec<String> {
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
pub(crate) struct MailTools {
    pub(crate) state: Arc<ApiState>,
    pub(crate) tool_router: ToolRouter<Self>,
}

const MAIL_GUIDE: &str = "\
Simple Mail MCP

Read this resource before calling tools. Do not read repository files. Every tool error is a JSON object with code, message, and next_tool. Call the tool named by next_tool. Do not invent a different recovery.

Authentication is the Bearer token already sent on this MCP connection. Tools do not take the token.

Verification path, for a disposable mailbox and a login code:
1. generate_email
2. get_code with the returned email
3. get_email_body for the latest plain text
4. get_email_raw for the latest original message

Mailbox path, for archived mail:
1. mail_list
2. mail_get
3. mail_send

mail_part reads one MIME part. mail_flag replaces the flag set.

Example: list messages
{\"name\":\"mail_list\",\"arguments\":{\"email\":\"user@example.com\"}}
Success contains messages. Each message has id, from, to, subject, received_at, and flags. If email is missing, next_tool is generate_email. The next call is mail_get with the same email and the chosen id.

Example: read one message
{\"name\":\"mail_get\",\"arguments\":{\"email\":\"user@example.com\",\"id\":\"MESSAGE_ID\"}}
Success contains id, from, to, subject, text, received_at, and flags. text is the plain body. If id is missing, next_tool is mail_list. The next call is mail_send to reply, mail_part to read a part, or mail_flag to change flags.

Example: send plain text
{\"name\":\"mail_send\",\"arguments\":{\"from\":\"user@example.com\",\"to\":\"dest@example.com\",\"subject\":\"Hello\",\"text\":\"Plain text body\"}}
Success contains id, message, digest, and duplicate. digest is the identity of from, to, subject, and text. The same four fields are one message: a repeat returns the first result, duplicate is true, and the message is not sent again. id is present when the recipient is on this server. id is null when the recipient is outside this server and the message was submitted. If from is missing, next_tool is generate_email. If to is missing, next_tool is mail_send. If the error says the message is already being sent, call mail_send again with the same arguments. After a local send, call mail_list with the local recipient to see the copy.

Example: read a part
{\"name\":\"mail_part\",\"arguments\":{\"email\":\"user@example.com\",\"id\":\"MESSAGE_ID\",\"path\":\"\"}}
An empty path returns the plain body. A path such as 1 returns that MIME part. If the message is missing, next_tool is mail_list.

Example: set flags
{\"name\":\"mail_flag\",\"arguments\":{\"email\":\"user@example.com\",\"id\":\"MESSAGE_ID\",\"flags\":[\"\\\\Seen\"]}}
flags replaces the whole set. Allowed names are \\\\Seen, \\\\Answered, \\\\Flagged, \\\\Deleted, and \\\\Draft. The next call is mail_get to confirm.

Old tools stay available and keep their names. generate_email returns email. get_code returns email, code, received_at, and ttl_seconds. get_codes takes emails, wait_mode, timeout_seconds, and exclude_codes. get_email_body returns the latest plain body, not an archived id. get_email_raw returns the latest original message. health returns status and counters.
";

#[tool_router(router = tool_router)]
impl MailTools {
    pub(crate) fn new(state: Arc<ApiState>) -> Self {
        Self {
            state,
            tool_router: Self::tool_router(),
        }
    }

    #[tool(
        name = "generate_email",
        description = "When: you need a new disposable mailbox on this server and do not already have an address. Parameters: prefix is optional. Letters, digits, underscore, and hyphen are kept. Any other character is removed. An empty prefix becomes test. Success: an object with email set to the full address, including this server's domain. Failure: this tool does not return an error. A prefix with no usable characters still returns a test address. Next: get_code with the returned email after the verification message is sent."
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
        description = "When: you have one mailbox and want the newest verification code stored for it. Parameters: email is the full mailbox. timeout_seconds waits up to that many seconds and defaults to 30. exclude_code hides a code you already consumed. Success: email, code, received_at, and ttl_seconds for the stored code. Failure: a JSON object with code, message, and next_tool. A missing or empty email uses missing_email and next_tool generate_email. A foreign domain uses invalid_email and next_tool generate_email. No stored code uses not_found and next_tool get_code. Next: get_email_body when you need the message text, or get_code again when the code has not arrived."
    )]
    async fn get_code(
        &self,
        params: Parameters<McpCodeRequest>,
    ) -> Result<Json<CodeResponse>, String> {
        let email = params.0.email.trim().to_lowercase();
        if email.is_empty() {
            return Err(mcp_step(
                "missing_email",
                "email is required. Call generate_email, then call get_code again with the returned address.",
                "generate_email",
            ));
        }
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
            .map_err(|(code, message)| mcp_request_error(code, message))?;
        let (emails, wait_mode, timeout_seconds) =
            normalized_batch_parts(&request.emails, &request.wait_mode, request.timeout_seconds);
        let response = load_batch_codes(
            &self.state,
            emails,
            wait_mode,
            timeout_seconds,
            &request.exclude_codes,
        )
        .await
        .map_err(|message| mcp_step("unavailable", &message, "health"))?;
        let result = response.codes.get(&email).ok_or_else(|| {
            mcp_step(
                "not_found",
                "No verification code is stored yet. Retry get_code after mail arrives. If the message has no code, call get_email_body.",
                "get_code",
            )
        })?;
        Ok(Json(CodeResponse {
            email,
            code: result.code.clone(),
            received_at: result.received_at.clone(),
            ttl_seconds: result.ttl_seconds,
        }))
    }

    #[tool(
        name = "get_codes",
        description = "When: you must watch several mailboxes in one call. Parameters: emails is one to fifty full addresses. wait_mode is none, any, or all. timeout_seconds defaults to 10 and cannot exceed 60. exclude_codes maps an address to a code that should stay hidden. Success: codes for addresses that have a new code, pending for the rest, and timed_out. Failure: a JSON object with code, message, and next_tool. An empty list uses next_tool generate_email. A bad wait_mode, too many addresses, or a timeout above 60 uses next_tool get_codes. Next: get_code for one address that is still pending, or get_email_body to read the latest plain text."
    )]
    async fn get_codes(
        &self,
        params: Parameters<McpCodesRequest>,
    ) -> Result<Json<BatchCodeResponse>, String> {
        let request = params.0;
        validate_mcp_codes_request(&request, &self.state.config.domain)
            .map_err(|(code, message)| mcp_request_error(code, message))?;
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
        .map_err(|message| mcp_step("unavailable", &message, "health"))
    }

    #[tool(
        name = "get_email_body",
        description = "When: you want the latest plain-text body stored for verification, not a chosen archived message. Parameters: email is the full mailbox on this server. Success: email, body, and received_at. Failure: a JSON object with code, message, and next_tool. A foreign domain uses next_tool generate_email. No stored body uses not_found and next_tool get_email_body. Next: get_email_raw when you need the original message."
    )]
    async fn get_email_body(
        &self,
        params: Parameters<CodeQuery>,
    ) -> Result<Json<EmailBodyResponse>, String> {
        let email = params.0.email.trim().to_lowercase();
        if email.is_empty() {
            return Err(mcp_step(
                "missing_email",
                "email is required. Call generate_email, then call get_email_body with the returned address.",
                "generate_email",
            ));
        }
        let domain_suffix = format!("@{}", self.state.config.domain.to_lowercase());
        if !email.ends_with(&domain_suffix) {
            return Err(mcp_step(
                "invalid_email",
                "Email must belong to the configured domain. Call generate_email for an address on this server.",
                "generate_email",
            ));
        }
        let key = format!("simple:mail:body:{}", email);
        let mut conn = self.state.redis.clone();
        let data: HashMap<String, String> = conn
            .hgetall(&key)
            .await
            .map_err(|_| mcp_step("unavailable", "Redis query failed", "health"))?;
        if data.is_empty() {
            return Err(mcp_step(
                "not_found",
                "No latest plain-text body is stored. Retry get_email_body after a message arrives.",
                "get_email_body",
            ));
        }
        Ok(Json(EmailBodyResponse {
            email,
            body: data.get("body").cloned().unwrap_or_default(),
            received_at: data.get("received_at").cloned().unwrap_or_default(),
        }))
    }

    #[tool(
        name = "get_email_raw",
        description = "When: you want the latest original message stored for verification. Parameters: email is the full mailbox on this server. Success: email, raw, and received_at. raw is the original message text. Failure: a JSON object with code, message, and next_tool. A foreign domain uses next_tool generate_email. No stored message uses not_found and next_tool get_email_raw. Next: get_email_body when you only need the plain text."
    )]
    async fn get_email_raw(
        &self,
        params: Parameters<CodeQuery>,
    ) -> Result<Json<EmailRawResponse>, String> {
        let email = params.0.email.trim().to_lowercase();
        if email.is_empty() {
            return Err(mcp_step(
                "missing_email",
                "email is required. Call generate_email, then call get_email_raw with the returned address.",
                "generate_email",
            ));
        }
        let domain_suffix = format!("@{}", self.state.config.domain.to_lowercase());
        if !email.ends_with(&domain_suffix) {
            return Err(mcp_step(
                "invalid_email",
                "Email must belong to the configured domain. Call generate_email for an address on this server.",
                "generate_email",
            ));
        }
        let key = format!("simple:mail:raw:{}", email);
        let mut conn = self.state.redis.clone();
        let data: HashMap<String, String> = conn
            .hgetall(&key)
            .await
            .map_err(|_| mcp_step("unavailable", "Redis query failed", "health"))?;
        if data.is_empty() {
            return Err(mcp_step(
                "not_found",
                "No latest original message is stored. Retry get_email_raw after a message arrives.",
                "get_email_raw",
            ));
        }
        Ok(Json(EmailRawResponse {
            email,
            raw: data.get("raw").cloned().unwrap_or_default(),
            received_at: data.get("received_at").cloned().unwrap_or_default(),
        }))
    }

    #[tool(
        name = "mail_list",
        description = "When: you need the archived messages in one mailbox. Parameters: email is the full mailbox on this server. Success: email and messages. Each message has id, from, to, subject, received_at, and flags. The message body is not included. Failure: a JSON object with code, message, and next_tool. A missing or foreign email uses next_tool generate_email. Next: mail_get with the same email and the chosen id."
    )]
    async fn mail_list(
        &self,
        params: Parameters<MailListRequest>,
    ) -> Result<Json<MailListResponse>, String> {
        let Some(email) = local_mailbox(&params.0.email, &self.state.config.domain) else {
            return Err(mcp_step(
                "missing_email",
                "email is required and must belong to this server. Call generate_email, then retry mail_list.",
                "generate_email",
            ));
        };
        let mut conn = self.state.redis.clone();
        let messages = mailbox::list(
            &mut conn,
            &email,
            self.state.config.archive_max_messages as isize,
        )
        .await
        .map_err(mcp_mailbox_error)?;
        Ok(Json(MailListResponse {
            email,
            messages: messages.iter().map(mail_summary).collect(),
        }))
    }

    #[tool(
        name = "mail_get",
        description = "When: you have a message id and want its plain text. Parameters: email is the mailbox, id comes from mail_list, and raw defaults to false. Success: id, from, to, subject, text, received_at, and flags. raw is present only when raw is true. Failure: a missing email uses next_tool generate_email. A missing or unknown id uses next_tool mail_list. Next: mail_part for one MIME part, mail_flag to change flags, or mail_send to reply."
    )]
    async fn mail_get(
        &self,
        params: Parameters<MailGetRequest>,
    ) -> Result<Json<MailGetResponse>, String> {
        let Some(email) = local_mailbox(&params.0.email, &self.state.config.domain) else {
            return Err(mcp_step(
                "missing_email",
                "email is required and must belong to this server. Call generate_email, then retry mail_get.",
                "generate_email",
            ));
        };
        let id = params.0.id.trim();
        if id.is_empty() {
            return Err(mcp_step(
                "missing_id",
                "id is required. Call mail_list and pass an id from messages.",
                "mail_list",
            ));
        }
        let mut conn = self.state.redis.clone();
        let stored = mailbox::message(
            &mut conn,
            &email,
            id,
            self.state.config.archive_max_messages as isize,
        )
        .await
        .map_err(mcp_mailbox_error)?;
        let summary = mail_summary(&stored.meta);
        Ok(Json(MailGetResponse {
            id: summary.id,
            from: summary.from,
            to: summary.to,
            subject: summary.subject,
            text: plain_text(&stored.raw),
            received_at: summary.received_at,
            flags: summary.flags,
            raw: params
                .0
                .raw
                .then(|| String::from_utf8_lossy(&stored.raw).into_owned()),
        }))
    }

    #[tool(
        name = "mail_part",
        description = "When: you need one MIME part instead of the whole plain body. Parameters: email, id from mail_list, and path. An empty path is the plain body. Success: id, path, content_type, filename, and text. Failure: a missing email uses next_tool generate_email. A missing id uses next_tool mail_list. An unknown part uses next_tool mail_get. Next: mail_get to see the whole plain text."
    )]
    async fn mail_part(
        &self,
        params: Parameters<MailPartRequest>,
    ) -> Result<Json<MailPartResponse>, String> {
        let Some(email) = local_mailbox(&params.0.email, &self.state.config.domain) else {
            return Err(mcp_step(
                "missing_email",
                "email is required and must belong to this server. Call generate_email, then retry mail_part.",
                "generate_email",
            ));
        };
        let id = params.0.id.trim();
        if id.is_empty() {
            return Err(mcp_step(
                "missing_id",
                "id is required. Call mail_list and pass an id from messages.",
                "mail_list",
            ));
        }
        let mut conn = self.state.redis.clone();
        let part = mailbox::part(
            &mut conn,
            &email,
            id,
            &params.0.path,
            self.state.config.archive_max_messages as isize,
        )
        .await
        .map_err(mcp_mailbox_error)?;
        Ok(Json(MailPartResponse {
            id: id.to_string(),
            path: params.0.path,
            content_type: part.content_type,
            filename: part.filename,
            text: String::from_utf8_lossy(&part.bytes).into_owned(),
        }))
    }

    #[tool(
        name = "mail_send",
        description = "When: you want to send one plain text message and do not already have its digest. Parameters: from is a mailbox on this server, to is one recipient address, subject is one line, and text is the body. The identity is a digest of from, to, subject, and text. Success: id, message, digest, and duplicate. id is present when the recipient is on this server and null when the recipient is outside it and the message was submitted. duplicate is false the first time. The same from, to, subject, and text returns the first result with duplicate true and does not send again. Failure: a missing from uses next_tool generate_email. A missing or invalid to uses next_tool mail_send. A line break in subject uses next_tool mail_send. If the message is already being sent, call mail_send again with the same arguments. Next: if id is present, call mail_list with to and then mail_get with that id. If id is null, the message was submitted to the recipient server. Example arguments: {\"from\":\"user@example.com\",\"to\":\"dest@example.com\",\"subject\":\"Hello\",\"text\":\"Plain text body\"}."
    )]
    async fn mail_send(
        &self,
        params: Parameters<MailSendRequest>,
    ) -> Result<Json<MailSendResponse>, String> {
        let Some(from) = local_mailbox(&params.0.from, &self.state.config.domain) else {
            return Err(mcp_step(
                "missing_email",
                "from is required and must belong to this server. Call generate_email, then retry mail_send.",
                "generate_email",
            ));
        };
        let Some(to) = mail_recipient(&params.0.to) else {
            return Err(mcp_step(
                "missing_recipient",
                "to is required. Retry mail_send with a recipient address.",
                "mail_send",
            ));
        };
        if params.0.subject.contains(['\r', '\n', '\0']) || params.0.text.contains('\0') {
            return Err(mcp_step(
                "invalid_message",
                "subject cannot contain a line break, and text cannot contain a null. Retry mail_send.",
                "mail_send",
            ));
        }
        let raw = inbox::plain_message(&from, &to, &params.0.subject, &params.0.text);
        let mut conn = self.state.redis.clone();
        let sent = mailbox::submit_once(
            &mut conn,
            &mail_delivery(&self.state),
            &from,
            &to,
            &params.0.subject,
            &params.0.text,
            &raw,
        )
        .await
        .map_err(mcp_mailbox_error)?;
        Ok(Json(MailSendResponse {
            id: sent.id,
            message: if sent.duplicate {
                "already sent".to_string()
            } else if sent.queued {
                "queued".to_string()
            } else {
                "sent".to_string()
            },
            digest: sent.digest,
            duplicate: sent.duplicate,
            queued: sent.queued,
        }))
    }

    #[tool(
        name = "mail_flag",
        description = "When: you want to replace the flags on one archived message. Parameters: email, id from mail_list, and flags. Allowed names are \\Seen, \\Answered, \\Flagged, \\Deleted, and \\Draft. Success: id and the stored flags. Failure: a missing email uses next_tool generate_email. A missing id uses next_tool mail_list. An unknown flag uses next_tool mail_flag. Next: mail_get to confirm the flags."
    )]
    async fn mail_flag(
        &self,
        params: Parameters<MailFlagRequest>,
    ) -> Result<Json<MailFlagResponse>, String> {
        let Some(email) = local_mailbox(&params.0.email, &self.state.config.domain) else {
            return Err(mcp_step(
                "missing_email",
                "email is required and must belong to this server. Call generate_email, then retry mail_flag.",
                "generate_email",
            ));
        };
        let id = params.0.id.trim();
        if id.is_empty() {
            return Err(mcp_step(
                "missing_id",
                "id is required. Call mail_list and pass an id from messages.",
                "mail_list",
            ));
        }
        let mut conn = self.state.redis.clone();
        let flags = mailbox::set_flags(
            &mut conn,
            &email,
            id,
            self.state.config.archive_max_messages as isize,
            &params.0.flags,
        )
        .await
        .map_err(mcp_mailbox_error)?;
        Ok(Json(MailFlagResponse {
            id: id.to_string(),
            flags,
        }))
    }

    #[tool(
        name = "health",
        description = "When: a tool returned an unavailable error, or you need to see whether the receiver is up. Parameters: none. Success: status, version, smtp_sessions, emails_received, codes_extracted, and codes_missed. Failure: this tool does not return a tool error. Next: generate_email to start a mailbox."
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
        ServerInfo::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .build(),
        )
        .with_server_info(Implementation::new(
            "simple-mail-server",
            env!("CARGO_PKG_VERSION"),
        ))
        .with_instructions(
            "Read resource mail://guide before calling tools. Tool errors are JSON with code, message, and next_tool. Call next_tool. Do not read repository files.",
        )
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, ErrorData> {
        Ok(ListResourcesResult::with_all_items(vec![
            Resource::new("mail://guide", "guide")
                .with_description(
                    "Capabilities, call order, and complete examples for listing, reading, and sending mail.",
                )
                .with_mime_type("text/plain"),
        ]))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResult, ErrorData> {
        if request.uri == "mail://guide" {
            return Ok(ReadResourceResult::new(vec![ResourceContents::text(
                MAIL_GUIDE,
                "mail://guide",
            )]));
        }
        Err(ErrorData::invalid_params(
            "{\"code\":\"not_found\",\"message\":\"Read mail://guide.\",\"next_tool\":\"health\"}",
            None,
        ))
    }
}
