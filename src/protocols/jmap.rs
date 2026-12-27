use axum::{
    body::Bytes,
    extract::State,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Map, Value};
use std::sync::Arc;
use tracing::error;

use crate::mail_view;
use crate::mailbox;
use crate::ApiState;

pub(crate) fn routes() -> Router<Arc<ApiState>> {
    Router::new()
        .route("/jmap/session", get(session))
        .route("/jmap", post(invoke))
}

async fn session(State(state): State<Arc<ApiState>>, headers: HeaderMap) -> Response {
    let Ok(email) = authenticate(&state, &headers).await else {
        return unauthorized();
    };
    Json(session_body(&email)).into_response()
}

async fn invoke(State(state): State<Arc<ApiState>>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(email) = authenticate(&state, &headers).await else {
        return unauthorized();
    };
    let request: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return (StatusCode::BAD_REQUEST, Json(json!({"type": "notJSON"}))).into_response()
        }
    };
    let calls = request
        .get("methodCalls")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut responses = Vec::new();
    for call in calls {
        let Some(items) = call.as_array() else {
            continue;
        };
        let name = items.first().and_then(Value::as_str).unwrap_or("");
        let args = items.get(1).cloned().unwrap_or(Value::Null);
        let id = items.get(2).and_then(Value::as_str).unwrap_or("");
        let (method, result) = dispatch(&state, &email, name, &args).await;
        responses.push(json!([method, result, id]));
    }
    Json(json!({
        "methodResponses": responses,
        "sessionState": "0"
    }))
    .into_response()
}

async fn authenticate(state: &ApiState, headers: &HeaderMap) -> Result<String, ()> {
    let header = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let Some(encoded) = header.strip_prefix("Basic ") else {
        return Err(());
    };
    let Some(decoded) = mail_view::base64_decode(encoded.trim()) else {
        return Err(());
    };
    let Ok(text) = String::from_utf8(decoded) else {
        return Err(());
    };
    let Some((user, password)) = text.split_once(':') else {
        return Err(());
    };
    let email = user.trim().to_lowercase();
    let mut conn = state.redis.clone();
    match crate::password_accepted(
        &mut conn,
        &state.config.domain,
        state.config.mailbox_password.as_deref(),
        &email,
        password.as_bytes(),
    )
    .await
    {
        Ok(true) => Ok(email),
        _ => Err(()),
    }
}

fn unauthorized() -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"jmap\""),
    );
    (StatusCode::UNAUTHORIZED, headers).into_response()
}

fn session_body(email: &str) -> Value {
    let mut accounts = Map::new();
    accounts.insert(
        email.to_string(),
        json!({
            "name": email,
            "isPersonal": true,
            "isReadOnly": false,
            "accountCapabilities": {
                "urn:ietf:params:jmap:core": {},
                "urn:ietf:params:jmap:mail": {
                    "maxMailboxesPerEmail": 1,
                    "maxMailboxDepth": 1,
                    "maxSizeMailboxName": 64,
                    "maxSizeAttachmentsPerEmail": 0,
                    "emailQuerySortOptions": ["receivedAt"],
                    "mayCreateTopLevelMailbox": false
                }
            }
        }),
    );
    let mut primary = Map::new();
    primary.insert(
        "urn:ietf:params:jmap:core".to_string(),
        Value::String(email.to_string()),
    );
    primary.insert(
        "urn:ietf:params:jmap:mail".to_string(),
        Value::String(email.to_string()),
    );
    json!({
        "capabilities": {
            "urn:ietf:params:jmap:core": {
                "maxSizeUpload": 0,
                "maxConcurrentUpload": 0,
                "maxSizeRequest": 10_000_000,
                "maxConcurrentRequests": 1,
                "maxCallsInRequest": 16,
                "maxObjectsInGet": 100,
                "maxObjectsInSet": 100,
                "collationAlgorithms": ["i;ascii-casemap"]
            },
            "urn:ietf:params:jmap:mail": {}
        },
        "accounts": accounts,
        "primaryAccounts": primary,
        "username": email,
        "apiUrl": "/jmap",
        "downloadUrl": "/jmap",
        "uploadUrl": "/jmap",
        "eventSourceUrl": "/jmap",
        "state": "0"
    })
}

async fn dispatch(state: &ApiState, email: &str, name: &str, args: &Value) -> (String, Value) {
    if args.get("accountId").and_then(Value::as_str) != Some(email) {
        return ("error".into(), json!({"type": "accountNotFound"}));
    }
    match name {
        "Mailbox/get" => mailbox_get(state, email).await,
        "Email/query" => email_query(state, email, args).await,
        "Email/get" => email_get(state, email, args).await,
        "Email/set" => email_set(state, email, args).await,
        _ => ("error".into(), json!({"type": "unknownMethod"})),
    }
}

async fn mailbox_get(state: &ApiState, email: &str) -> (String, Value) {
    let mut conn = state.redis.clone();
    let messages = match mailbox::list(&mut conn, email, limit(state)).await {
        Ok(messages) => messages,
        Err(_) => return ("error".into(), json!({"type": "serverFail"})),
    };
    let total = messages.len();
    let unread = messages
        .iter()
        .filter(|message| !message.flags.iter().any(|flag| flag == "\\Seen"))
        .count();
    (
        "Mailbox/get".into(),
        json!({
            "accountId": email,
            "state": "0",
            "list": [{
                "id": "INBOX",
                "name": "INBOX",
                "parentId": null,
                "role": "inbox",
                "sortOrder": 0,
                "totalEmails": total,
                "unreadEmails": unread,
                "totalThreads": total,
                "unreadThreads": unread,
                "isSubscribed": true
            }],
            "notFound": []
        }),
    )
}

async fn email_query(state: &ApiState, email: &str, args: &Value) -> (String, Value) {
    let mailbox_id = args
        .pointer("/filter/inMailbox")
        .and_then(Value::as_str)
        .unwrap_or("INBOX");
    if mailbox_id != "INBOX" {
        return (
            "Email/query".into(),
            json!({
                "accountId": email,
                "queryState": "0",
                "canCalculateChanges": false,
                "position": 0,
                "ids": [],
                "total": 0
            }),
        );
    }
    let mut conn = state.redis.clone();
    let messages = match mailbox::list(&mut conn, email, limit(state)).await {
        Ok(messages) => messages,
        Err(_) => return ("error".into(), json!({"type": "serverFail"})),
    };
    let ids: Vec<&str> = messages.iter().map(|message| message.id.as_str()).collect();
    let total = ids.len();
    (
        "Email/query".into(),
        json!({
            "accountId": email,
            "queryState": "0",
            "canCalculateChanges": false,
            "position": 0,
            "ids": ids,
            "total": total
        }),
    )
}

async fn email_get(state: &ApiState, email: &str, args: &Value) -> (String, Value) {
    let mut conn = state.redis.clone();
    let ids: Vec<String> = match args.get("ids") {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => match mailbox::list(&mut conn, email, limit(state)).await {
            Ok(messages) => messages.into_iter().map(|message| message.id).collect(),
            Err(_) => return ("error".into(), json!({"type": "serverFail"})),
        },
    };
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    for id in ids {
        match mailbox::message(&mut conn, email, &id, limit(state)).await {
            Ok(stored) => list.push(email_object(&stored)),
            Err(_) => not_found.push(id),
        }
    }
    (
        "Email/get".into(),
        json!({
            "accountId": email,
            "state": "0",
            "list": list,
            "notFound": not_found
        }),
    )
}

async fn email_set(state: &ApiState, email: &str, args: &Value) -> (String, Value) {
    let mut conn = state.redis.clone();
    let mut updated = Map::new();
    let mut not_updated = Map::new();
    let mut destroyed = Vec::new();
    let mut not_destroyed = Map::new();
    if let Some(update) = args.get("update").and_then(Value::as_object) {
        for (id, patch) in update {
            let Some(keywords) = patch.get("keywords") else {
                not_updated.insert(id.clone(), json!({"type": "invalidPatch"}));
                continue;
            };
            let flags = flags_from_keywords(keywords);
            let was_seen = match mailbox::message(&mut conn, email, id, limit(state)).await {
                Ok(stored) => stored.meta.flags.iter().any(|flag| flag == "\\Seen"),
                Err(_) => false,
            };
            match mailbox::set_flags(&mut conn, email, id, limit(state), &flags).await {
                Ok(_) => {
                    if let Err(error) =
                        crate::mdn::maybe_send(&mut conn, &state.config, email, id, was_seen).await
                    {
                        error!(error = %error, "disposition notification was not sent");
                    }
                    updated.insert(id.clone(), Value::Null);
                }
                Err(_) => {
                    not_updated.insert(id.clone(), json!({"type": "notFound"}));
                }
            }
        }
    }
    if let Some(ids) = args.get("destroy").and_then(Value::as_array) {
        for id in ids.iter().filter_map(Value::as_str) {
            match mailbox::remove(&mut conn, email, id, limit(state)).await {
                Ok(()) => destroyed.push(id),
                Err(_) => {
                    not_destroyed.insert(id.to_string(), json!({"type": "notFound"}));
                }
            }
        }
    }
    (
        "Email/set".into(),
        json!({
            "accountId": email,
            "oldState": "0",
            "newState": "1",
            "updated": updated,
            "notUpdated": not_updated,
            "destroyed": destroyed,
            "notDestroyed": not_destroyed
        }),
    )
}

fn email_object(stored: &mailbox::StoredMail) -> Value {
    let plain = mail_view::inspect(&stored.raw)
        .ok()
        .and_then(|document| document.plain)
        .unwrap_or_default();
    let mut keywords = Map::new();
    for flag in &stored.meta.flags {
        if let Some(name) = keyword_name(flag) {
            keywords.insert(name.to_string(), Value::Bool(true));
        }
    }
    json!({
        "id": stored.meta.id,
        "threadId": stored.meta.id,
        "mailboxIds": {"INBOX": true},
        "keywords": keywords,
        "size": stored.meta.size,
        "receivedAt": stored.meta.received_at,
        "subject": stored.meta.subject,
        "from": [{"email": stored.meta.mail_from}],
        "preview": stored.meta.preview,
        "hasAttachment": stored.meta.has_attachment,
        "bodyValues": {
            "text": {
                "value": plain,
                "isEncodingProblem": false,
                "isTruncated": false
            }
        },
        "textBody": [{
            "partId": "text",
            "type": "text/plain"
        }]
    })
}

fn keyword_name(flag: &str) -> Option<&'static str> {
    match flag {
        "\\Seen" => Some("$seen"),
        "\\Answered" => Some("$answered"),
        "\\Flagged" => Some("$flagged"),
        "\\Deleted" => Some("$deleted"),
        "\\Draft" => Some("$draft"),
        _ => None,
    }
}

fn flags_from_keywords(keywords: &Value) -> Vec<String> {
    let Some(object) = keywords.as_object() else {
        return Vec::new();
    };
    object
        .iter()
        .filter(|(_, value)| value.as_bool() == Some(true))
        .filter_map(|(name, _)| match name.as_str() {
            "$seen" => Some("\\Seen".to_string()),
            "$answered" => Some("\\Answered".to_string()),
            "$flagged" => Some("\\Flagged".to_string()),
            "$deleted" => Some("\\Deleted".to_string()),
            "$draft" => Some("\\Draft".to_string()),
            _ => None,
        })
        .collect()
}

fn limit(state: &ApiState) -> isize {
    isize::try_from(state.config.archive_max_messages).unwrap_or(isize::MAX)
}
