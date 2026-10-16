use anyhow::{Context, Result};
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};

use crate::mail_view::MailDocument;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MessageMeta {
    pub id: String,
    pub received_at: String,
    pub size: u64,
    pub mail_from: String,
    pub rcpt_to: Vec<String>,
    pub peer: String,
    pub subject: String,
    pub from: String,
    pub date: String,
    pub has_attachment: bool,
    pub content_type: String,
    pub preview: String,
}

impl MessageMeta {
    pub fn from_document(
        id: String,
        received_at: String,
        size: u64,
        mail_from: String,
        rcpt_to: Vec<String>,
        peer: String,
        document: &MailDocument,
    ) -> Self {
        Self {
            id,
            received_at,
            size,
            mail_from,
            rcpt_to,
            peer,
            subject: document.subject.clone(),
            from: document.sender_line(),
            date: document.date.clone(),
            has_attachment: !document.attachments.is_empty(),
            content_type: document.content_type.clone(),
            preview: document.preview(),
        }
    }
}

pub fn message_key(id: &str) -> String {
    format!("simple:mail:msg:{id}")
}

pub fn meta_key(id: &str) -> String {
    format!("simple:mail:meta:{id}")
}

pub fn box_key(email: &str) -> String {
    format!("simple:mail:box:{}", email.to_lowercase())
}

pub fn canonical_recipients(recipients: &[String]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for recipient in recipients {
        let lowered = recipient.trim().to_lowercase();
        if lowered.is_empty() {
            continue;
        }
        if seen.insert(lowered.clone()) {
            out.push(lowered);
        }
    }
    out
}

pub async fn record_message(
    conn: &mut redis::aio::MultiplexedConnection,
    ttl_seconds: i64,
    max_messages: isize,
    id: &str,
    raw: &[u8],
    meta: &MessageMeta,
    recipients: &[String],
) -> Result<()> {
    let meta_json = serde_json::to_string(meta).context("encode message metadata")?;
    let end = max_messages.saturating_sub(1);
    let mut pipe = redis::pipe();
    pipe.atomic();
    pipe.cmd("SET")
        .arg(message_key(id))
        .arg(raw)
        .arg("EX")
        .arg(ttl_seconds)
        .ignore();
    pipe.cmd("SET")
        .arg(meta_key(id))
        .arg(meta_json)
        .arg("EX")
        .arg(ttl_seconds)
        .ignore();
    for recipient in recipients {
        let key = box_key(recipient);
        pipe.cmd("LPUSH").arg(&key).arg(id).ignore();
        pipe.cmd("LTRIM").arg(&key).arg(0).arg(end).ignore();
        pipe.cmd("EXPIRE").arg(&key).arg(ttl_seconds).ignore();
    }
    pipe.query_async::<_, ()>(conn)
        .await
        .context("store archived message")?;
    Ok(())
}

pub async fn list_messages(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    max_messages: isize,
) -> Result<Vec<MessageMeta>> {
    let ids: Vec<String> = conn
        .lrange(box_key(email), 0, max_messages.saturating_sub(1))
        .await
        .context("list mailbox")?;
    let mut messages = Vec::new();
    for id in ids {
        let meta: Option<String> = conn
            .get(meta_key(&id))
            .await
            .context("load message metadata")?;
        let Some(meta) = meta else {
            continue;
        };
        let meta: MessageMeta = serde_json::from_str(&meta).context("decode message metadata")?;
        messages.push(meta);
    }
    Ok(messages)
}

pub async fn message_in_box(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    id: &str,
    max_messages: isize,
) -> Result<bool> {
    let ids: Vec<String> = conn
        .lrange(box_key(email), 0, max_messages.saturating_sub(1))
        .await
        .context("list mailbox")?;
    Ok(ids.iter().any(|item| item == id))
}

pub async fn load_raw(
    conn: &mut redis::aio::MultiplexedConnection,
    id: &str,
) -> Result<Option<Vec<u8>>> {
    conn.get(message_key(id)).await.context("load raw message")
}

pub async fn load_meta(
    conn: &mut redis::aio::MultiplexedConnection,
    id: &str,
) -> Result<Option<MessageMeta>> {
    let meta: Option<String> = conn
        .get(meta_key(id))
        .await
        .context("load message metadata")?;
    match meta {
        Some(meta) => Ok(Some(
            serde_json::from_str(&meta).context("decode message metadata")?,
        )),
        None => Ok(None),
    }
}
