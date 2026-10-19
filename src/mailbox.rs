#![cfg_attr(not(test), allow(dead_code))]

use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::sync::Arc;

use crate::archive::{self, MessageMeta};
use crate::mail_view::{self, PartBytes};
use crate::outbound::{self, Envelope, Hop};

pub struct Delivery {
    pub domain: String,
    pub ttl_seconds: i64,
    pub max_messages: isize,
    pub smarthost: Option<SocketAddr>,
    pub tls: Option<Arc<tokio_rustls::rustls::ClientConfig>>,
}

pub struct StoredMail {
    pub meta: MessageMeta,
    pub raw: Vec<u8>,
}

pub async fn list(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    max_messages: isize,
) -> Result<Vec<MessageMeta>> {
    archive::list_messages(conn, email, max_messages).await
}

pub async fn message(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    id: &str,
    max_messages: isize,
) -> Result<StoredMail> {
    owned(conn, email, id, max_messages).await?;
    let meta = archive::load_meta(conn, id)
        .await?
        .context("message is not in this mailbox")?;
    let raw = archive::load_raw(conn, id)
        .await?
        .context("message is not in this mailbox")?;
    Ok(StoredMail { meta, raw })
}

pub async fn part(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    id: &str,
    path: &str,
    max_messages: isize,
) -> Result<PartBytes> {
    let stored = message(conn, email, id, max_messages).await?;
    mail_view::read_part(&stored.raw, path)
        .map_err(|_| anyhow::anyhow!("part is not in this message"))
}

pub async fn remove(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    id: &str,
    max_messages: isize,
) -> Result<()> {
    owned(conn, email, id, max_messages).await?;
    archive::unlink_message(conn, email, id).await
}

pub async fn append(
    conn: &mut redis::aio::MultiplexedConnection,
    delivery: &Delivery,
    email: &str,
    raw: &[u8],
    flags: &[String],
) -> Result<String> {
    let email = email.trim().to_lowercase();
    if !is_local(&email, &delivery.domain) {
        anyhow::bail!("recipient is not local");
    }
    let flags = archive::normalize_flags(flags)?;
    let document = match mail_view::inspect(raw) {
        Ok(document) => document,
        Err(_) => mail_view::inspect(b"\r\n").map_err(|err| anyhow::anyhow!(err))?,
    };
    let id = uuid::Uuid::new_v4().to_string();
    let mut meta = MessageMeta::from_document(
        id.clone(),
        chrono::Utc::now().to_rfc3339(),
        raw.len() as u64,
        String::new(),
        vec![email.clone()],
        "imap".to_string(),
        &document,
    );
    meta.flags = flags;
    archive::record_message(
        conn,
        delivery.ttl_seconds,
        delivery.max_messages,
        &id,
        raw,
        &meta,
        std::slice::from_ref(&email),
    )
    .await?;
    Ok(id)
}

pub async fn set_flags(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    id: &str,
    max_messages: isize,
    flags: &[String],
) -> Result<Vec<String>> {
    owned(conn, email, id, max_messages).await?;
    archive::replace_flags(conn, id, flags).await
}

pub struct AcceptedSend {
    pub id: Option<String>,
    pub digest: String,
    pub duplicate: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct RememberedSend {
    id: Option<String>,
}

pub fn message_digest(from: &str, to: &str, subject: &str, text: &str) -> String {
    let mut material = Vec::new();
    material.extend_from_slice(from.as_bytes());
    material.push(b'\n');
    material.extend_from_slice(to.as_bytes());
    material.push(b'\n');
    material.extend_from_slice(subject.as_bytes());
    material.push(b'\n');
    material.extend_from_slice(text.as_bytes());
    outbound::sha256(&material)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub async fn submit_once(
    conn: &mut redis::aio::MultiplexedConnection,
    delivery: &Delivery,
    from: &str,
    to: &str,
    subject: &str,
    text: &str,
    raw: &[u8],
) -> Result<AcceptedSend> {
    let digest = message_digest(from, to, subject, text);
    let key = format!("simple:mail:send:{digest}");
    let claimed: Option<String> = redis::cmd("SET")
        .arg(&key)
        .arg("pending")
        .arg("NX")
        .arg("EX")
        .arg(7 * 24 * 60 * 60)
        .query_async(conn)
        .await
        .context("remember outbound mail")?;
    if claimed.is_none() {
        let existing: Option<String> = redis::cmd("GET")
            .arg(&key)
            .query_async(conn)
            .await
            .context("read remembered mail")?;
        return match existing.as_deref() {
            Some(stored) if stored != "pending" => {
                let remembered: RememberedSend =
                    serde_json::from_str(stored).context("decode remembered mail")?;
                Ok(AcceptedSend {
                    id: remembered.id,
                    digest,
                    duplicate: true,
                })
            }
            _ => anyhow::bail!("message is already sending"),
        };
    }
    let recipient = to.to_string();
    match submit(conn, delivery, from, std::slice::from_ref(&recipient), raw).await {
        Ok(id) => {
            let json = serde_json::to_string(&RememberedSend { id: id.clone() })
                .context("encode remembered mail")?;
            redis::cmd("SET")
                .arg(&key)
                .arg(json)
                .arg("EX")
                .arg(7 * 24 * 60 * 60)
                .query_async::<_, ()>(conn)
                .await
                .context("store remembered mail")?;
            Ok(AcceptedSend {
                id,
                digest,
                duplicate: false,
            })
        }
        Err(err) => {
            let _: redis::RedisResult<()> = redis::cmd("DEL").arg(&key).query_async(conn).await;
            Err(err)
        }
    }
}

pub async fn submit(
    conn: &mut redis::aio::MultiplexedConnection,
    delivery: &Delivery,
    mail_from: &str,
    recipients: &[String],
    raw: &[u8],
) -> Result<Option<String>> {
    let recipients = archive::canonical_recipients(recipients);
    if recipients.is_empty() {
        anyhow::bail!("no recipient");
    }
    let local: Vec<String> = recipients
        .iter()
        .filter(|recipient| is_local(recipient, &delivery.domain))
        .cloned()
        .collect();
    let foreign: Vec<String> = recipients
        .iter()
        .filter(|recipient| !is_local(recipient, &delivery.domain))
        .cloned()
        .collect();
    let id = if local.is_empty() {
        None
    } else {
        Some(store_local(conn, delivery, mail_from, &local, raw).await?)
    };
    if !foreign.is_empty() {
        relay(delivery, mail_from, &foreign, raw).await?;
    }
    Ok(id)
}

async fn owned(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    id: &str,
    max_messages: isize,
) -> Result<()> {
    let present = archive::message_in_box(conn, email, id, max_messages).await?;
    if present {
        Ok(())
    } else {
        anyhow::bail!("message is not in this mailbox")
    }
}

async fn store_local(
    conn: &mut redis::aio::MultiplexedConnection,
    delivery: &Delivery,
    mail_from: &str,
    recipients: &[String],
    raw: &[u8],
) -> Result<String> {
    let document = mail_view::inspect(raw).map_err(|err| anyhow::anyhow!(err))?;
    let id = uuid::Uuid::new_v4().to_string();
    let meta = MessageMeta::from_document(
        id.clone(),
        chrono::Utc::now().to_rfc3339(),
        raw.len() as u64,
        mail_from.to_string(),
        recipients.to_vec(),
        "submission".to_string(),
        &document,
    );
    archive::record_message(
        conn,
        delivery.ttl_seconds,
        delivery.max_messages,
        &id,
        raw,
        &meta,
        recipients,
    )
    .await?;
    Ok(id)
}

async fn relay(
    delivery: &Delivery,
    mail_from: &str,
    recipients: &[String],
    raw: &[u8],
) -> Result<()> {
    let domain = recipients
        .first()
        .and_then(|recipient| recipient.rsplit_once('@'))
        .map(|(_, domain)| domain.to_string())
        .context("recipient has no domain")?;
    let target = outbound::resolve_submit_host(delivery.smarthost, &domain).await?;
    outbound::submit(
        &Hop {
            addr: target.addr,
            name: target.host,
            tls: delivery.tls.clone(),
        },
        &Envelope {
            mail_from: mail_from.to_string(),
            recipients: recipients.to_vec(),
        },
        raw,
    )
    .await?;
    Ok(())
}

fn is_local(email: &str, domain: &str) -> bool {
    let email = email.trim().to_lowercase();
    let suffix = format!("@{}", domain.trim().to_lowercase());
    email.ends_with(&suffix)
        && email.len() > suffix.len()
        && !email.contains([' ', '\r', '\n', '\0'])
}
