use anyhow::{Context, Result};
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use tokio::sync::broadcast;

#[derive(Debug, Clone)]
pub struct Arrival {
    pub email: String,
    pub folder: String,
}

use crate::mail_view::MailDocument;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecipientDsn {
    pub recipient: String,
    #[serde(default)]
    pub notify: Vec<String>,
    #[serde(default)]
    pub orcpt: Option<String>,
}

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
    #[serde(default)]
    pub envelope_id: Option<String>,
    #[serde(default)]
    pub ret: Option<String>,
    #[serde(default)]
    pub recipient_dsn: Vec<RecipientDsn>,
    #[serde(default)]
    pub require_tls: bool,
    #[serde(default)]
    pub flags: Vec<String>,
    #[serde(default)]
    pub uid: u32,
    #[serde(default)]
    pub mdn_sent: bool,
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
            envelope_id: None,
            ret: None,
            recipient_dsn: Vec::new(),
            require_tls: false,
            flags: Vec::new(),
            uid: 0,
            mdn_sent: false,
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

pub fn canonical_folder(name: &str) -> Option<String> {
    let name = name.trim();
    if name.eq_ignore_ascii_case("INBOX") {
        return Some("INBOX".to_string());
    }
    if (1..=40).contains(&name.len())
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        Some(name.to_ascii_lowercase())
    } else {
        None
    }
}

pub fn folder_key(email: &str, folder: &str) -> String {
    if folder.eq_ignore_ascii_case("INBOX") {
        box_key(email)
    } else {
        format!("{}:{folder}", box_key(email))
    }
}

pub fn folders_key(email: &str) -> String {
    format!("simple:mail:folders:{}", email.to_lowercase())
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
    let mut stored = meta.clone();
    if stored.uid == 0 {
        let next: i64 = conn
            .incr("simple:mail:uidnext", 1)
            .await
            .context("assign message uid")?;
        stored.uid = u32::try_from(next.max(0)).unwrap_or(u32::MAX);
    }
    let meta_json = serde_json::to_string(&stored).context("encode message metadata")?;
    let end = max_messages.saturating_sub(1);
    let mut pipe = redis::pipe();
    pipe.atomic();
    if ttl_seconds <= 0 {
        pipe.cmd("SET").arg(message_key(id)).arg(raw).ignore();
        pipe.cmd("SET").arg(meta_key(id)).arg(meta_json).ignore();
    } else {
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
    }
    link_into(&mut pipe, ttl_seconds, end, id, recipients, "INBOX");
    pipe.query_async::<_, ()>(conn)
        .await
        .context("store archived message")?;
    for recipient in recipients {
        publish(recipient, "INBOX");
    }
    Ok(())
}

pub async fn record_in_folder(
    conn: &mut redis::aio::MultiplexedConnection,
    ttl_seconds: i64,
    max_messages: isize,
    raw: &[u8],
    meta: &MessageMeta,
    recipients: &[String],
    folder: &str,
) -> Result<()> {
    let id = meta.id.clone();
    let folder = canonical_folder(folder).context("folder name is not usable")?;
    if folder == "INBOX" {
        return record_message(conn, ttl_seconds, max_messages, &id, raw, meta, recipients).await;
    }
    let mut stored = meta.clone();
    if stored.uid == 0 {
        let next: i64 = conn
            .incr("simple:mail:uidnext", 1)
            .await
            .context("assign message uid")?;
        stored.uid = u32::try_from(next.max(0)).unwrap_or(u32::MAX);
    }
    let meta_json = serde_json::to_string(&stored).context("encode message metadata")?;
    let end = max_messages.saturating_sub(1);
    let mut pipe = redis::pipe();
    pipe.atomic();
    if ttl_seconds <= 0 {
        pipe.cmd("SET").arg(message_key(&id)).arg(raw).ignore();
        pipe.cmd("SET").arg(meta_key(&id)).arg(meta_json).ignore();
    } else {
        pipe.cmd("SET")
            .arg(message_key(&id))
            .arg(raw)
            .arg("EX")
            .arg(ttl_seconds)
            .ignore();
        pipe.cmd("SET")
            .arg(meta_key(&id))
            .arg(meta_json)
            .arg("EX")
            .arg(ttl_seconds)
            .ignore();
    }
    link_into(&mut pipe, ttl_seconds, end, &id, recipients, &folder);
    pipe.query_async::<_, ()>(conn)
        .await
        .context("store archived message")?;
    for recipient in recipients {
        publish(recipient, &folder);
    }
    Ok(())
}

fn link_into(
    pipe: &mut redis::Pipeline,
    ttl_seconds: i64,
    end: isize,
    id: &str,
    recipients: &[String],
    folder: &str,
) {
    for recipient in recipients {
        let key = folder_key(recipient, folder);
        pipe.cmd("LPUSH").arg(&key).arg(id).ignore();
        pipe.cmd("LTRIM").arg(&key).arg(0).arg(end).ignore();
        if ttl_seconds > 0 {
            pipe.cmd("EXPIRE").arg(&key).arg(ttl_seconds).ignore();
        }
        if !folder.eq_ignore_ascii_case("INBOX") {
            pipe.cmd("SADD")
                .arg(folders_key(recipient))
                .arg(folder)
                .ignore();
        }
    }
}

pub async fn list_folder(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    folder: &str,
    max_messages: isize,
) -> Result<Vec<MessageMeta>> {
    let ids: Vec<String> = conn
        .lrange(folder_key(email, folder), 0, max_messages.saturating_sub(1))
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

pub async fn list_messages(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    max_messages: isize,
) -> Result<Vec<MessageMeta>> {
    list_folder(conn, email, "INBOX", max_messages).await
}

pub async fn folders(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
) -> Result<Vec<String>> {
    let mut names: Vec<String> = conn
        .smembers(folders_key(email))
        .await
        .context("list folders")?;
    names.retain(|name| canonical_folder(name).as_deref() != Some("INBOX"));
    names.sort();
    names.insert(0, "INBOX".to_string());
    Ok(names)
}

pub async fn folder_exists(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    folder: &str,
) -> Result<bool> {
    if folder.eq_ignore_ascii_case("INBOX") {
        return Ok(true);
    }
    let present: bool = conn
        .sismember(folders_key(email), folder)
        .await
        .context("check folder")?;
    Ok(present)
}

pub async fn create_folder(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    folder: &str,
) -> Result<()> {
    let folder = canonical_folder(folder).context("folder name is not usable")?;
    if folder == "INBOX" || folder_exists(conn, email, &folder).await? {
        anyhow::bail!("mailbox already exists");
    }
    let _: i64 = conn
        .sadd(folders_key(email), &folder)
        .await
        .context("create folder")?;
    Ok(())
}

pub async fn delete_folder(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    folder: &str,
) -> Result<()> {
    let folder = canonical_folder(folder).context("folder name is not usable")?;
    if folder == "INBOX" || !folder_exists(conn, email, &folder).await? {
        anyhow::bail!("mailbox cannot be deleted");
    }
    let _: i64 = conn
        .del(folder_key(email, &folder))
        .await
        .context("delete folder messages")?;
    let _: i64 = conn
        .srem(folders_key(email), &folder)
        .await
        .context("delete folder")?;
    Ok(())
}

pub async fn rename_folder(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    from: &str,
    to: &str,
) -> Result<()> {
    let from = canonical_folder(from).context("folder name is not usable")?;
    let to = canonical_folder(to).context("folder name is not usable")?;
    if from == "INBOX" || to == "INBOX" || !folder_exists(conn, email, &from).await? {
        anyhow::bail!("mailbox cannot be renamed");
    }
    if folder_exists(conn, email, &to).await? {
        anyhow::bail!("mailbox already exists");
    }
    let source = folder_key(email, &from);
    let exists: bool = conn.exists(&source).await.context("check folder list")?;
    if exists {
        redis::cmd("RENAME")
            .arg(&source)
            .arg(folder_key(email, &to))
            .query_async::<_, ()>(conn)
            .await
            .context("rename folder")?;
    }
    let _: i64 = conn
        .srem(folders_key(email), &from)
        .await
        .context("rename folder")?;
    let _: i64 = conn
        .sadd(folders_key(email), &to)
        .await
        .context("rename folder")?;
    Ok(())
}

pub async fn link_existing(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    folder: &str,
    id: &str,
    max_messages: isize,
) -> Result<()> {
    let folder = canonical_folder(folder).context("folder name is not usable")?;
    if !folder_exists(conn, email, &folder).await? {
        anyhow::bail!("no such mailbox");
    }
    let key = folder_key(email, &folder);
    let _: i64 = conn.lrem(&key, 0, id).await.context("copy message")?;
    let _: i64 = conn.lpush(&key, id).await.context("copy message")?;
    let _: () = conn
        .ltrim(&key, 0, max_messages.saturating_sub(1))
        .await
        .context("copy message")?;
    Ok(())
}

pub async fn unlink_from(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    folder: &str,
    id: &str,
) -> Result<()> {
    let removed: i64 = conn
        .lrem(folder_key(email, folder), 0, id)
        .await
        .context("unlink message")?;
    if removed == 0 {
        anyhow::bail!("message is not in this mailbox");
    }
    Ok(())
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

pub async fn message_held(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    id: &str,
    max_messages: isize,
) -> Result<bool> {
    if message_in_box(conn, email, id, max_messages).await? {
        return Ok(true);
    }
    let names = folders(conn, email).await?;
    for name in names {
        if name == "INBOX" {
            continue;
        }
        let ids: Vec<String> = conn
            .lrange(folder_key(email, &name), 0, max_messages.saturating_sub(1))
            .await
            .context("list mailbox")?;
        if ids.iter().any(|item| item == id) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn subscribe() -> broadcast::Receiver<Arrival> {
    arrivals().subscribe()
}

fn arrivals() -> &'static broadcast::Sender<Arrival> {
    static SENDER: OnceLock<broadcast::Sender<Arrival>> = OnceLock::new();
    SENDER.get_or_init(|| broadcast::channel(64).0)
}

fn publish(email: &str, folder: &str) {
    let _ = arrivals().send(Arrival {
        email: email.to_lowercase(),
        folder: folder.to_string(),
    });
}

pub async fn quota_fits(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    incoming: u64,
    max_bytes: u64,
    max_messages: isize,
) -> Result<bool> {
    if max_bytes == 0 {
        return Ok(true);
    }
    let messages = list_messages(conn, email, max_messages).await?;
    let used = messages.iter().map(|message| message.size).sum::<u64>();
    Ok(used.saturating_add(incoming) <= max_bytes)
}

pub async fn ensure_quota(
    conn: &mut redis::aio::MultiplexedConnection,
    recipients: &[String],
    incoming: u64,
    max_bytes: u64,
    max_messages: isize,
) -> Result<()> {
    for recipient in recipients {
        if !quota_fits(conn, recipient, incoming, max_bytes, max_messages).await? {
            anyhow::bail!("mailbox is over quota");
        }
    }
    Ok(())
}

pub async fn password_for(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
) -> Result<Option<String>> {
    let value: Option<String> = conn
        .hget("simple:mail:auth", email.trim().to_lowercase())
        .await
        .context("read mailbox password")?;
    Ok(value)
}

pub async fn set_password(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    password: &str,
) -> Result<()> {
    let email = email.trim().to_lowercase();
    if !(8..=128).contains(&password.len()) || password.chars().any(|ch| ch.is_control()) {
        anyhow::bail!("password is not usable");
    }
    conn.hset::<_, _, _, ()>("simple:mail:auth", &email, password)
        .await
        .context("store mailbox password")?;
    Ok(())
}

pub async fn load_raw(
    conn: &mut redis::aio::MultiplexedConnection,
    id: &str,
) -> Result<Option<Vec<u8>>> {
    conn.get(message_key(id)).await.context("load raw message")
}

#[cfg_attr(not(test), allow(dead_code))]
pub async fn replace_flags(
    conn: &mut redis::aio::MultiplexedConnection,
    id: &str,
    flags: &[String],
) -> Result<Vec<String>> {
    let mut meta = load_meta(conn, id)
        .await?
        .context("message is not in this mailbox")?;
    let stored = normalize_flags(flags)?;
    meta.flags = stored.clone();
    let json = serde_json::to_string(&meta).context("encode message metadata")?;
    redis::cmd("SET")
        .arg(meta_key(id))
        .arg(json)
        .arg("KEEPTTL")
        .query_async::<_, ()>(conn)
        .await
        .context("store message flags")?;
    Ok(stored)
}

pub async fn claim_mdn(conn: &mut redis::aio::MultiplexedConnection, id: &str) -> Result<bool> {
    let Some(mut meta) = load_meta(conn, id).await? else {
        return Ok(false);
    };
    if meta.mdn_sent {
        return Ok(false);
    }
    meta.mdn_sent = true;
    let json = serde_json::to_string(&meta).context("encode message metadata")?;
    redis::cmd("SET")
        .arg(meta_key(id))
        .arg(json)
        .arg("KEEPTTL")
        .query_async::<_, ()>(conn)
        .await
        .context("store disposition state")?;
    Ok(true)
}

pub async fn unlink_message(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    id: &str,
) -> Result<()> {
    let removed: i64 = conn
        .lrem(box_key(email), 0, id)
        .await
        .context("unlink message")?;
    if removed == 0 {
        anyhow::bail!("message is not in this mailbox");
    }
    Ok(())
}

pub async fn peek_uid_next(conn: &mut redis::aio::MultiplexedConnection) -> Result<u32> {
    let current: Option<i64> = conn
        .get("simple:mail:uidnext")
        .await
        .context("read next uid")?;
    let next = current.unwrap_or(0).saturating_add(1);
    Ok(u32::try_from(next.max(0)).unwrap_or(u32::MAX))
}

pub(crate) fn normalize_flags(flags: &[String]) -> Result<Vec<String>> {
    let mut stored = Vec::new();
    for flag in flags {
        let name = canonical_flag(flag)?;
        if !stored.iter().any(|item| item == &name) {
            stored.push(name);
        }
    }
    Ok(stored)
}

fn canonical_flag(flag: &str) -> Result<String> {
    match flag.trim().to_ascii_lowercase().as_str() {
        "\\seen" | "seen" => Ok("\\Seen".into()),
        "\\answered" | "answered" => Ok("\\Answered".into()),
        "\\flagged" | "flagged" => Ok("\\Flagged".into()),
        "\\deleted" | "deleted" => Ok("\\Deleted".into()),
        "\\draft" | "draft" => Ok("\\Draft".into()),
        _ => anyhow::bail!("unsupported flag"),
    }
}

pub async fn save_script(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    name: &str,
    script: &str,
    ttl_seconds: i64,
) -> Result<()> {
    let key = sieve_key(email);
    conn.hset::<_, _, _, ()>(&key, name, script)
        .await
        .context("save sieve script")?;
    conn.expire::<_, ()>(&key, ttl_seconds)
        .await
        .context("expire sieve scripts")?;
    Ok(())
}

pub async fn script_names(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
) -> Result<Vec<String>> {
    let names: Vec<String> = conn
        .hkeys(sieve_key(email))
        .await
        .context("list sieve scripts")?;
    Ok(names)
}

pub async fn delete_script(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    name: &str,
) -> Result<()> {
    let active = active_script_name(conn, email).await?;
    if active.as_deref() == Some(name) {
        anyhow::bail!("script is active");
    }
    let removed: i64 = conn
        .hdel(sieve_key(email), name)
        .await
        .context("delete sieve script")?;
    if removed == 0 {
        anyhow::bail!("script is missing");
    }
    Ok(())
}

pub async fn set_active_script(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
    name: &str,
    ttl_seconds: i64,
) -> Result<()> {
    let key = active_key(email);
    if name.is_empty() {
        conn.del::<_, ()>(&key)
            .await
            .context("clear active sieve script")?;
        return Ok(());
    }
    let stored: Option<String> = conn
        .hget(sieve_key(email), name)
        .await
        .context("read sieve script")?;
    if stored.is_none() {
        anyhow::bail!("script is missing");
    }
    conn.set::<_, _, ()>(&key, name)
        .await
        .context("set active sieve script")?;
    conn.expire::<_, ()>(&key, ttl_seconds)
        .await
        .context("expire active sieve script")?;
    Ok(())
}

pub async fn active_script_name(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
) -> Result<Option<String>> {
    let name: Option<String> = conn
        .get(active_key(email))
        .await
        .context("read active sieve script")?;
    Ok(name)
}

pub async fn active_script(
    conn: &mut redis::aio::MultiplexedConnection,
    email: &str,
) -> Result<Option<String>> {
    let Some(name) = active_script_name(conn, email).await? else {
        return Ok(None);
    };
    let script: Option<String> = conn
        .hget(sieve_key(email), &name)
        .await
        .context("read active sieve script text")?;
    Ok(script)
}

fn sieve_key(email: &str) -> String {
    format!("simple:mail:sieve:{}", email.to_lowercase())
}

fn active_key(email: &str) -> String {
    format!("simple:mail:sieve-active:{}", email.to_lowercase())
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
