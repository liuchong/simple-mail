use anyhow::Result;
use tracing::error;

use crate::archive;
use crate::outbound::{self, Envelope, Hop};
use crate::Config;

pub async fn maybe_send(
    conn: &mut redis::aio::MultiplexedConnection,
    config: &Config,
    email: &str,
    id: &str,
    was_seen: bool,
) -> Result<()> {
    if was_seen {
        return Ok(());
    }
    let Some(meta) = archive::load_meta(conn, id).await? else {
        return Ok(());
    };
    if meta.mdn_sent || !meta.flags.iter().any(|flag| flag == "\\Seen") {
        return Ok(());
    }
    let Some(raw) = archive::load_raw(conn, id).await? else {
        return Ok(());
    };
    let Some(recipient) = notification_address(&raw) else {
        return Ok(());
    };
    let Some(hop) = route(config, &recipient).await else {
        error!("disposition notification has no route");
        return Ok(());
    };
    if !archive::claim_mdn(conn, id).await? {
        return Ok(());
    }
    let bytes = report(&config.domain, email, &recipient, &message_id(&raw));
    let envelope = Envelope {
        mail_from: email.to_string(),
        recipients: vec![recipient],
    };
    if let Err(error) = outbound::submit(&hop, &envelope, &bytes).await {
        error!(error = %error, "disposition notification was not accepted");
    }
    Ok(())
}

async fn route(config: &Config, recipient: &str) -> Option<Hop> {
    let name = recipient.rsplit_once('@')?.1.to_string();
    let addr = if let Some(addr) = config.outbound_smarthost {
        addr
    } else {
        let resolver = std::env::var("DNS_RESOLVER").ok()?.parse().ok()?;
        outbound::lookup_mx(resolver, &name, 25).await.ok()?
    };
    Some(Hop {
        addr,
        name,
        tls: None,
    })
}

fn report(domain: &str, mailbox: &str, recipient: &str, message_id: &str) -> Vec<u8> {
    let boundary = format!("mdn-{}", uuid::Uuid::new_v4().simple());
    let mut body = String::new();
    body.push_str(&format!("From: <{mailbox}>\r\n"));
    body.push_str(&format!("To: <{recipient}>\r\n"));
    body.push_str("Subject: Disposition Notification\r\n");
    body.push_str("MIME-Version: 1.0\r\n");
    body.push_str(&format!(
        "Content-Type: multipart/report; report-type=disposition-notification; boundary=\"{boundary}\"\r\n"
    ));
    body.push_str("\r\n");
    body.push_str(&format!("--{boundary}\r\n"));
    body.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    body.push_str("\r\n");
    body.push_str("The message was displayed.\r\n");
    body.push_str("\r\n");
    body.push_str(&format!("--{boundary}\r\n"));
    body.push_str("Content-Type: message/disposition-notification\r\n");
    body.push_str("\r\n");
    body.push_str(&format!("Reporting-UA: {domain}; simple-mail\r\n"));
    body.push_str(&format!("Final-Recipient: rfc822;{mailbox}\r\n"));
    if !message_id.is_empty() {
        body.push_str(&format!("Original-Message-ID: <{message_id}>\r\n"));
    }
    body.push_str("Disposition: automatic-action/MDN-sent-automatically; displayed\r\n");
    body.push_str("\r\n");
    body.push_str(&format!("--{boundary}--\r\n"));
    body.into_bytes()
}

fn notification_address(raw: &[u8]) -> Option<String> {
    header_value(raw, "Disposition-Notification-To").and_then(|value| address(&value))
}

fn message_id(raw: &[u8]) -> String {
    let Some(value) = header_value(raw, "Message-ID") else {
        return String::new();
    };
    value
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim()
        .to_string()
}

fn header_value(raw: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    let header_end = text.find("\r\n\r\n").or_else(|| text.find("\n\n"))?;
    let mut current = String::new();
    for line in text[..header_end].split('\n') {
        let line = line.trim_end_matches('\r');
        if line.starts_with(' ') || line.starts_with('\t') {
            current.push(' ');
            current.push_str(line.trim());
            continue;
        }
        if let Some(found) = take_header(&current, name) {
            return Some(found);
        }
        current = line.to_string();
    }
    take_header(&current, name)
}

fn take_header(line: &str, name: &str) -> Option<String> {
    let (field, value) = line.split_once(':')?;
    if field.eq_ignore_ascii_case(name) {
        Some(value.trim().to_string())
    } else {
        None
    }
}

fn address(value: &str) -> Option<String> {
    let inner = if let Some(start) = value.rfind('<') {
        let rest = value.get(start + 1..)?;
        let end = rest.find('>')?;
        rest.get(..end)?
    } else {
        value
    };
    let addr = inner.trim();
    if addr.contains('@')
        && !addr
            .chars()
            .any(|item| item.is_whitespace() || item == '\0')
    {
        Some(addr.to_string())
    } else {
        None
    }
}
