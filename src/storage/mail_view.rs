use std::collections::HashMap;

use mailparse::{
    addrparse, dateparse, msgidparse, parse_mail, DispositionType, MailAddr, MailHeaderMap,
    ParsedMail,
};
use serde::Serialize;

const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HeaderField {
    pub name: String,
    pub value: String,
    pub raw_name: String,
    pub raw_value: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Mailbox {
    pub name: Option<String>,
    pub address: String,
    pub group: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Attachment {
    pub path: String,
    pub filename: Option<String>,
    pub content_type: String,
    pub disposition: String,
    pub size: u64,
    pub content_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PartNode {
    pub path: String,
    pub role: String,
    pub content_type: String,
    pub charset: String,
    pub transfer_encoding: String,
    pub disposition: String,
    pub filename: Option<String>,
    pub content_id: Option<String>,
    pub size: u64,
    pub subject: Option<String>,
    pub warning: Option<String>,
    pub text: Option<String>,
    pub html: Option<String>,
    pub headers: Vec<HeaderField>,
    pub children: Vec<PartNode>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MailDocument {
    pub content_type: String,
    pub headers: Vec<HeaderField>,
    pub subject: String,
    pub from: Vec<Mailbox>,
    pub to: Vec<Mailbox>,
    pub cc: Vec<Mailbox>,
    pub bcc: Vec<Mailbox>,
    pub reply_to: Vec<Mailbox>,
    pub date: String,
    pub date_timestamp: Option<i64>,
    pub message_id: Vec<String>,
    pub in_reply_to: Vec<String>,
    pub references: Vec<String>,
    pub plain: Option<String>,
    pub html: Option<String>,
    pub attachments: Vec<Attachment>,
    pub tree: PartNode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartBytes {
    pub content_type: String,
    pub filename: Option<String>,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Body,
    Attachment,
    Related,
    Signature,
}

struct Embedded {
    content_type: String,
    bytes: Vec<u8>,
}

#[derive(Default)]
struct Collector {
    plain: Option<String>,
    html: Option<String>,
    attachments: Vec<Attachment>,
    embedded: HashMap<String, Embedded>,
}

impl MailDocument {
    pub fn sender_line(&self) -> String {
        format_mailboxes(&self.from)
    }

    pub fn preview(&self) -> String {
        let source = if let Some(plain) = &self.plain {
            plain.clone()
        } else if let Some(html) = &self.html {
            strip_tags(html)
        } else {
            return String::new();
        };
        let collapsed = source.split_whitespace().collect::<Vec<_>>().join(" ");
        collapsed.chars().take(160).collect()
    }
}

pub fn inspect(raw: &[u8]) -> Result<MailDocument, String> {
    let parsed = parse_mail(raw).map_err(|err| err.to_string())?;
    Ok(inspect_parsed(&parsed))
}

pub fn inspect_parsed(parsed: &ParsedMail) -> MailDocument {
    let mut collector = Collector::default();
    let tree = build_node(parsed, String::new(), 0, Mode::Body, &mut collector);
    let html = collector
        .html
        .as_deref()
        .map(|value| rewrite_cid(value, &collector.embedded));
    let headers = header_fields(parsed);
    let subject = first_header(parsed, "Subject");
    let date = first_header(parsed, "Date");
    MailDocument {
        content_type: media_type(parsed),
        headers,
        subject: subject.clone(),
        from: mailboxes(&first_header(parsed, "From")),
        to: mailboxes(&first_header(parsed, "To")),
        cc: mailboxes(&first_header(parsed, "Cc")),
        bcc: mailboxes(&first_header(parsed, "Bcc")),
        reply_to: mailboxes(&first_header(parsed, "Reply-To")),
        date: date.clone(),
        date_timestamp: dateparse(&date).ok(),
        message_id: message_ids(&first_header(parsed, "Message-ID")),
        in_reply_to: message_ids(&first_header(parsed, "In-Reply-To")),
        references: message_ids(&first_header(parsed, "References")),
        plain: collector.plain,
        html,
        attachments: collector.attachments,
        tree,
    }
}

pub fn read_part(raw: &[u8], path: &str) -> Result<PartBytes, String> {
    let parsed = parse_mail(raw).map_err(|err| err.to_string())?;
    resolve(&parsed, path)
}

pub fn content_disposition(filename: Option<&str>) -> String {
    let Some(filename) = filename.map(str::trim).filter(|value| !value.is_empty()) else {
        return "attachment".to_string();
    };
    let fallback: String = filename
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | ' ') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let fallback = fallback.trim();
    let fallback = if fallback.is_empty() {
        "part.bin"
    } else {
        fallback
    };
    format!(
        "attachment; filename=\"{}\"; filename*=UTF-8''{}",
        fallback.replace('"', ""),
        percent_encode(filename)
    )
}

fn resolve(part: &ParsedMail, path: &str) -> Result<PartBytes, String> {
    if path.is_empty() {
        return part_bytes(part);
    }
    let (index, rest) = split_path(path)?;
    if is_nested_message(part) {
        if index != 0 {
            return Err("part not found".to_string());
        }
        let body = part.get_body_raw().map_err(|err| err.to_string())?;
        let inner = parse_mail(&body).map_err(|err| err.to_string())?;
        return resolve(&inner, rest);
    }
    let child = part
        .subparts
        .get(index)
        .ok_or_else(|| "part not found".to_string())?;
    resolve(child, rest)
}

fn part_bytes(part: &ParsedMail) -> Result<PartBytes, String> {
    let container = part.ctype.mimetype.starts_with("multipart/") || is_nested_message(part);
    let bytes = if container {
        part.raw_bytes.to_vec()
    } else {
        part.get_body_raw().map_err(|err| err.to_string())?
    };
    Ok(PartBytes {
        content_type: {
            let media = media_type(part);
            if media.is_empty() {
                "application/octet-stream".to_string()
            } else {
                media
            }
        },
        filename: filename_of(part),
        bytes,
    })
}

fn build_node(
    part: &ParsedMail,
    path: String,
    depth: usize,
    mode: Mode,
    collector: &mut Collector,
) -> PartNode {
    if depth > MAX_DEPTH {
        return leaf_node(
            part,
            path,
            "part",
            Some("嵌套层数超过上限".to_string()),
            None,
        );
    }
    if is_nested_message(part) {
        return nested_message(part, path, depth);
    }
    if part.ctype.mimetype.starts_with("multipart/") {
        return multipart_node(part, path, depth, collector);
    }
    leaf(part, path, mode, collector)
}

fn nested_message(part: &ParsedMail, path: String, depth: usize) -> PartNode {
    let mut node = leaf_node(part, path.clone(), "nested", None, None);
    let body = match part.get_body_raw() {
        Ok(body) => body,
        Err(err) => {
            node.warning = Some(err.to_string());
            return node;
        }
    };
    let inner = match parse_mail(&body) {
        Ok(inner) => inner,
        Err(err) => {
            node.warning = Some(err.to_string());
            return node;
        }
    };
    let mut nested = Collector::default();
    let child = build_node(
        &inner,
        join_path(&path, 0),
        depth + 1,
        Mode::Body,
        &mut nested,
    );
    node.subject = Some(first_header(&inner, "Subject"));
    node.headers = header_fields(&inner);
    node.text = nested.plain;
    node.html = nested
        .html
        .as_deref()
        .map(|value| rewrite_cid(value, &nested.embedded));
    node.children = vec![child];
    node
}

fn multipart_node(
    part: &ParsedMail,
    path: String,
    depth: usize,
    collector: &mut Collector,
) -> PartNode {
    let subtype = part
        .ctype
        .mimetype
        .split_once('/')
        .map(|(_, subtype)| subtype)
        .unwrap_or("");
    let mut node = leaf_node(part, path.clone(), "container", None, None);
    let modes = child_modes(part, subtype);
    for (index, child) in part.subparts.iter().enumerate() {
        let mode = modes.get(index).copied().unwrap_or(Mode::Attachment);
        node.children.push(build_node(
            child,
            join_path(&path, index),
            depth + 1,
            mode,
            collector,
        ));
    }
    node
}

fn child_modes(part: &ParsedMail, subtype: &str) -> Vec<Mode> {
    let len = part.subparts.len();
    match subtype {
        "alternative" => vec![Mode::Body; len],
        "related" => {
            let root = related_root(part);
            (0..len)
                .map(|index| {
                    if index == root {
                        Mode::Body
                    } else {
                        Mode::Related
                    }
                })
                .collect()
        }
        "signed" => (0..len)
            .map(|index| {
                if index == 0 {
                    Mode::Body
                } else {
                    Mode::Signature
                }
            })
            .collect(),
        _ => {
            let body = part.subparts.iter().position(|child| {
                !matches!(
                    child.get_content_disposition().disposition,
                    DispositionType::Attachment
                )
            });
            (0..len)
                .map(|index| {
                    if Some(index) == body {
                        Mode::Body
                    } else {
                        Mode::Attachment
                    }
                })
                .collect()
        }
    }
}

fn related_root(part: &ParsedMail) -> usize {
    let Some(start) = part.ctype.params.get("start") else {
        return 0;
    };
    let want = normalize_cid(start);
    part.subparts
        .iter()
        .position(|child| content_id(child).is_some_and(|cid| normalize_cid(&cid) == want))
        .unwrap_or(0)
}

fn leaf(part: &ParsedMail, path: String, mode: Mode, collector: &mut Collector) -> PartNode {
    register_cid(part, collector);
    let media = media_type(part);
    let text = text_body(part);
    let attachment_disposition = matches!(
        part.get_content_disposition().disposition,
        DispositionType::Attachment
    );
    let role = match mode {
        Mode::Body if media == "text/plain" && !attachment_disposition => "body",
        Mode::Body if media == "text/html" && !attachment_disposition => "body",
        Mode::Related if inline_related(part) => "related",
        Mode::Signature => "signature",
        _ => "attachment",
    };
    if role == "body" && media == "text/plain" {
        collector.plain = text.clone();
    }
    if role == "body" && media == "text/html" {
        collector.html = text.clone();
    }
    if role == "attachment" || role == "signature" {
        collector.attachments.push(Attachment {
            path: path.clone(),
            filename: filename_of(part),
            content_type: media.clone(),
            disposition: disposition_label(part),
            size: decoded_len(part),
            content_id: content_id(part),
        });
    }
    let mut node = leaf_node(part, path, role, None, text);
    node.content_type = media;
    node
}

fn leaf_node(
    part: &ParsedMail,
    path: String,
    role: &str,
    warning: Option<String>,
    text: Option<String>,
) -> PartNode {
    let container = role == "container" || role == "nested";
    PartNode {
        path,
        role: role.to_string(),
        content_type: media_type(part),
        charset: part.ctype.charset.clone(),
        transfer_encoding: transfer_encoding(part),
        disposition: disposition_label(part),
        filename: filename_of(part),
        content_id: content_id(part),
        size: if container {
            part.raw_bytes.len() as u64
        } else {
            decoded_len(part)
        },
        subject: None,
        warning,
        text,
        html: None,
        headers: Vec::new(),
        children: Vec::new(),
    }
}

fn register_cid(part: &ParsedMail, collector: &mut Collector) {
    let Some(cid) = content_id(part) else {
        return;
    };
    if part.ctype.mimetype.starts_with("multipart/") {
        return;
    }
    let Ok(bytes) = part.get_body_raw() else {
        return;
    };
    collector.embedded.insert(
        normalize_cid(&cid),
        Embedded {
            content_type: data_media_type(&part.ctype.mimetype),
            bytes,
        },
    );
}

fn inline_related(part: &ParsedMail) -> bool {
    content_id(part).is_some()
        && !matches!(
            part.get_content_disposition().disposition,
            DispositionType::Attachment
        )
}

fn is_nested_message(part: &ParsedMail) -> bool {
    matches!(
        part.ctype.mimetype.as_str(),
        "message/rfc822" | "message/global"
    )
}

fn text_body(part: &ParsedMail) -> Option<String> {
    if !part.ctype.mimetype.starts_with("text/") {
        return None;
    }
    part.get_body().ok()
}

fn decoded_len(part: &ParsedMail) -> u64 {
    match part.get_body_raw() {
        Ok(body) => body.len() as u64,
        Err(_) => part.raw_bytes.len() as u64,
    }
}

fn media_type(part: &ParsedMail) -> String {
    if part.ctype.mimetype.is_empty() {
        "text/plain".to_string()
    } else {
        part.ctype.mimetype.clone()
    }
}

fn transfer_encoding(part: &ParsedMail) -> String {
    part.headers
        .get_first_value("Content-Transfer-Encoding")
        .map(|value| value.split_whitespace().collect::<String>().to_lowercase())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "7bit".to_string())
}

fn disposition_label(part: &ParsedMail) -> String {
    match part.get_content_disposition().disposition {
        DispositionType::Inline => "inline".to_string(),
        DispositionType::Attachment => "attachment".to_string(),
        DispositionType::FormData => "form-data".to_string(),
        DispositionType::Extension(value) => value,
    }
}

fn filename_of(part: &ParsedMail) -> Option<String> {
    let disposition = part.get_content_disposition();
    disposition
        .params
        .get("filename")
        .filter(|value| !value.is_empty())
        .cloned()
        .or_else(|| {
            part.ctype
                .params
                .get("name")
                .filter(|value| !value.is_empty())
                .cloned()
        })
}

fn content_id(part: &ParsedMail) -> Option<String> {
    part.headers
        .get_first_value("Content-ID")
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn header_fields(part: &ParsedMail) -> Vec<HeaderField> {
    part.headers
        .iter()
        .map(|header| HeaderField {
            name: header.get_key().trim().to_string(),
            value: header.get_value(),
            raw_name: latin1(header.get_key_raw()),
            raw_value: latin1(header.get_value_raw()),
        })
        .collect()
}

fn first_header(part: &ParsedMail, name: &str) -> String {
    part.headers.get_first_value(name).unwrap_or_default()
}

fn mailboxes(value: &str) -> Vec<Mailbox> {
    let value = value.trim();
    if value.is_empty() {
        return Vec::new();
    }
    let Ok(list) = addrparse(value) else {
        return vec![Mailbox {
            name: None,
            address: value.to_string(),
            group: None,
        }];
    };
    let mut out = Vec::new();
    for item in list.iter() {
        match item {
            MailAddr::Single(single) => out.push(Mailbox {
                name: single.display_name.clone(),
                address: single.addr.clone(),
                group: None,
            }),
            MailAddr::Group(group) => {
                for single in &group.addrs {
                    out.push(Mailbox {
                        name: single.display_name.clone(),
                        address: single.addr.clone(),
                        group: Some(group.group_name.clone()),
                    });
                }
            }
        }
    }
    if out.is_empty() {
        out.push(Mailbox {
            name: None,
            address: value.to_string(),
            group: None,
        });
    }
    out
}

fn message_ids(value: &str) -> Vec<String> {
    let value = value.trim();
    if value.is_empty() {
        return Vec::new();
    }
    match msgidparse(value) {
        Ok(list) => list.iter().cloned().collect(),
        Err(_) => vec![value.to_string()],
    }
}

fn format_mailboxes(list: &[Mailbox]) -> String {
    list.iter()
        .map(
            |mailbox| match mailbox.name.as_deref().filter(|name| !name.is_empty()) {
                Some(name) => format!("{name} <{}>", mailbox.address),
                None => mailbox.address.clone(),
            },
        )
        .collect::<Vec<_>>()
        .join(", ")
}

fn strip_tags(html: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for ch in html.chars() {
        match ch {
            '<' => inside = true,
            '>' => inside = false,
            _ if !inside => out.push(ch),
            _ => {}
        }
    }
    out
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().copied().map(char::from).collect()
}

fn join_path(parent: &str, index: usize) -> String {
    if parent.is_empty() {
        index.to_string()
    } else {
        format!("{parent}.{index}")
    }
}

fn split_path(path: &str) -> Result<(usize, &str), String> {
    let (head, rest) = path.split_once('.').unwrap_or((path, ""));
    if head.is_empty() {
        return Err("part not found".to_string());
    }
    let index = head
        .parse::<usize>()
        .map_err(|_| "part not found".to_string())?;
    Ok((index, rest))
}

fn normalize_cid(value: &str) -> String {
    let trimmed = value.trim().trim_matches(|ch| ch == '<' || ch == '>');
    percent_decode(trimmed).to_lowercase()
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let Ok(value) = u8::from_str_radix(&input[index + 1..index + 3], 16) {
                out.push(value);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

fn percent_encode(input: &str) -> String {
    let mut out = String::new();
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn data_media_type(mime: &str) -> String {
    let mime = mime.trim();
    if mime.is_empty()
        || mime
            .chars()
            .any(|ch| ch.is_whitespace() || ch == '"' || ch == ';')
    {
        "application/octet-stream".to_string()
    } else {
        mime.to_string()
    }
}

fn rewrite_cid(html: &str, embedded: &HashMap<String, Embedded>) -> String {
    let bytes = html.as_bytes();
    let mut out = String::with_capacity(html.len());
    let mut index = 0;
    while index < bytes.len() {
        if let Some(at) = find_cid(bytes, index) {
            if cid_boundary(html, at) {
                let value_start = at + 4;
                let value_end = cid_value_end(html, value_start);
                let cid = &html[value_start..value_end];
                if let Some(item) = embedded.get(&normalize_cid(cid)) {
                    out.push_str(&html[index..at]);
                    out.push_str("data:");
                    out.push_str(&item.content_type);
                    out.push_str(";base64,");
                    out.push_str(&base64_encode(&item.bytes));
                    index = value_end;
                    continue;
                }
            }
            out.push_str(&html[index..at + 4]);
            index = at + 4;
            continue;
        }
        out.push_str(&html[index..]);
        break;
    }
    out
}

fn find_cid(bytes: &[u8], from: usize) -> Option<usize> {
    let needle = b"cid:";
    let mut index = from;
    while index + needle.len() <= bytes.len() {
        let matched = needle
            .iter()
            .enumerate()
            .all(|(offset, expected)| bytes[index + offset].to_ascii_lowercase() == *expected);
        if matched {
            return Some(index);
        }
        index += 1;
    }
    None
}

fn cid_boundary(html: &str, at: usize) -> bool {
    if at == 0 {
        return true;
    }
    matches!(
        html[..at].chars().next_back(),
        Some('"' | '\'' | '(' | '=' | ' ' | '\n' | '\r' | '\t' | '<')
    )
}

fn cid_value_end(html: &str, from: usize) -> usize {
    html[from..]
        .find(|ch: char| ['"', '\'', '>', ')', ' ', '\n', '\r', '\t'].contains(&ch))
        .map(|offset| from + offset)
        .unwrap_or(html.len())
}

pub(crate) fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut index = 0;
    while index + 3 <= data.len() {
        let chunk =
            ((data[index] as u32) << 16) | ((data[index + 1] as u32) << 8) | data[index + 2] as u32;
        out.push(TABLE[((chunk >> 18) & 63) as usize] as char);
        out.push(TABLE[((chunk >> 12) & 63) as usize] as char);
        out.push(TABLE[((chunk >> 6) & 63) as usize] as char);
        out.push(TABLE[(chunk & 63) as usize] as char);
        index += 3;
    }
    let rest = data.len() - index;
    if rest == 1 {
        let chunk = (data[index] as u32) << 16;
        out.push(TABLE[((chunk >> 18) & 63) as usize] as char);
        out.push(TABLE[((chunk >> 12) & 63) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rest == 2 {
        let chunk = ((data[index] as u32) << 16) | ((data[index + 1] as u32) << 8);
        out.push(TABLE[((chunk >> 18) & 63) as usize] as char);
        out.push(TABLE[((chunk >> 12) & 63) as usize] as char);
        out.push(TABLE[((chunk >> 6) & 63) as usize] as char);
        out.push('=');
    }
    out
}

pub(crate) fn base64_decode(text: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = text.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let chunk = &bytes[index..index + 4];
        index += 4;
        let pad = chunk.iter().rev().take_while(|byte| **byte == b'=').count();
        if pad > 2 || chunk[..4 - pad].contains(&b'=') {
            return None;
        }
        let mut acc = 0u32;
        for byte in &chunk[..4 - pad] {
            acc = (acc << 6) | u32::from(value(*byte)?);
        }
        acc <<= 6 * pad as u32;
        for shift in (pad..3).rev() {
            out.push((acc >> (8 * shift)) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document(raw: &str) -> MailDocument {
        inspect(raw.as_bytes()).unwrap()
    }

    #[test]
    fn decodes_encoded_word_address_and_date() {
        let raw = concat!(
            "From: =?utf-8?B?5byg5LiJ?= <zhang@example.com>\r\n",
            "To: my-group: a@example.com, b@example.com;\r\n",
            "Subject: =?iso-8859-1?Q?=A1Hola,_se=F1or!?=\r\n",
            "Date: Tue, 15 Jul 2026 10:00:00 +0000\r\n",
            "Message-ID: <one@example.com>\r\n",
            "In-Reply-To: <parent@example.com>\r\n",
            "References: <parent@example.com> <older@example.com>\r\n",
            "Content-Type: text/plain; charset=UTF-8\r\n",
            "\r\n",
            "hello\r\n",
        );
        let mail = document(raw);
        assert_eq!(mail.subject, "\u{a1}Hola, se\u{f1}or!");
        assert_eq!(mail.from[0].name.as_deref(), Some("张三"));
        assert_eq!(mail.from[0].address, "zhang@example.com");
        assert_eq!(mail.to.len(), 2);
        assert_eq!(mail.to[0].group.as_deref(), Some("my-group"));
        assert_eq!(mail.message_id, vec!["one@example.com"]);
        assert_eq!(mail.references.len(), 2);
        assert!(mail.date_timestamp.is_some());
        assert_eq!(mail.plain.as_deref(), Some("hello\r\n"));
        let subject = mail
            .headers
            .iter()
            .find(|header| header.name == "Subject")
            .unwrap();
        assert!(subject.raw_value.contains("iso-8859-1"));
        assert_eq!(subject.value, mail.subject);
    }

    #[test]
    fn separates_nested_related_alternative() {
        let raw = concat!(
            "From: noreply@example.test\r\n",
            "To: test@mail.example.test\r\n",
            "Subject: Verification-Code\r\n",
            "Content-Type: multipart/related; boundary=outer\r\n",
            "\r\n",
            "--outer\r\n",
            "Content-Type: multipart/alternative; boundary=inner\r\n",
            "\r\n",
            "--inner\r\n",
            "Content-Transfer-Encoding: quoted-printable\r\n",
            "Content-Type: text/plain; charset=UTF-8\r\n",
            "\r\n",
            "Your verification code\r\n",
            "\r\n",
            "  123456\r\n",
            "--inner\r\n",
            "Content-Type: text/html; charset=UTF-8\r\n",
            "\r\n",
            "<p>Your verification code</p><p>123456</p>\r\n",
            "--inner--\r\n",
            "--outer--\r\n",
        );
        let mail = document(raw);
        let plain = mail.plain.unwrap();
        assert!(plain.contains("Your verification code"));
        assert!(plain.contains("123456"));
        assert!(!plain.contains("<p>"));
        assert!(mail.html.unwrap().contains("<p>123456</p>"));
        assert!(mail.attachments.is_empty());
    }

    #[test]
    fn decodes_quoted_printable_utf8() {
        let raw = concat!(
            "Subject: qp\r\n",
            "Content-Type: text/plain; charset=UTF-8\r\n",
            "Content-Transfer-Encoding: quoted-printable\r\n",
            "\r\n",
            "=E4=B8=AD=E6=96=87\r\n",
        );
        let mail = document(raw);
        assert_eq!(mail.plain.as_deref(), Some("中文\r\n"));
    }

    #[test]
    fn decodes_attachment_and_keeps_it_out_of_the_body() {
        let raw = concat!(
            "Subject: files\r\n",
            "Content-Type: multipart/mixed; boundary=mix\r\n",
            "\r\n",
            "--mix\r\n",
            "Content-Type: text/plain; charset=UTF-8\r\n",
            "\r\n",
            "body text\r\n",
            "--mix\r\n",
            "Content-Type: text/plain; charset=UTF-8\r\n",
            "Content-Disposition: attachment; filename=\"notes.txt\"\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "aGVsbG8=\r\n",
            "--mix--\r\n",
        );
        let mail = document(raw);
        assert_eq!(mail.plain.as_deref(), Some("body text\r\n"));
        assert_eq!(mail.attachments.len(), 1);
        assert_eq!(mail.attachments[0].filename.as_deref(), Some("notes.txt"));
        assert_eq!(mail.attachments[0].path, "1");
        let part = read_part(raw.as_bytes(), "1").unwrap();
        assert_eq!(part.bytes, b"hello");
        assert_eq!(part.filename.as_deref(), Some("notes.txt"));
    }

    #[test]
    fn related_start_selects_root_and_rewrites_cid() {
        let raw = concat!(
            "Subject: logo\r\n",
            "Content-Type: multipart/related; boundary=rel; start=\"<b@local>\"\r\n",
            "\r\n",
            "--rel\r\n",
            "Content-Type: text/html; charset=UTF-8\r\n",
            "Content-ID: <a@local>\r\n",
            "\r\n",
            "<p>first</p>\r\n",
            "--rel\r\n",
            "Content-Type: text/html; charset=UTF-8\r\n",
            "Content-ID: <b@local>\r\n",
            "\r\n",
            "<img src=\"cid:logo@local\" alt=\"logo\">\r\n",
            "--rel\r\n",
            "Content-Type: image/png\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "Content-ID: <logo@local>\r\n",
            "Content-Disposition: inline\r\n",
            "\r\n",
            "aGVsbG8=\r\n",
            "--rel--\r\n",
        );
        let mail = document(raw);
        let html = mail.html.unwrap();
        assert!(html.contains("data:image/png;base64,aGVsbG8="));
        assert!(!html.contains("<p>first</p>"));
        let image = mail
            .tree
            .children
            .iter()
            .find(|part| part.content_id.as_deref() == Some("<logo@local>"))
            .unwrap();
        assert_eq!(image.role, "related");
        assert!(mail.attachments.is_empty());
    }

    #[test]
    fn nested_rfc822_stays_inside_its_own_message() {
        let raw = concat!(
            "Subject: outer\r\n",
            "Content-Type: multipart/mixed; boundary=mix\r\n",
            "\r\n",
            "--mix\r\n",
            "Content-Type: text/plain; charset=UTF-8\r\n",
            "\r\n",
            "outer body\r\n",
            "--mix\r\n",
            "Content-Type: message/rfc822\r\n",
            "\r\n",
            "From: inner@example.com\r\n",
            "Subject: =?utf-8?Q?Inside?=\r\n",
            "Content-Type: text/plain; charset=UTF-8\r\n",
            "\r\n",
            "inner body\r\n",
            "--mix--\r\n",
        );
        let mail = document(raw);
        assert_eq!(mail.plain.as_deref(), Some("outer body\r\n"));
        let nested = mail
            .tree
            .children
            .iter()
            .find(|part| part.role == "nested")
            .unwrap();
        assert_eq!(nested.subject.as_deref(), Some("Inside"));
        assert_eq!(nested.text.as_deref(), Some("inner body\r\n"));
        assert!(nested.headers.iter().any(|header| header.name == "From"));
    }

    #[test]
    fn signed_body_is_the_signed_part() {
        let raw = concat!(
            "Subject: signed\r\n",
            "Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; boundary=sig\r\n",
            "\r\n",
            "--sig\r\n",
            "Content-Type: text/plain; charset=UTF-8\r\n",
            "\r\n",
            "hello signed\r\n",
            "--sig\r\n",
            "Content-Type: application/pkcs7-signature\r\n",
            "Content-Disposition: attachment; filename=\"smime.p7s\"\r\n",
            "\r\n",
            "abc\r\n",
            "--sig--\r\n",
        );
        let mail = document(raw);
        assert_eq!(mail.plain.as_deref(), Some("hello signed\r\n"));
        assert_eq!(mail.attachments.len(), 1);
        assert_eq!(mail.attachments[0].filename.as_deref(), Some("smime.p7s"));
        assert_eq!(mail.tree.children[1].role, "signature");
    }

    #[test]
    fn iso8859_body_is_decoded() {
        let mut raw = Vec::new();
        raw.extend_from_slice(
            b"Subject: latin\r\nContent-Type: text/plain; charset=iso-8859-1\r\n\r\n",
        );
        raw.push(0xE9);
        let mail = inspect(&raw).unwrap();
        assert_eq!(mail.plain.as_deref(), Some("\u{e9}"));
    }

    #[test]
    fn content_disposition_encodes_unicode_filename() {
        let value = content_disposition(Some("说明.txt"));
        assert!(value.contains("filename*=UTF-8''"));
        assert!(value.contains("%E8%AF%B4%E6%98%8E.txt"));
        assert!(!value.contains('\r'));
        assert!(!value.contains('\n'));
    }
}
