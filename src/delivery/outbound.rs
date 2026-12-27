#![cfg_attr(not(test), allow(dead_code))]

use anyhow::{Context, Result};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UdpSocket};

pub struct Envelope {
    pub mail_from: String,
    pub recipients: Vec<String>,
}

pub struct Hop {
    pub addr: SocketAddr,
    pub name: String,
    pub tls: Option<Arc<tokio_rustls::rustls::ClientConfig>>,
}

pub async fn submit(hop: &Hop, envelope: &Envelope, raw: &[u8]) -> Result<String> {
    submit_checked(hop, envelope, raw, false, &[]).await
}

pub fn load_client_trust(path: &str) -> Result<Arc<tokio_rustls::rustls::ClientConfig>> {
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    let bytes = std::fs::read(path).context("failed to read outbound CA file")?;
    let certs = rustls_pemfile::certs(&mut std::io::Cursor::new(bytes))
        .collect::<std::io::Result<Vec<_>>>()
        .context("failed to parse outbound CA file")?;
    if certs.is_empty() {
        anyhow::bail!("outbound CA file has no certificates");
    }
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(certs);
    if added == 0 {
        anyhow::bail!("outbound CA file has no usable certificates");
    }
    Ok(Arc::new(
        tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

pub async fn submit_tls(hop: &Hop, envelope: &Envelope, raw: &[u8]) -> Result<String> {
    if hop.tls.is_none() {
        anyhow::bail!("redirect requires verified TLS");
    }
    submit_checked(hop, envelope, raw, true, &[]).await
}

struct Tlsa {
    usage: u8,
    selector: u8,
    matching: u8,
    data: Vec<u8>,
}

struct StsPolicy {
    mode: String,
    mx: Vec<String>,
}

pub type PolicyFetch = Arc<dyn Fn(&str) -> Result<Option<String>> + Send + Sync>;

pub struct RemotePolicy {
    pub resolver: SocketAddr,
    pub fetch: PolicyFetch,
}

pub async fn submit_secured(
    hop: &Hop,
    envelope: &Envelope,
    raw: &[u8],
    policy: &RemotePolicy,
) -> Result<String> {
    let mut require_tls = false;
    for domain in recipient_domains(envelope)? {
        let txts = lookup_txt(policy.resolver, &format!("_mta-sts.{domain}")).await?;
        if !txts.iter().any(|text| sts_id_present(text)) {
            continue;
        }
        let url = format!("https://mta-sts.{domain}/.well-known/mta-sts.txt");
        let text = match (policy.fetch)(&url) {
            Ok(Some(text)) => text,
            Ok(None) | Err(_) => continue,
        };
        let Some(sts) = parse_sts(&text) else {
            continue;
        };
        if sts.mode.eq_ignore_ascii_case("enforce") {
            if !mx_allowed(&hop.name, &sts.mx) {
                anyhow::bail!("MTA-STS policy rejected the MX");
            }
            require_tls = true;
        }
    }
    let host = hop.name.trim_end_matches('.');
    let tlsa = lookup_tlsa(policy.resolver, &format!("_25._tcp.{host}")).await?;
    submit_checked(hop, envelope, raw, require_tls, &tlsa).await
}

async fn submit_checked(
    hop: &Hop,
    envelope: &Envelope,
    raw: &[u8],
    require_tls: bool,
    tlsa: &[Tlsa],
) -> Result<String> {
    let stream = TcpStream::connect(hop.addr)
        .await
        .context("connection failed")?;
    let _ = stream.set_nodelay(true);
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let greeting = read_reply(&mut reader).await?;
    expect_reply(&greeting, '2', "greeting")?;
    writer
        .write_all(ehlo_line(envelope).as_bytes())
        .await
        .context("write EHLO")?;
    writer.flush().await?;
    let ehlo = read_reply(&mut reader).await?;
    expect_reply(&ehlo, '2', "EHLO")?;
    let starttls = ehlo.to_ascii_uppercase().contains("STARTTLS");
    if (require_tls || !tlsa.is_empty()) && !starttls {
        anyhow::bail!("policy requires TLS before mail data");
    }
    if starttls {
        let config = hop
            .tls
            .clone()
            .context("STARTTLS advertised and no client trust is configured")?;
        writer
            .write_all(b"STARTTLS\r\n")
            .await
            .context("write STARTTLS")?;
        writer.flush().await?;
        let ready = read_reply(&mut reader).await?;
        expect_reply(&ready, '2', "STARTTLS")?;
        let tcp = reader
            .into_inner()
            .reunite(writer)
            .context("reunite connection for TLS")?;
        let server_name = hop.name.clone();
        let name = tokio_rustls::rustls::pki_types::ServerName::try_from(server_name.clone())
            .map_err(|_| anyhow::anyhow!("invalid TLS server name"))?;
        let tls = tokio_rustls::TlsConnector::from(config)
            .connect(name, tcp)
            .await
            .map_err(|err| anyhow::anyhow!("TLS handshake failed for {server_name}: {err}"))?;
        if !tlsa.is_empty() {
            let matched = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .is_some_and(|cert| dane_matches(cert.as_ref(), tlsa));
            if !matched {
                anyhow::bail!("DANE TLSA did not match the peer certificate");
            }
        }
        let (reader, writer) = tokio::io::split(tls);
        let mut reader = BufReader::new(reader);
        let mut writer = writer;
        writer
            .write_all(ehlo_line(envelope).as_bytes())
            .await
            .context("write EHLO")?;
        writer.flush().await?;
        let again = read_reply(&mut reader).await?;
        expect_reply(&again, '2', "EHLO")?;
        return send_message(&mut reader, &mut writer, &again, envelope, raw).await;
    }
    send_message(&mut reader, &mut writer, &ehlo, envelope, raw).await
}

fn ehlo_line(envelope: &Envelope) -> String {
    let name = envelope
        .mail_from
        .rsplit_once('@')
        .map(|(_, domain)| domain.trim())
        .filter(|domain| domain.contains('.'))
        .unwrap_or("localhost");
    format!("EHLO {name}\r\n")
}

fn recipient_domains(envelope: &Envelope) -> Result<Vec<String>> {
    let mut domains = Vec::new();
    for recipient in &envelope.recipients {
        let Some((_, domain)) = recipient.rsplit_once('@') else {
            anyhow::bail!("recipient has no domain");
        };
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            anyhow::bail!("recipient has no domain");
        }
        if !domains.iter().any(|item: &String| item == &domain) {
            domains.push(domain);
        }
    }
    if domains.is_empty() {
        anyhow::bail!("no recipient");
    }
    Ok(domains)
}

fn sts_id_present(text: &str) -> bool {
    text.split(';')
        .any(|part| part.trim().eq_ignore_ascii_case("v=STSv1"))
}

fn parse_sts(text: &str) -> Option<StsPolicy> {
    let mut version = false;
    let mut mode = None;
    let mut mx = Vec::new();
    let mut max_age = false;
    for line in text.split(['\n', '\r']) {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (key, value) = line.split_once(':')?;
        let value = value.trim();
        if key.trim().eq_ignore_ascii_case("version") {
            version = value == "STSv1";
        } else if key.trim().eq_ignore_ascii_case("mode") {
            mode = Some(value.to_string());
        } else if key.trim().eq_ignore_ascii_case("mx") && !value.is_empty() {
            mx.push(value.to_string());
        } else if key.trim().eq_ignore_ascii_case("max_age") {
            max_age = value.parse::<u64>().ok().is_some_and(|age| age > 0);
        }
    }
    if version && max_age && !mx.is_empty() {
        mode.map(|mode| StsPolicy { mode, mx })
    } else {
        None
    }
}

fn mx_allowed(host: &str, patterns: &[String]) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    patterns.iter().any(|pattern| {
        let pattern = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(suffix) = pattern.strip_prefix("*.") {
            host.strip_suffix(suffix)
                .and_then(|rest| rest.strip_suffix('.'))
                .is_some_and(|label| !label.is_empty() && !label.contains('.'))
        } else {
            host == pattern
        }
    })
}

fn dane_matches(der: &[u8], tlsa: &[Tlsa]) -> bool {
    let digest = sha256(der);
    tlsa.iter().any(|record| {
        record.usage == 3
            && record.selector == 0
            && ((record.matching == 0 && record.data == der)
                || (record.matching == 1 && record.data.as_slice() == digest))
    })
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state = [
        0x6a09e667u32,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut words = [0u32; 64];
        for (index, item) in words.iter_mut().take(16).enumerate() {
            let start = index * 4;
            *item = u32::from_be_bytes([
                chunk[start],
                chunk[start + 1],
                chunk[start + 2],
                chunk[start + 3],
            ]);
        }
        for index in 16..64 {
            let s0 = words[index - 15].rotate_right(7)
                ^ words[index - 15].rotate_right(18)
                ^ (words[index - 15] >> 3);
            let s1 = words[index - 2].rotate_right(17)
                ^ words[index - 2].rotate_right(19)
                ^ (words[index - 2] >> 10);
            words[index] = words[index - 16]
                .wrapping_add(s0)
                .wrapping_add(words[index - 7])
                .wrapping_add(s1);
        }
        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        let mut f = state[5];
        let mut g = state[6];
        let mut h = state[7];
        for index in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choose = (e & f) ^ (!e & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(choose)
                .wrapping_add(K[index])
                .wrapping_add(words[index]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
    let mut out = [0u8; 32];
    for (index, word) in state.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

async fn lookup_txt(resolver: SocketAddr, name: &str) -> Result<Vec<String>> {
    let response = dns_query(resolver, name, 16).await?;
    let mut found = Vec::new();
    for (kind, data, _) in records(&response)? {
        if kind == 16 {
            found.push(decode_txt(&data)?);
        }
    }
    Ok(found)
}

fn decode_txt(data: &[u8]) -> Result<String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let len = *data.get(pos).context("short TXT")? as usize;
        pos += 1;
        let chunk = data.get(pos..pos + len).context("short TXT")?;
        out.extend_from_slice(chunk);
        pos += len;
    }
    String::from_utf8(out).context("TXT is not UTF-8")
}

async fn lookup_tlsa(resolver: SocketAddr, name: &str) -> Result<Vec<Tlsa>> {
    let response = dns_query(resolver, name, 52).await?;
    let mut found = Vec::new();
    for (kind, data, _) in records(&response)? {
        if kind != 52 {
            continue;
        }
        if data.len() < 3 {
            anyhow::bail!("DANE TLSA record is truncated");
        }
        found.push(Tlsa {
            usage: data[0],
            selector: data[1],
            matching: data[2],
            data: data[3..].to_vec(),
        });
    }
    Ok(found)
}

async fn send_message<R, W>(
    reader: &mut R,
    writer: &mut W,
    capabilities: &str,
    envelope: &Envelope,
    raw: &[u8],
) -> Result<String>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let upper = capabilities.to_ascii_uppercase();
    let mut mail = format!("MAIL FROM:<{}>", envelope.mail_from);
    if upper.contains("8BITMIME") {
        mail.push_str(" BODY=8BITMIME");
    }
    mail.push_str("\r\n");
    writer
        .write_all(mail.as_bytes())
        .await
        .context("write MAIL")?;
    writer.flush().await?;
    expect_reply(&read_reply(reader).await?, '2', "MAIL")?;
    for recipient in &envelope.recipients {
        let rcpt = format!("RCPT TO:<{recipient}>\r\n");
        writer
            .write_all(rcpt.as_bytes())
            .await
            .context("write RCPT")?;
        writer.flush().await?;
        expect_reply(&read_reply(reader).await?, '2', "RCPT")?;
    }
    if upper.contains("CHUNKING") {
        let command = format!("BDAT {} LAST\r\n", raw.len());
        writer
            .write_all(command.as_bytes())
            .await
            .context("write BDAT")?;
        writer.write_all(raw).await.context("write BDAT body")?;
        writer.flush().await?;
        let reply = read_reply(reader).await?;
        expect_reply(&reply, '2', "BDAT")?;
        return Ok(reply);
    }
    writer.write_all(b"DATA\r\n").await.context("write DATA")?;
    writer.flush().await?;
    expect_reply(&read_reply(reader).await?, '3', "DATA")?;
    writer
        .write_all(&stuff_dots(raw))
        .await
        .context("write message")?;
    writer.flush().await?;
    let reply = read_reply(reader).await?;
    expect_reply(&reply, '2', "message")?;
    Ok(reply)
}

fn stuff_dots(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 8);
    let mut at_line = true;
    for &byte in raw {
        if at_line && byte == b'.' {
            out.push(b'.');
        }
        out.push(byte);
        at_line = byte == b'\n';
    }
    if !raw.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

async fn read_reply<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<String> {
    let mut full = String::new();
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
            .await
            .context("reply timed out")?
            .context("read reply")?;
        if n == 0 {
            anyhow::bail!("connection closed");
        }
        let complete = line.len() < 4 || line.as_bytes()[3] != b'-';
        full.push_str(&line);
        if complete {
            return Ok(full);
        }
    }
}

fn expect_reply(reply: &str, class: char, what: &str) -> Result<()> {
    match reply.chars().next() {
        Some(code) if code == class => Ok(()),
        _ => anyhow::bail!("{what} rejected: {}", reply.trim()),
    }
}

pub fn failure_report(
    reporting_mta: &str,
    reverse_path: &str,
    recipients: &[(String, Option<String>)],
) -> Vec<u8> {
    let boundary = format!("dsn-{}", uuid::Uuid::new_v4().simple());
    let mut body = String::new();
    body.push_str(&format!("From: <mailer-daemon@{reporting_mta}>\r\n"));
    body.push_str(&format!("To: <{reverse_path}>\r\n"));
    body.push_str("Subject: Delivery Status Notification (Failure)\r\n");
    body.push_str("MIME-Version: 1.0\r\n");
    body.push_str(&format!(
        "Content-Type: multipart/report; report-type=delivery-status; boundary=\"{boundary}\"\r\n"
    ));
    body.push_str("\r\n");
    body.push_str(&format!("--{boundary}\r\n"));
    body.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    body.push_str("\r\n");
    body.push_str("Delivery to the following recipients failed.\r\n");
    body.push_str("\r\n");
    body.push_str(&format!("--{boundary}\r\n"));
    body.push_str("Content-Type: message/delivery-status\r\n");
    body.push_str("\r\n");
    body.push_str(&format!("Reporting-MTA: dns; {reporting_mta}\r\n"));
    body.push_str("\r\n");
    for (recipient, orcpt) in recipients {
        let original = orcpt
            .clone()
            .unwrap_or_else(|| format!("rfc822;{recipient}"));
        body.push_str(&format!("Original-Recipient: {original}\r\n"));
        body.push_str(&format!("Final-Recipient: rfc822;{recipient}\r\n"));
        body.push_str("Action: failed\r\n");
        body.push_str("Status: 4.3.0\r\n");
        body.push_str("\r\n");
    }
    body.push_str(&format!("--{boundary}--\r\n"));
    body.into_bytes()
}

pub fn select_hop(
    smarthost: Option<SocketAddr>,
    lookup: impl FnOnce() -> Result<SocketAddr>,
) -> Result<SocketAddr> {
    if let Some(addr) = smarthost {
        return Ok(addr);
    }
    lookup()
}

pub struct MxTarget {
    pub host: String,
    pub addr: SocketAddr,
}

pub async fn resolve_submit_host(smarthost: Option<SocketAddr>, domain: &str) -> Result<MxTarget> {
    if let Some(addr) = smarthost {
        return Ok(MxTarget {
            host: domain.to_string(),
            addr,
        });
    }
    let resolver = std::env::var("DNS_RESOLVER")
        .ok()
        .and_then(|value| value.parse().ok())
        .context("no outbound route")?;
    lookup_mx(resolver, domain, 25).await
}

pub fn is_temporary(err: &anyhow::Error) -> bool {
    let text = format!("{err:#}");
    if let Some(index) = text.find("rejected:") {
        let code = text[index + "rejected:".len()..].trim_start();
        if code.starts_with('4') {
            return true;
        }
        if code.starts_with('5') {
            return false;
        }
    }
    text.contains("connection failed")
        || text.contains("DNS timed out")
        || text.contains("timed out")
        || text.contains("connection closed")
}

pub async fn deliver_targets(
    targets: &[MxTarget],
    tls: Option<Arc<tokio_rustls::rustls::ClientConfig>>,
    envelope: &Envelope,
    raw: &[u8],
) -> Result<()> {
    if targets.is_empty() {
        anyhow::bail!("no MX record");
    }
    let mut last = None;
    for target in targets {
        let hop = Hop {
            addr: target.addr,
            name: target.host.clone(),
            tls: tls.clone(),
        };
        match submit(&hop, envelope, raw).await {
            Ok(_) => return Ok(()),
            Err(err) if is_temporary(&err) => last = Some(err),
            Err(err) => return Err(err),
        }
    }
    Err(last.context("no outbound route")?)
}

pub async fn deliver_domain(
    smarthost: Option<SocketAddr>,
    tls: Option<Arc<tokio_rustls::rustls::ClientConfig>>,
    domain: &str,
    envelope: &Envelope,
    raw: &[u8],
) -> Result<()> {
    let targets = resolve_submit_targets(smarthost, domain).await?;
    deliver_targets(&targets, tls, envelope, raw).await
}

pub async fn resolve_submit_targets(
    smarthost: Option<SocketAddr>,
    domain: &str,
) -> Result<Vec<MxTarget>> {
    if let Some(addr) = smarthost {
        return Ok(vec![MxTarget {
            host: domain.to_string(),
            addr,
        }]);
    }
    let resolver = std::env::var("DNS_RESOLVER")
        .ok()
        .and_then(|value| value.parse().ok())
        .context("no outbound route")?;
    lookup_mx_targets(resolver, domain, 25).await
}

pub async fn lookup_mx_targets(
    resolver: SocketAddr,
    domain: &str,
    port: u16,
) -> Result<Vec<MxTarget>> {
    let mx = dns_query(resolver, domain, 15).await?;
    let mut hosts = parse_mx(&mx)?;
    hosts.sort_by_key(|item| item.0);
    let mut targets = Vec::new();
    for (_, host) in hosts {
        let host = host.trim_end_matches('.').to_string();
        if host.is_empty() {
            continue;
        }
        let address = dns_query(resolver, &host, 1).await?;
        for ip in parse_a(&address)? {
            targets.push(MxTarget {
                host: host.clone(),
                addr: SocketAddr::new(ip, port),
            });
        }
    }
    if targets.is_empty() {
        anyhow::bail!("no MX record");
    }
    Ok(targets)
}

pub async fn lookup_mx(resolver: SocketAddr, domain: &str, port: u16) -> Result<MxTarget> {
    let mut targets = lookup_mx_targets(resolver, domain, port).await?;
    Ok(targets.remove(0))
}

async fn dns_query(resolver: SocketAddr, domain: &str, qtype: u16) -> Result<Vec<u8>> {
    let socket = UdpSocket::bind("0.0.0.0:0").await.context("bind DNS")?;
    let query = encode_query(domain, qtype)?;
    socket
        .send_to(&query, resolver)
        .await
        .context("send DNS query")?;
    let mut buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
        .await
        .context("DNS timed out")?
        .context("receive DNS reply")?;
    if n < 12 || buf[0] != query[0] || buf[1] != query[1] {
        anyhow::bail!("DNS reply does not match the query");
    }
    buf.truncate(n);
    Ok(buf)
}

fn encode_query(domain: &str, qtype: u16) -> Result<Vec<u8>> {
    let mut out = vec![
        0x4D, 0x31, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    write_name(&mut out, domain)?;
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    Ok(out)
}

fn write_name(out: &mut Vec<u8>, domain: &str) -> Result<()> {
    let name = domain.trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        anyhow::bail!("invalid DNS name");
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            anyhow::bail!("invalid DNS label");
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

fn parse_mx(response: &[u8]) -> Result<Vec<(u16, String)>> {
    let mut found = Vec::new();
    for (kind, data, at) in records(response)? {
        if kind == 15 {
            let mut pos = at;
            let pref = read_u16(response, &mut pos)?;
            let host = read_name(response, &mut pos, 0)?;
            let _ = data;
            found.push((pref, host));
        }
    }
    Ok(found)
}

fn parse_a(response: &[u8]) -> Result<Vec<IpAddr>> {
    let mut found = Vec::new();
    for (kind, data, _) in records(response)? {
        if kind == 1 && data.len() == 4 {
            found.push(IpAddr::V4(Ipv4Addr::new(
                data[0], data[1], data[2], data[3],
            )));
        }
    }
    Ok(found)
}

fn records(response: &[u8]) -> Result<Vec<(u16, Vec<u8>, usize)>> {
    if response.len() < 12 {
        anyhow::bail!("short DNS reply");
    }
    let flags = u16::from_be_bytes([response[2], response[3]]);
    if flags & 0x000F != 0 {
        anyhow::bail!("DNS lookup failed");
    }
    let questions = u16::from_be_bytes([response[4], response[5]]) as usize;
    let answers = u16::from_be_bytes([response[6], response[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..questions {
        let _ = read_name(response, &mut pos, 0)?;
        pos = pos.checked_add(4).context("short DNS question")?;
    }
    let mut out = Vec::new();
    for _ in 0..answers {
        let _ = read_name(response, &mut pos, 0)?;
        let kind = read_u16(response, &mut pos)?;
        let _class = read_u16(response, &mut pos)?;
        pos = pos.checked_add(4).context("short DNS record")?;
        let length = read_u16(response, &mut pos)? as usize;
        let start = pos;
        let end = pos.checked_add(length).context("short DNS rdata")?;
        let data = response
            .get(start..end)
            .context("short DNS rdata")?
            .to_vec();
        out.push((kind, data, start));
        pos = end;
    }
    Ok(out)
}

fn read_u16(data: &[u8], pos: &mut usize) -> Result<u16> {
    let bytes = data.get(*pos..*pos + 2).context("short DNS field")?;
    *pos += 2;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_name(data: &[u8], pos: &mut usize, depth: usize) -> Result<String> {
    if depth > 10 {
        anyhow::bail!("DNS name is too deep");
    }
    let mut labels = Vec::new();
    loop {
        let len = *data.get(*pos).context("short DNS name")? as usize;
        if len == 0 {
            *pos += 1;
            break;
        }
        if len & 0xC0 == 0xC0 {
            let second = *data.get(*pos + 1).context("short DNS pointer")?;
            let pointer = ((len & 0x3F) << 8) | second as usize;
            *pos += 2;
            let mut at = pointer;
            let rest = read_name(data, &mut at, depth + 1)?;
            if !rest.is_empty() {
                labels.push(rest);
            }
            break;
        }
        if len & 0xC0 != 0 || len > 63 {
            anyhow::bail!("invalid DNS label");
        }
        *pos += 1;
        let label = data.get(*pos..*pos + len).context("short DNS label")?;
        *pos += len;
        labels.push(String::from_utf8(label.to_vec()).context("DNS label is not UTF-8")?);
    }
    Ok(labels.join("."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, UdpSocket};

    fn envelope() -> Envelope {
        Envelope {
            mail_from: "sender@example.com".into(),
            recipients: vec!["user@box.test".into()],
        }
    }

    fn message() -> Vec<u8> {
        b"Subject: out\r\n\r\nhello\r\n.kept\r\n".to_vec()
    }

    async fn read_line(reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
        let mut line = String::new();
        let n = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::io::AsyncBufReadExt::read_line(reader, &mut line),
        )
        .await
        .expect("mock timed out")
        .unwrap();
        assert!(n > 0, "mock connection closed");
        line
    }

    async fn read_unstuffed(reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> Vec<u8> {
        let mut raw = Vec::new();
        loop {
            let mut line = Vec::new();
            loop {
                let mut byte = [0u8; 1];
                let n = tokio::time::timeout(Duration::from_secs(2), reader.read(&mut byte))
                    .await
                    .expect("data timed out")
                    .unwrap();
                assert!(n == 1);
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            if line == b".\r\n" {
                break;
            }
            if line.starts_with(b"..") {
                raw.extend_from_slice(&line[1..]);
            } else {
                raw.extend_from_slice(&line);
            }
        }
        raw
    }

    #[tokio::test]
    async fn submit_sends_the_original_bytes_to_a_local_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let slot = received.clone();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut reader = BufReader::new(reader);
            writer.write_all(b"220 mock ESMTP\r\n").await.unwrap();
            let _ = read_line(&mut reader).await;
            writer
                .write_all(b"250-mock\r\n250-8BITMIME\r\n250 OK\r\n")
                .await
                .unwrap();
            let mail = read_line(&mut reader).await;
            assert!(
                mail.to_ascii_uppercase().contains("BODY=8BITMIME"),
                "{mail}"
            );
            writer.write_all(b"250 2.1.0 OK\r\n").await.unwrap();
            let _ = read_line(&mut reader).await;
            writer.write_all(b"250 2.1.5 OK\r\n").await.unwrap();
            let data = read_line(&mut reader).await;
            assert!(data.to_ascii_uppercase().starts_with("DATA"), "{data}");
            writer
                .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await
                .unwrap();
            let body = read_unstuffed(&mut reader).await;
            *slot.lock().unwrap() = body;
            writer.write_all(b"250 2.0.0 OK\r\n").await.unwrap();
        });

        let reply = submit(
            &Hop {
                addr,
                name: "localhost".into(),
                tls: None,
            },
            &envelope(),
            &message(),
        )
        .await
        .unwrap();
        assert!(reply.starts_with("250"), "{reply}");
        assert_eq!(received.lock().unwrap().as_slice(), message());
    }

    #[tokio::test]
    async fn submit_uses_bdat_when_chunking_is_advertised() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let slot = received.clone();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut reader = BufReader::new(reader);
            writer.write_all(b"220 mock ESMTP\r\n").await.unwrap();
            let _ = read_line(&mut reader).await;
            writer
                .write_all(b"250-mock\r\n250-CHUNKING\r\n250 OK\r\n")
                .await
                .unwrap();
            let _ = read_line(&mut reader).await;
            writer.write_all(b"250 2.1.0 OK\r\n").await.unwrap();
            let _ = read_line(&mut reader).await;
            writer.write_all(b"250 2.1.5 OK\r\n").await.unwrap();
            let bdat = read_line(&mut reader).await;
            assert!(bdat.to_ascii_uppercase().starts_with("BDAT "), "{bdat}");
            assert!(bdat.to_ascii_uppercase().contains("LAST"), "{bdat}");
            let size: usize = bdat.split_whitespace().nth(1).unwrap().parse().unwrap();
            let mut body = vec![0u8; size];
            tokio::time::timeout(Duration::from_secs(2), reader.read_exact(&mut body))
                .await
                .expect("bdat body timed out")
                .unwrap();
            *slot.lock().unwrap() = body;
            writer.write_all(b"250 2.0.0 OK\r\n").await.unwrap();
        });
        let reply = submit(
            &Hop {
                addr,
                name: "localhost".into(),
                tls: None,
            },
            &envelope(),
            &message(),
        )
        .await
        .unwrap();
        assert!(reply.starts_with("250"), "{reply}");
        assert_eq!(received.lock().unwrap().as_slice(), message());
    }

    #[tokio::test]
    async fn submit_does_not_send_mail_before_starttls() {
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let cert_der = cert.der().clone();
        let key_der =
            tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let server = tokio_rustls::rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client = tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let plaintext = Arc::new(Mutex::new(Vec::new()));
        let seen = plaintext.clone();
        let received = Arc::new(Mutex::new(Vec::new()));
        let slot = received.clone();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut reader = BufReader::new(reader);
            writer.write_all(b"220 mock ESMTP\r\n").await.unwrap();
            loop {
                let line = read_line(&mut reader).await;
                seen.lock().unwrap().push(line.clone());
                if line.to_ascii_uppercase().starts_with("EHLO") {
                    writer
                        .write_all(b"250-mock\r\n250-STARTTLS\r\n250 OK\r\n")
                        .await
                        .unwrap();
                    continue;
                }
                if line.to_ascii_uppercase().starts_with("STARTTLS") {
                    writer
                        .write_all(b"220 2.0.0 Ready to start TLS\r\n")
                        .await
                        .unwrap();
                    break;
                }
                writer
                    .write_all(b"530 5.7.0 Must issue STARTTLS first\r\n")
                    .await
                    .unwrap();
            }
            let tcp = reader.into_inner().reunite(writer).unwrap();
            let tls = tokio_rustls::TlsAcceptor::from(Arc::new(server))
                .accept(tcp)
                .await
                .unwrap();
            let (reader, mut writer) = tokio::io::split(tls);
            let mut reader = BufReader::new(reader);
            let hello = read_tls_line(&mut reader).await;
            assert!(hello.to_ascii_uppercase().starts_with("EHLO"), "{hello}");
            writer.write_all(b"250-mock\r\n250 OK\r\n").await.unwrap();
            let _ = read_tls_line(&mut reader).await;
            writer.write_all(b"250 2.1.0 OK\r\n").await.unwrap();
            let _ = read_tls_line(&mut reader).await;
            writer.write_all(b"250 2.1.5 OK\r\n").await.unwrap();
            let _ = read_tls_line(&mut reader).await;
            writer
                .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await
                .unwrap();
            let body = read_tls_data(&mut reader).await;
            *slot.lock().unwrap() = body;
            writer.write_all(b"250 2.0.0 OK\r\n").await.unwrap();
        });

        let reply = submit(
            &Hop {
                addr,
                name: "localhost".into(),
                tls: Some(Arc::new(client)),
            },
            &envelope(),
            &message(),
        )
        .await
        .unwrap();
        assert!(reply.starts_with("250"), "{reply}");
        let clear = plaintext.lock().unwrap().join("");
        assert!(!clear.to_ascii_uppercase().contains("MAIL FROM"), "{clear}");
        assert!(!clear.contains("hello"), "{clear}");
        assert_eq!(received.lock().unwrap().as_slice(), message());
    }

    #[tokio::test]
    async fn submit_uses_a_pem_trust_file_for_starttls() {
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let path =
            std::env::temp_dir().join(format!("simple-mail-ca-{}.pem", uuid::Uuid::new_v4()));
        std::fs::write(&path, cert.pem()).unwrap();
        let trust = load_client_trust(path.to_str().unwrap()).unwrap();
        let _ = std::fs::remove_file(&path);
        let key_der =
            tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let server = tokio_rustls::rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key_der)
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let slot = received.clone();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut reader = BufReader::new(reader);
            writer.write_all(b"220 mock ESMTP\r\n").await.unwrap();
            let _ = read_line(&mut reader).await;
            writer
                .write_all(b"250-mock\r\n250-STARTTLS\r\n250 OK\r\n")
                .await
                .unwrap();
            let start = read_line(&mut reader).await;
            assert!(
                start.to_ascii_uppercase().starts_with("STARTTLS"),
                "{start}"
            );
            writer
                .write_all(b"220 2.0.0 Ready to start TLS\r\n")
                .await
                .unwrap();
            let tcp = reader.into_inner().reunite(writer).unwrap();
            let tls = tokio_rustls::TlsAcceptor::from(Arc::new(server))
                .accept(tcp)
                .await
                .unwrap();
            let (reader, mut writer) = tokio::io::split(tls);
            let mut reader = BufReader::new(reader);
            let _ = read_tls_line(&mut reader).await;
            writer.write_all(b"250-mock\r\n250 OK\r\n").await.unwrap();
            let _ = read_tls_line(&mut reader).await;
            writer.write_all(b"250 2.1.0 OK\r\n").await.unwrap();
            let _ = read_tls_line(&mut reader).await;
            writer.write_all(b"250 2.1.5 OK\r\n").await.unwrap();
            let _ = read_tls_line(&mut reader).await;
            writer
                .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await
                .unwrap();
            let body = read_tls_data(&mut reader).await;
            *slot.lock().unwrap() = body;
            writer.write_all(b"250 2.0.0 OK\r\n").await.unwrap();
        });
        let reply = submit(
            &Hop {
                addr,
                name: "localhost".into(),
                tls: Some(trust),
            },
            &envelope(),
            &message(),
        )
        .await
        .unwrap();
        assert!(reply.starts_with("250"), "{reply}");
        assert_eq!(received.lock().unwrap().as_slice(), message());
    }

    async fn read_tls_line<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> String {
        let mut line = String::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            tokio::io::AsyncBufReadExt::read_line(reader, &mut line),
        )
        .await
        .expect("tls line timed out")
        .unwrap();
        line
    }

    async fn read_tls_data<R: tokio::io::AsyncRead + Unpin>(reader: &mut R) -> Vec<u8> {
        let mut raw = Vec::new();
        loop {
            let mut line = Vec::new();
            loop {
                let mut byte = [0u8; 1];
                let n = tokio::time::timeout(Duration::from_secs(2), reader.read(&mut byte))
                    .await
                    .expect("tls data timed out")
                    .unwrap();
                assert!(n == 1);
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            if line == b".\r\n" {
                break;
            }
            if line.starts_with(b"..") {
                raw.extend_from_slice(&line[1..]);
            } else {
                raw.extend_from_slice(&line);
            }
        }
        raw
    }

    #[tokio::test]
    async fn submit_returns_an_error_when_the_connection_fails() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let result = submit(
            &Hop {
                addr,
                name: "localhost".into(),
                tls: None,
            },
            &envelope(),
            &message(),
        )
        .await;
        let err = result.expect_err("a closed port must not be reported as delivered");
        let text = err.to_string();
        assert!(
            text.contains("Connection refused") || text.contains("connection"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn select_hop_skips_mx_when_a_smarthost_is_set() {
        let smarthost = "127.0.0.1:2525".parse().unwrap();
        let chosen =
            select_hop(Some(smarthost), || anyhow::bail!("mx lookup must not run")).unwrap();
        assert_eq!(chosen, smarthost);
        let looked_up = select_hop(None, || Ok("127.0.0.1:25".parse().unwrap())).unwrap();
        assert_eq!(looked_up, "127.0.0.1:25".parse().unwrap());
    }

    #[tokio::test]
    async fn lookup_mx_reads_a_local_dns_stub() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                let reply = dns_answer(&buf[..n]);
                socket.send_to(&reply, peer).await.unwrap();
            }
        });
        let found = lookup_mx(resolver, "example.com", 2525).await.unwrap();
        assert_eq!(found.host, "mx.test");
        assert_eq!(found.addr, "127.0.0.1:2525".parse().unwrap());
    }

    #[tokio::test]
    async fn deliver_targets_skips_a_closed_host_and_stops_on_rejection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap();
        let received = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = received.clone();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
            let (reader, mut writer) = stream.into_split();
            let mut reader = BufReader::new(reader);
            writer.write_all(b"220 ready\r\n").await.unwrap();
            let _ = read_reply_line(&mut reader).await;
            writer.write_all(b"250 EHLO\r\n").await.unwrap();
            let _ = read_reply_line(&mut reader).await;
            writer.write_all(b"250 MAIL\r\n").await.unwrap();
            let _ = read_reply_line(&mut reader).await;
            writer.write_all(b"250 RCPT\r\n").await.unwrap();
            let _ = read_reply_line(&mut reader).await;
            writer.write_all(b"354 Go\r\n").await.unwrap();
            loop {
                let line = read_reply_line(&mut reader).await;
                if line.trim() == "." || line.is_empty() {
                    break;
                }
            }
            writer.write_all(b"250 queued\r\n").await.unwrap();
        });
        let envelope = Envelope {
            mail_from: "a@example.com".into(),
            recipients: vec!["b@example.net".into()],
        };
        let raw = b"Subject: Hi\r\n\r\nHello\r\n";
        deliver_targets(
            &[
                MxTarget {
                    host: "closed.test".into(),
                    addr: "127.0.0.1:1".parse().unwrap(),
                },
                MxTarget {
                    host: "open.test".into(),
                    addr: open,
                },
            ],
            None,
            &envelope,
            raw,
        )
        .await
        .unwrap();
        assert!(received.load(std::sync::atomic::Ordering::SeqCst));

        let rejector = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rejected = rejector.local_addr().unwrap();
        let second = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let spared_addr = second.local_addr().unwrap();
        let spared = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let spared_flag = spared.clone();
        tokio::spawn(async move {
            let (stream, _) = rejector.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut reader = BufReader::new(reader);
            writer.write_all(b"220 ready\r\n").await.unwrap();
            let _ = read_reply_line(&mut reader).await;
            writer.write_all(b"250 EHLO\r\n").await.unwrap();
            let _ = read_reply_line(&mut reader).await;
            writer.write_all(b"250 MAIL\r\n").await.unwrap();
            let _ = read_reply_line(&mut reader).await;
            writer
                .write_all(b"550 5.1.1 no such user\r\n")
                .await
                .unwrap();
        });
        tokio::spawn(async move {
            if second.accept().await.is_ok() {
                spared_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });
        let err = deliver_targets(
            &[
                MxTarget {
                    host: "reject.test".into(),
                    addr: rejected,
                },
                MxTarget {
                    host: "spare.test".into(),
                    addr: spared_addr,
                },
            ],
            None,
            &envelope,
            raw,
        )
        .await
        .unwrap_err();
        assert!(!is_temporary(&err), "{err:#}");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!spared.load(std::sync::atomic::Ordering::SeqCst));
    }

    async fn read_reply_line(reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
        let mut line = String::new();
        let _ = reader.read_line(&mut line).await;
        line
    }

    #[tokio::test]
    async fn starttls_checks_the_mx_host_not_the_recipient_domain() {
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["mx.test".into()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let trust = Arc::new(
            tokio_rustls::rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let key_der =
            tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let server = Arc::new(
            tokio_rustls::rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert.der().clone()], key_der)
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let slot = received.clone();
        let accept_server = server.clone();
        tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let server = accept_server.clone();
                let slot = slot.clone();
                tokio::spawn(async move {
                    let (reader, mut writer) = stream.into_split();
                    let mut reader = BufReader::new(reader);
                    writer.write_all(b"220 mock ESMTP\r\n").await.unwrap();
                    let _ = read_line(&mut reader).await;
                    writer
                        .write_all(b"250-mock\r\n250-STARTTLS\r\n250 OK\r\n")
                        .await
                        .unwrap();
                    let start = read_line(&mut reader).await;
                    if !start.to_ascii_uppercase().starts_with("STARTTLS") {
                        return;
                    }
                    writer
                        .write_all(b"220 2.0.0 Ready to start TLS\r\n")
                        .await
                        .unwrap();
                    let tcp = reader.into_inner().reunite(writer).unwrap();
                    let tls = tokio_rustls::TlsAcceptor::from(server).accept(tcp).await;
                    let Ok(tls) = tls else {
                        return;
                    };
                    let (reader, mut writer) = tokio::io::split(tls);
                    let mut reader = BufReader::new(reader);
                    let _ = read_tls_line(&mut reader).await;
                    writer.write_all(b"250 OK\r\n").await.unwrap();
                    let _ = read_tls_line(&mut reader).await;
                    writer.write_all(b"250 2.1.0 OK\r\n").await.unwrap();
                    let _ = read_tls_line(&mut reader).await;
                    writer.write_all(b"250 2.1.5 OK\r\n").await.unwrap();
                    let _ = read_tls_line(&mut reader).await;
                    writer
                        .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                        .await
                        .unwrap();
                    let body = read_tls_data(&mut reader).await;
                    *slot.lock().unwrap() = body;
                    writer.write_all(b"250 2.0.0 OK\r\n").await.unwrap();
                });
            }
        });

        let wrong = submit(
            &Hop {
                addr,
                name: "example.com".into(),
                tls: Some(trust.clone()),
            },
            &envelope(),
            &message(),
        )
        .await;
        let wrong = wrong.expect_err("recipient domain must not match the MX certificate");
        assert!(
            wrong
                .to_string()
                .contains("TLS handshake failed for example.com"),
            "{wrong:#}"
        );

        let reply = submit(
            &Hop {
                addr,
                name: "mx.test".into(),
                tls: Some(trust),
            },
            &envelope(),
            &message(),
        )
        .await
        .unwrap();
        assert!(reply.starts_with("250"), "{reply}");
        assert_eq!(received.lock().unwrap().as_slice(), message());
    }

    fn dns_answer(query: &[u8]) -> Vec<u8> {
        let qtype = u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]]);
        let mut out = Vec::new();
        out.extend_from_slice(&query[..2]);
        out.extend_from_slice(&0x8180u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&query[12..]);
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&60u32.to_be_bytes());
        if qtype == 15 {
            let exchange = b"\x02mx\x04test\x00";
            let rdlength = 2 + exchange.len() as u16;
            out.extend_from_slice(&rdlength.to_be_bytes());
            out.extend_from_slice(&10u16.to_be_bytes());
            out.extend_from_slice(exchange);
        } else {
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&[127, 0, 0, 1]);
        }
        out
    }

    #[tokio::test]
    async fn outbound_policy_allows_rejects_and_falls_back() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        assert_eq!(
            sha256(b""),
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55,
            ]
        );
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["mx.example.com".into()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let cert_der = cert.der().clone();
        let cert_bytes = cert_der.as_ref().to_vec();
        let key_der =
            tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let server_config = tokio_rustls::rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client = tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smtp = listener.local_addr().unwrap();
        let connects = Arc::new(AtomicUsize::new(0));
        let plaintext = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
        let bodies = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let server = Arc::new(server_config);
        let mock_connects = connects.clone();
        let mock_plain = plaintext.clone();
        let mock_bodies = bodies.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                mock_connects.fetch_add(1, Ordering::SeqCst);
                let server = server.clone();
                let plain = mock_plain.clone();
                let bodies = mock_bodies.clone();
                tokio::spawn(async move {
                    let _ = serve_policy_smtp(stream, server, plain, bodies).await;
                });
            }
        });

        let script = Arc::new(Mutex::new(Script::Allow));
        let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = dns.local_addr().unwrap();
        let dns_script = script.clone();
        let dns_cert = cert_bytes.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = dns.recv_from(&mut buf).await else {
                    break;
                };
                let query = &buf[..n];
                let mode = *dns_script.lock().unwrap();
                let reply = policy_dns(query, mode, &dns_cert);
                let _ = dns.send_to(&reply, peer).await;
            }
        });

        let policy_text = Arc::new(Mutex::new(String::new()));
        let fetches = Arc::new(AtomicUsize::new(0));
        let fetch_text = policy_text.clone();
        let fetch_count = fetches.clone();
        let fetch: PolicyFetch = Arc::new(move |url: &str| {
            fetch_count.fetch_add(1, Ordering::SeqCst);
            if url != "https://mta-sts.example.com/.well-known/mta-sts.txt" {
                anyhow::bail!("unexpected policy url {url}");
            }
            Ok(Some(fetch_text.lock().unwrap().clone()))
        });
        let policy = RemotePolicy { resolver, fetch };
        let hop = Hop {
            addr: smtp,
            name: "mx.example.com".into(),
            tls: Some(Arc::new(client)),
        };
        let envelope = Envelope {
            mail_from: "sender@example.com".into(),
            recipients: vec!["user@example.com".into()],
        };

        *policy_text.lock().unwrap() = "\
version: STSv1
mode: enforce
mx: *.example.com
max_age: 86400
"
        .into();
        *script.lock().unwrap() = Script::Allow;
        let allowed = b"Subject: allow\r\n\r\nallow-body\r\n".to_vec();
        let reply = submit_secured(&hop, &envelope, &allowed, &policy)
            .await
            .expect("matching STS and DANE must deliver");
        assert!(reply.starts_with("250"), "{reply}");
        assert_eq!(
            bodies.lock().unwrap().as_slice(),
            std::slice::from_ref(&allowed)
        );
        let clear = plaintext
            .lock()
            .unwrap()
            .iter()
            .flatten()
            .cloned()
            .collect::<Vec<_>>()
            .join("\n");
        assert!(clear.to_ascii_uppercase().contains("STARTTLS"), "{clear}");
        assert!(!clear.contains("allow-body"), "{clear}");

        let before = connects.load(Ordering::SeqCst);
        *script.lock().unwrap() = Script::Reject;
        *policy_text.lock().unwrap() = "\
version: STSv1
mode: enforce
mx: other.example.com
max_age: 86400
"
        .into();
        let rejected = b"Subject: reject\r\n\r\nreject-body\r\n".to_vec();
        let error = submit_secured(&hop, &envelope, &rejected, &policy)
            .await
            .expect_err("enforce policy must reject a non-matching MX");
        assert!(error.to_string().contains("MTA-STS"), "{error}");
        assert_eq!(connects.load(Ordering::SeqCst), before);
        assert!(!bodies.lock().unwrap().iter().any(|body| body == &rejected));

        *script.lock().unwrap() = Script::DaneMismatch;
        *policy_text.lock().unwrap() = "\
version: STSv1
mode: enforce
mx: mx.example.com
max_age: 86400
"
        .into();
        let mismatched = b"Subject: dane\r\n\r\ndane-body\r\n".to_vec();
        let error = submit_secured(&hop, &envelope, &mismatched, &policy)
            .await
            .expect_err("a TLSA mismatch must not deliver");
        assert!(error.to_string().contains("DANE"), "{error}");
        assert!(!bodies
            .lock()
            .unwrap()
            .iter()
            .any(|body| body == &mismatched));

        let fetches_before = fetches.load(Ordering::SeqCst);
        *script.lock().unwrap() = Script::Empty;
        let opportunistic = b"Subject: none\r\n\r\nnone-body\r\n".to_vec();
        let reply = submit_secured(&hop, &envelope, &opportunistic, &policy)
            .await
            .expect("missing STS and TLSA must still deliver over STARTTLS");
        assert!(reply.starts_with("250"), "{reply}");
        assert_eq!(fetches.load(Ordering::SeqCst), fetches_before);
        assert!(bodies
            .lock()
            .unwrap()
            .iter()
            .any(|body| body == &opportunistic));
        let clear = plaintext
            .lock()
            .unwrap()
            .last()
            .cloned()
            .unwrap_or_default()
            .join("\n");
        assert!(clear.to_ascii_uppercase().contains("STARTTLS"), "{clear}");
        assert!(!clear.contains("none-body"), "{clear}");
    }

    #[derive(Clone, Copy)]
    enum Script {
        Allow,
        Reject,
        DaneMismatch,
        Empty,
    }

    fn policy_dns(query: &[u8], mode: Script, cert: &[u8]) -> Vec<u8> {
        let sts = query.windows(8).any(|window| window == b"_mta-sts");
        let tlsa = query.windows(4).any(|window| window == b"_tcp");
        match mode {
            Script::Allow if sts => dns_text(query, "v=STSv1; id=1"),
            Script::Allow if tlsa => dns_tlsa(query, 1, &sha256(cert)),
            Script::Reject if sts => dns_text(query, "v=STSv1; id=2"),
            Script::DaneMismatch if sts => dns_text(query, "v=STSv1; id=3"),
            Script::DaneMismatch if tlsa => dns_tlsa(query, 1, &[0u8; 32]),
            _ => dns_empty(query),
        }
    }

    fn dns_empty(query: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&query[..2]);
        out.extend_from_slice(&0x8180u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&query[12..]);
        out
    }

    fn dns_text(query: &[u8], text: &str) -> Vec<u8> {
        let mut rdata = Vec::new();
        rdata.push(text.len() as u8);
        rdata.extend_from_slice(text.as_bytes());
        dns_record(query, 16, &rdata)
    }

    fn dns_tlsa(query: &[u8], matching: u8, data: &[u8]) -> Vec<u8> {
        let mut rdata = vec![3, 0, matching];
        rdata.extend_from_slice(data);
        dns_record(query, 52, &rdata)
    }

    fn dns_record(query: &[u8], qtype: u16, rdata: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&query[..2]);
        out.extend_from_slice(&0x8180u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&query[12..]);
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&300u32.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
        out
    }

    async fn serve_policy_smtp(
        stream: tokio::net::TcpStream,
        server: Arc<tokio_rustls::rustls::ServerConfig>,
        plaintext: Arc<Mutex<Vec<Vec<String>>>>,
        bodies: Arc<Mutex<Vec<Vec<u8>>>>,
    ) -> Result<()> {
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        writer.write_all(b"220 mock ESMTP\r\n").await?;
        let mut lines = Vec::new();
        loop {
            let Some(line) = read_optional(&mut reader).await else {
                plaintext.lock().unwrap().push(lines);
                return Ok(());
            };
            lines.push(line.clone());
            if line.to_ascii_uppercase().starts_with("EHLO") {
                writer
                    .write_all(b"250-mock\r\n250-STARTTLS\r\n250 OK\r\n")
                    .await?;
                continue;
            }
            if line.to_ascii_uppercase().starts_with("STARTTLS") {
                writer
                    .write_all(b"220 2.0.0 Ready to start TLS\r\n")
                    .await?;
                break;
            }
            writer
                .write_all(b"530 5.7.0 Must issue STARTTLS first\r\n")
                .await?;
        }
        plaintext.lock().unwrap().push(lines);
        let tcp = reader.into_inner().reunite(writer)?;
        let tls = tokio_rustls::TlsAcceptor::from(server).accept(tcp).await?;
        let (reader, mut writer) = tokio::io::split(tls);
        let mut reader = BufReader::new(reader);
        loop {
            let Some(line) = read_optional(&mut reader).await else {
                return Ok(());
            };
            let upper = line.to_ascii_uppercase();
            if upper.starts_with("EHLO") {
                writer.write_all(b"250-mock\r\n250 OK\r\n").await?;
            } else if upper.starts_with("MAIL") {
                writer.write_all(b"250 2.1.0 OK\r\n").await?;
            } else if upper.starts_with("RCPT") {
                writer.write_all(b"250 2.1.5 OK\r\n").await?;
            } else if upper.starts_with("DATA") {
                writer
                    .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    .await?;
                let body = read_policy_data(&mut reader).await?;
                bodies.lock().unwrap().push(body);
                writer.write_all(b"250 2.0.0 OK\r\n").await?;
                return Ok(());
            } else if upper.starts_with("QUIT") {
                writer.write_all(b"221 2.0.0 Bye\r\n").await?;
                return Ok(());
            } else {
                writer.write_all(b"250 2.0.0 OK\r\n").await?;
            }
        }
    }

    async fn read_optional<R>(reader: &mut R) -> Option<String>
    where
        R: AsyncBufRead + Unpin,
    {
        let mut line = String::new();
        match tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line)).await {
            Ok(Ok(n)) if n > 0 => Some(line),
            _ => None,
        }
    }

    async fn read_policy_data<R>(reader: &mut R) -> Result<Vec<u8>>
    where
        R: AsyncBufRead + Unpin,
    {
        let mut raw = Vec::new();
        loop {
            let mut line = String::new();
            let n = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
                .await
                .context("policy mock data timed out")?
                .context("policy mock data closed")?;
            if n == 0 {
                anyhow::bail!("policy mock data closed");
            }
            if line == ".\r\n" {
                break;
            }
            if let Some(rest) = line.strip_prefix('.') {
                raw.extend_from_slice(rest.as_bytes());
            } else {
                raw.extend_from_slice(line.as_bytes());
            }
        }
        Ok(raw)
    }
}
