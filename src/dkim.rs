use anyhow::{Context, Result};
use std::io::Cursor;

pub fn sign(domain: &str, selector: &str, pkcs8_pem: &[u8], raw: &[u8]) -> Result<Vec<u8>> {
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    let key = load_key(pkcs8_pem)?;
    let (headers, body) = split(raw);
    let body_hash =
        crate::mail_view::base64_encode(&crate::outbound::sha256(&canonical_body(body)));
    let names = signed_names(headers);
    let field = format!(
        "v=1; a=rsa-sha256; c=relaxed/relaxed; d={domain}; s={selector}; h={}; bh={body_hash}; b=",
        names.join(":")
    );
    let mut input = String::new();
    for name in &names {
        if let Some(value) = header_value(headers, name) {
            input.push_str(&canonical_header(name, &value));
            input.push_str("\r\n");
        }
    }
    input.push_str(&canonical_header("dkim-signature", &field));
    let mut signature = vec![0u8; key.public().modulus_len()];
    key.sign(
        &ring::signature::RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        input.as_bytes(),
        &mut signature,
    )
    .map_err(|_| anyhow::anyhow!("DKIM signature failed"))?;
    let encoded = crate::mail_view::base64_encode(&signature);
    let mut out = format!("DKIM-Signature: {field}{encoded}\r\n").into_bytes();
    out.extend_from_slice(raw);
    Ok(out)
}

fn load_key(pem: &[u8]) -> Result<ring::signature::RsaKeyPair> {
    let mut cursor = Cursor::new(pem);
    let key = rustls_pemfile::pkcs8_private_keys(&mut cursor)
        .next()
        .context("DKIM private key is missing")?
        .context("DKIM private key")?;
    ring::signature::RsaKeyPair::from_pkcs8(key.secret_pkcs8_der())
        .map_err(|_| anyhow::anyhow!("DKIM private key is not RSA"))
}

fn split(raw: &[u8]) -> (&str, &[u8]) {
    let header_end = raw
        .windows(4)
        .position(|item| item == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let headers = std::str::from_utf8(&raw[..header_end]).unwrap_or("");
    let body = if header_end + 4 <= raw.len() {
        &raw[header_end + 4..]
    } else {
        &[]
    };
    (headers, body)
}

fn signed_names(headers: &str) -> Vec<String> {
    ["from", "to", "subject", "date", "message-id"]
        .into_iter()
        .filter(|name| header_value(headers, name).is_some())
        .map(str::to_string)
        .collect()
}

fn header_value(headers: &str, name: &str) -> Option<String> {
    let mut wanted = false;
    let mut value = String::new();
    for line in headers.split("\r\n") {
        if line.starts_with(' ') || line.starts_with('\t') {
            if wanted {
                value.push(' ');
                value.push_str(line.trim());
            }
            continue;
        }
        if wanted {
            return Some(value);
        }
        let Some((field, rest)) = line.split_once(':') else {
            continue;
        };
        if field.eq_ignore_ascii_case(name) {
            wanted = true;
            value = rest.trim().to_string();
        }
    }
    if wanted {
        Some(value)
    } else {
        None
    }
}

fn canonical_header(name: &str, value: &str) -> String {
    let mut folded = String::new();
    let mut space = false;
    for ch in value.chars() {
        if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
            space = true;
            continue;
        }
        if space && !folded.is_empty() {
            folded.push(' ');
        }
        space = false;
        folded.push(ch);
    }
    format!("{}:{folded}", name.to_ascii_lowercase())
}

fn canonical_body(body: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(body);
    let mut lines: Vec<String> = text
        .split("\r\n")
        .map(|line| {
            let mut out = String::new();
            let mut space = false;
            for ch in line.chars() {
                if ch == ' ' || ch == '\t' {
                    space = true;
                    continue;
                }
                if space && !out.is_empty() {
                    out.push(' ');
                }
                space = false;
                out.push(ch);
            }
            out
        })
        .collect();
    while lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    if lines.is_empty() {
        return b"\r\n".to_vec();
    }
    let mut out = lines.join("\r\n").into_bytes();
    out.extend_from_slice(b"\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_verifies_with_the_public_key() {
        let raw = b"From: a@example.com\r\nTo: b@example.net\r\nSubject: Hi\r\n\r\nHello\r\n";
        let output = std::process::Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .unwrap();
        assert!(output.status.success());
        let key = load_key(&output.stdout).unwrap();
        let signed = sign("example.com", "mail", &output.stdout, raw).unwrap();
        let text = String::from_utf8(signed.clone()).unwrap();
        assert!(text.starts_with("DKIM-Signature:"));
        assert!(text.contains("d=example.com"));
        assert!(text.contains("s=mail"));
        let bh = text.split("bh=").nth(1).unwrap().split(';').next().unwrap();
        let expected = crate::mail_view::base64_encode(&crate::outbound::sha256(&canonical_body(
            b"Hello\r\n",
        )));
        assert_eq!(bh, expected);
        let (signed_headers, _) = split(&signed);
        let value = header_value(signed_headers, "dkim-signature").unwrap();
        let (before, signature_text) = value.rsplit_once("; b=").unwrap();
        let field = format!("{before}; b=");
        let signature = crate::mail_view::base64_decode(signature_text).unwrap();
        let names = signed_names(std::str::from_utf8(raw).unwrap());
        let mut input = String::new();
        for name in &names {
            input.push_str(&canonical_header(
                name,
                &header_value(std::str::from_utf8(raw).unwrap(), name).unwrap(),
            ));
            input.push_str("\r\n");
        }
        input.push_str(&canonical_header("dkim-signature", &field));
        let public_key = ring::signature::UnparsedPublicKey::new(
            &ring::signature::RSA_PKCS1_2048_8192_SHA256,
            key.public().as_ref(),
        );
        public_key.verify(input.as_bytes(), &signature).unwrap();
    }
}
