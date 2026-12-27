use crate::archive;
use anyhow::Result;
pub(crate) async fn password_accepted(
    conn: &mut redis::aio::MultiplexedConnection,
    domain: &str,
    configured: Option<&str>,
    username: &str,
    password: &[u8],
) -> Result<bool> {
    let username = username.trim();
    let Some((local, _)) = username.split_once('@') else {
        return Ok(false);
    };
    if local.is_empty()
        || !is_domain_match(username, domain)
        || username.contains([' ', '\r', '\n', '\0'])
    {
        return Ok(false);
    }
    if let Some(stored) = archive::password_for(conn, username).await? {
        return Ok(secret_matches(password, &stored));
    }
    Ok(configured.is_some_and(|expected| secret_matches(password, expected)))
}

fn secret_matches(provided: &[u8], expected: &str) -> bool {
    let expected = expected.as_bytes();
    let mut diff = provided.len() ^ expected.len();
    let len = provided.len().max(expected.len());
    for index in 0..len {
        let left = provided.get(index).copied().unwrap_or(0);
        let right = expected.get(index).copied().unwrap_or(0);
        diff |= usize::from(left ^ right);
    }
    diff == 0
}

pub(crate) fn is_domain_match(addr: &str, domain: &str) -> bool {
    addr.split('@')
        .nth(1)
        .map(|d| d.eq_ignore_ascii_case(domain))
        .unwrap_or(false)
}

pub(crate) fn is_valid_bearer(auth: &str, api_token: &str) -> bool {
    auth == format!("Bearer {}", api_token)
}
