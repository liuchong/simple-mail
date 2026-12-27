use regex::Regex;
pub(crate) fn extract_body(parsed: &mailparse::ParsedMail) -> String {
    let mut plain_texts = Vec::new();
    let mut html_texts = Vec::new();
    collect_body_parts(parsed, &mut plain_texts, &mut html_texts);

    if plain_texts.is_empty() {
        html_texts.join("\n")
    } else {
        plain_texts.join("\n")
    }
}

fn collect_body_parts(
    parsed: &mailparse::ParsedMail,
    plain_texts: &mut Vec<String>,
    html_texts: &mut Vec<String>,
) {
    let ctype = parsed.ctype.mimetype.to_lowercase();
    if parsed.subparts.is_empty() {
        if ctype == "text/plain" {
            if let Ok(body) = parsed.get_body() {
                plain_texts.push(body);
            }
        } else if ctype == "text/html" {
            if let Ok(html) = parsed.get_body() {
                html_texts.push(strip_html(&html));
            }
        } else if ctype.is_empty() {
            if let Ok(body) = parsed.get_body() {
                plain_texts.push(body);
            }
        }
        return;
    }

    for part in &parsed.subparts {
        collect_body_parts(part, plain_texts, html_texts);
    }
}

pub(crate) fn strip_html(html: &str) -> String {
    let re = Regex::new(r"<[^>]+>").unwrap();
    let text = re.replace_all(html, " ");
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(crate) fn extract_code(body: &str, patterns: &[Regex]) -> Option<String> {
    for pat in patterns {
        if let Some(cap) = pat.captures(body) {
            if let Some(m) = cap.get(1) {
                return Some(m.as_str().to_string());
            }
        }
        if let Some(m) = pat.find(body) {
            return Some(m.as_str().to_string());
        }
    }
    None
}
