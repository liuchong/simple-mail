use anyhow::Result;
use reqwest;
use serde::Deserialize;
use std::env;
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Debug, Deserialize)]
struct CodeResponse {
    email: String,
    code: String,
    received_at: String,
    ttl_seconds: i64,
}

#[derive(Debug, Deserialize)]
struct ErrorResponse {
    error: String,
    message: String,
}

fn generate_email(domain: &str) -> String {
    let id = Uuid::new_v4().to_string().replace('-', "")[..8].to_string();
    format!("test-{id}@{domain}")
}

async fn get_code(
    client: &reqwest::Client,
    api_url: &str,
    token: &str,
    email: &str,
    timeout_secs: u64,
    interval_secs: f64,
) -> Result<String> {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let url = format!("{}/v1/code", api_url.trim_end_matches('/'));

    while Instant::now() < deadline {
        let resp = client
            .get(&url)
            .query(&[("email", email)])
            .header("Authorization", format!("Bearer {}", token))
            .timeout(Duration::from_secs(10))
            .send()
            .await?;

        match resp.status() {
            reqwest::StatusCode::OK => {
                let data: CodeResponse = resp.json().await?;
                println!(
                    "✅ Code received for {}: {} (ttl={}s)",
                    data.email, data.code, data.ttl_seconds
                );
                return Ok(data.code);
            }
            reqwest::StatusCode::NOT_FOUND => {
                println!("⏳ Waiting for code on {email}...");
                tokio::time::sleep(Duration::from_secs_f64(interval_secs)).await;
                continue;
            }
            _ => {
                let err: ErrorResponse = resp.json().await?;
                anyhow::bail!("API error: {} - {}", err.error, err.message);
            }
        }
    }

    anyhow::bail!("Code not received for {} within {}s", email, timeout_secs)
}

#[tokio::main]
async fn main() -> Result<()> {
    let api_url = env::var("MAIL_API_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".into());
    let token = env::var("MAIL_API_TOKEN").expect("MAIL_API_TOKEN must be set");
    let domain = env::var("MAIL_DOMAIN").unwrap_or_else(|_| "mail.example.test".into());

    let email = generate_email(&domain);
    println!("Using test email: {email}");

    let client = reqwest::Client::new();

    let code = get_code(&client, &api_url, &token, &email, 120, 1.0).await?;

    println!("Verification code: {code}");

    Ok(())
}
