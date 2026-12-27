use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;

use crate::outbound::{self, Envelope};

const DELAYS: [i64; 6] = [60, 300, 900, 3600, 14400, 43200];
const MAX_ATTEMPTS: u32 = 6;
const KEEP_SECONDS: i64 = 8 * 24 * 60 * 60;

#[derive(Serialize, Deserialize)]
struct Job {
    mail_from: String,
    recipients: Vec<String>,
    domain: String,
    attempts: u32,
}

pub struct Pump {
    pub smarthost: Option<SocketAddr>,
    pub tls: Option<Arc<tokio_rustls::rustls::ClientConfig>>,
    pub reporting_domain: String,
}

pub async fn enqueue(
    conn: &mut redis::aio::MultiplexedConnection,
    mail_from: &str,
    recipients: &[String],
    domain: &str,
    raw: &[u8],
) -> Result<String> {
    let id = uuid::Uuid::new_v4().to_string();
    let job = Job {
        mail_from: mail_from.to_string(),
        recipients: recipients.to_vec(),
        domain: domain.to_string(),
        attempts: 1,
    };
    store(conn, &id, &job, raw).await?;
    schedule(conn, &id, chrono::Utc::now().timestamp() + DELAYS[0]).await?;
    Ok(id)
}

#[cfg(test)]
pub async fn pending(conn: &mut redis::aio::MultiplexedConnection) -> Result<i64> {
    redis::cmd("ZCARD")
        .arg("simple:mail:queue")
        .query_async(conn)
        .await
        .context("count outbound queue")
}

#[cfg(test)]
pub async fn make_due(conn: &mut redis::aio::MultiplexedConnection, id: &str) -> Result<()> {
    schedule(conn, id, 0).await
}

pub async fn pump(conn: &mut redis::aio::MultiplexedConnection, pump: &Pump) -> Result<usize> {
    let now = chrono::Utc::now().timestamp();
    let ids: Vec<String> = redis::cmd("ZRANGEBYSCORE")
        .arg("simple:mail:queue")
        .arg("-inf")
        .arg(now)
        .arg("LIMIT")
        .arg(0)
        .arg(8)
        .query_async(conn)
        .await
        .context("list due outbound mail")?;
    let mut finished = 0;
    for id in ids {
        redis::cmd("ZREM")
            .arg("simple:mail:queue")
            .arg(&id)
            .query_async::<_, ()>(conn)
            .await
            .context("claim outbound mail")?;
        let Some(job) = load_job(conn, &id).await? else {
            continue;
        };
        let Some(raw) = load_body(conn, &id).await? else {
            continue;
        };
        let envelope = Envelope {
            mail_from: job.mail_from.clone(),
            recipients: job.recipients.clone(),
        };
        match outbound::deliver_domain(
            pump.smarthost,
            pump.tls.clone(),
            &job.domain,
            &envelope,
            &raw,
        )
        .await
        {
            Ok(()) => {
                remove(conn, &id).await?;
                finished += 1;
            }
            Err(err) if outbound::is_temporary(&err) && job.attempts < MAX_ATTEMPTS => {
                let mut next = job;
                next.attempts += 1;
                let delay = DELAYS[(next.attempts as usize - 1).min(DELAYS.len() - 1)];
                store(conn, &id, &next, &raw).await?;
                schedule(conn, &id, chrono::Utc::now().timestamp() + delay).await?;
            }
            Err(_) => {
                bounce(pump, &job).await;
                remove(conn, &id).await?;
                finished += 1;
            }
        }
    }
    Ok(finished)
}

async fn bounce(pump: &Pump, job: &Job) {
    let Some((_, domain)) = job.mail_from.rsplit_once('@') else {
        return;
    };
    if domain.is_empty() {
        return;
    }
    let recipients: Vec<(String, Option<String>)> = job
        .recipients
        .iter()
        .cloned()
        .map(|recipient| (recipient, None))
        .collect();
    let raw = outbound::failure_report(&pump.reporting_domain, &job.mail_from, &recipients);
    let envelope = Envelope {
        mail_from: String::new(),
        recipients: vec![job.mail_from.clone()],
    };
    if let Err(err) =
        outbound::deliver_domain(pump.smarthost, pump.tls.clone(), domain, &envelope, &raw).await
    {
        tracing::error!(error = %err, "failure report was not accepted");
    }
}

async fn store(
    conn: &mut redis::aio::MultiplexedConnection,
    id: &str,
    job: &Job,
    raw: &[u8],
) -> Result<()> {
    let json = serde_json::to_string(job).context("encode outbound job")?;
    redis::cmd("SET")
        .arg(format!("simple:mail:queue:job:{id}"))
        .arg(json)
        .arg("EX")
        .arg(KEEP_SECONDS)
        .query_async::<_, ()>(conn)
        .await
        .context("store outbound job")?;
    redis::cmd("SET")
        .arg(format!("simple:mail:queue:body:{id}"))
        .arg(raw)
        .arg("EX")
        .arg(KEEP_SECONDS)
        .query_async::<_, ()>(conn)
        .await
        .context("store outbound body")?;
    Ok(())
}

async fn schedule(conn: &mut redis::aio::MultiplexedConnection, id: &str, when: i64) -> Result<()> {
    redis::cmd("ZADD")
        .arg("simple:mail:queue")
        .arg(when)
        .arg(id)
        .query_async::<_, ()>(conn)
        .await
        .context("schedule outbound mail")?;
    Ok(())
}

async fn load_job(conn: &mut redis::aio::MultiplexedConnection, id: &str) -> Result<Option<Job>> {
    let json: Option<String> = redis::cmd("GET")
        .arg(format!("simple:mail:queue:job:{id}"))
        .query_async(conn)
        .await
        .context("read outbound job")?;
    json.map(|value| serde_json::from_str(&value).context("decode outbound job"))
        .transpose()
}

async fn load_body(
    conn: &mut redis::aio::MultiplexedConnection,
    id: &str,
) -> Result<Option<Vec<u8>>> {
    redis::cmd("GET")
        .arg(format!("simple:mail:queue:body:{id}"))
        .query_async(conn)
        .await
        .context("read outbound body")
}

async fn remove(conn: &mut redis::aio::MultiplexedConnection, id: &str) -> Result<()> {
    redis::cmd("DEL")
        .arg(format!("simple:mail:queue:job:{id}"))
        .arg(format!("simple:mail:queue:body:{id}"))
        .query_async::<_, ()>(conn)
        .await
        .context("remove outbound mail")?;
    Ok(())
}
