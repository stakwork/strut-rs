//! Sends what is queued on the disk. An outage only makes it wait.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, ensure};
use serde_json::{Value, json};
use sr_trust::runner::report_key;

use crate::runner::Runner;

/// How often `info` is put again, in case the store lost it.
const INFO_AGAIN: Duration = Duration::from_secs(3600);
const RETRY: Duration = Duration::from_secs(5);

pub async fn store_forever(runner: Arc<Runner>) {
    let mut info_at: Option<Instant> = None;
    let mut down = false;
    loop {
        if info_at.is_some_and(|t| t.elapsed() > INFO_AGAIN) {
            runner.info_changed();
            runner.offers_again();
        }
        let sent = store(&runner, &mut info_at).await;
        if let Err(e) = &sent
            && !down
        {
            eprintln!("the store can't be written, reports wait on the disk: {e}");
        }
        if sent.is_ok() && down {
            println!("the store can be written again");
        }
        down = sent.is_err();
        if down {
            tokio::time::sleep(RETRY).await;
        } else {
            let _ = tokio::time::timeout(INFO_AGAIN, runner.disk.unsent.notified()).await;
        }
    }
}

/// By itself: a store that is slow, by accident or not, must hold up no alert.
pub async fn push_forever(runner: Arc<Runner>) {
    loop {
        if let Err(e) = push(&runner).await {
            eprintln!("an alert can't be pushed, will try again: {e}");
            tokio::time::sleep(RETRY).await;
        } else {
            runner.disk.unsent_push.notified().await;
        }
    }
}

/// Sends everything the store doesn't have: results first, since someone may
/// be waiting for one, then reports in their order.
async fn store(runner: &Runner, info_at: &mut Option<Instant>) -> Result<()> {
    let server = runner.config.reader.server();
    let store = &runner.config.store;
    if let Some(info) = runner.unsent_info()? {
        let sent = store
            .put_json(&format!("servers/{server}/info.json"), &info)
            .await;
        if sent.is_err() {
            runner.info_changed();
        }
        sent?;
        *info_at = Some(Instant::now());
    }
    for (name, offer) in runner.unsent_offers()? {
        let key = format!("servers/{server}/offers/{name}.json");
        store.put(&key, offer.clone()).await?;
        runner.sent_offer(name, offer);
    }
    for (id, result) in runner.disk.unsent_results() {
        let key = format!("servers/{server}/results/{id}.json");
        store.put_json(&key, &result).await?;
        runner.disk.sent_result(&id, &result)?;
    }
    while let Some((seq, bytes)) = runner.disk.unsent_report()? {
        store.put(&report_key(server, seq), bytes).await?;
        runner.disk.sent_report(seq)?;
    }
    Ok(())
}

/// Posts new alerts to the one address in the config.
async fn push(runner: &Runner) -> Result<()> {
    let Some(url) = runner.config.push_url.clone() else {
        return Ok(());
    };
    let alerts = runner.disk.unsent_pushes();
    if alerts.is_empty() {
        return Ok(());
    }
    let body = json!({ "server": runner.config.reader.server(), "alerts": alerts });
    tokio::task::spawn_blocking(move || post(&url, &body)).await??;
    if let Err(e) = runner.disk.sent_pushes(&alerts) {
        // At worst it is pushed again after a restart.
        eprintln!("a push went out, but that can't be written down: {e}");
    }
    Ok(())
}

fn post(url: &str, body: &Value) -> Result<()> {
    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(15)))
        .user_agent("strut-run")
        .build()
        .new_agent();
    let answer = agent
        .post(url)
        .header("content-type", "application/json")
        .send(body.to_string());
    // ureq's own error can quote the address, which may hold a token.
    let status = answer.map_err(|_| anyhow::anyhow!("no answer"))?.status();
    ensure!(status.is_success(), "the answer was {}", status.as_u16());
    Ok(())
}
