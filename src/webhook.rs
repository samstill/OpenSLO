use crate::config::AppConfig;
use crate::oidc::{truncate, unix_now};
use crate::store::{PendingWebhook, Store};
use anyhow::{bail, Context, Result};
use hmac::{Hmac, Mac};
use serde::Serialize;
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tracing::{debug, error, warn};

type HmacSha256 = Hmac<Sha256>;

const MAX_ATTEMPTS: i64 = 20;
const BASE_BACKOFF_SECS: i64 = 5;
const MAX_BACKOFF_SECS: i64 = 3600;
const POLL_INTERVAL: Duration = Duration::from_secs(10);
const BATCH_LIMIT: i64 = 25;

#[derive(Debug, Clone, Serialize)]
pub struct RevokePayload {
    pub event: &'static str,
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    pub logged_out_at: i64,
    pub source: String,
    pub client_ids: Vec<String>,
}

#[derive(Clone)]
struct WebhookTarget {
    url: String,
    secret: Option<String>,
}

#[derive(Clone)]
pub struct WebhookDispatcher {
    http: reqwest::Client,
    store: Store,
    targets: Arc<HashMap<String, WebhookTarget>>,
    notify: Arc<Notify>,
}

impl WebhookDispatcher {
    pub fn new(store: Store, apps: &[AppConfig]) -> Result<Self> {
        let http = reqwest::Client::builder()
            .user_agent(format!("OpenSLO/{}", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("building webhook HTTP client")?;
        let mut targets = HashMap::new();
        for app in apps {
            if let Some(url) = app.revoke_url.as_ref().map(|s| s.trim()).filter(|s| !s.is_empty()) {
                let parsed = url::Url::parse(url)
                    .with_context(|| format!("app {:?} has invalid revoke_url", app.name))?;
                if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                    bail!("app {:?} revoke_url must be an absolute http(s) URL", app.name);
                }
                targets.insert(
                    app.name.clone(),
                    WebhookTarget {
                        url: url.to_string(),
                        secret: app
                            .revoke_secret
                            .as_ref()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty()),
                    },
                );
            }
        }
        Ok(Self {
            http,
            store,
            targets: Arc::new(targets),
            notify: Arc::new(Notify::new()),
        })
    }

    /// Build `(app_name, json_payload)` pairs to enqueue transactionally alongside revocation.
    pub fn build_jobs(
        &self,
        apps: &[AppConfig],
        sub: &str,
        sid: Option<&str>,
        logged_out_at: i64,
        source: &str,
    ) -> Vec<(String, String)> {
        let mut jobs = Vec::new();
        for app in apps {
            if !self.targets.contains_key(&app.name) {
                continue;
            }
            let payload = RevokePayload {
                event: "logout",
                sub: sub.to_string(),
                sid: sid.map(|s| s.to_string()),
                logged_out_at,
                source: source.to_string(),
                client_ids: app.client_ids.clone(),
            };
            if let Ok(json) = serde_json::to_string(&payload) {
                jobs.push((app.name.clone(), json));
            }
        }
        jobs
    }

    /// Wake the background worker immediately after enqueuing jobs.
    pub fn wake(&self) {
        self.notify.notify_one();
    }

    pub fn has_targets(&self) -> bool {
        !self.targets.is_empty()
    }

    pub async fn run_worker(self, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        loop {
            if let Err(err) = self.flush_due().await {
                warn!("webhook outbox flush error: {err:#}");
            }
            tokio::select! {
                _ = self.notify.notified() => {}
                _ = tokio::time::sleep(POLL_INTERVAL) => {}
                changed = shutdown.changed() => {
                    if changed.is_ok() && *shutdown.borrow() {
                        // One final best-effort flush before stopping.
                        let _ = self.flush_due().await;
                        break;
                    }
                }
            }
        }
    }

    pub async fn flush_due(&self) -> Result<()> {
        let now = unix_now();
        let jobs = self.store.due_webhooks(now, BATCH_LIMIT).await?;
        for job in jobs {
            self.deliver_one(job, now).await;
        }
        Ok(())
    }

    async fn deliver_one(&self, job: PendingWebhook, now: i64) {
        let Some(target) = self.targets.get(&job.app) else {
            warn!(
                app = %job.app,
                id = job.id,
                "dropping queued webhook for app with no revoke_url configured"
            );
            let _ = self.store.complete_webhook(job.id).await;
            return;
        };

        let timestamp = now.to_string();
        let mut req = self
            .http
            .post(&target.url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header("X-SSO-Timestamp", &timestamp)
            .header("X-SSO-Event", "logout")
            .body(job.payload.clone());

        if let Some(secret) = target.secret.as_deref() {
            let sig = sign_payload(secret, &timestamp, &job.payload);
            req = req.header("X-SSO-Signature", sig);
        }

        let result = req.send().await;
        match result {
            Ok(resp) if resp.status().is_success() => {
                debug!(app = %job.app, id = job.id, status = resp.status().as_u16(), "webhook delivered");
                if let Err(err) = self.store.complete_webhook(job.id).await {
                    warn!(id = job.id, "failed to delete completed webhook: {err:#}");
                }
            }
            Ok(resp) => {
                let status = resp.status().as_u16();
                let body = resp.text().await.unwrap_or_default();
                let err_msg = format!("HTTP {status}: {}", truncate(&body, 200));
                self.schedule_retry(&job, now, err_msg).await;
            }
            Err(err) => {
                self.schedule_retry(&job, now, err.to_string()).await;
            }
        }
    }

    async fn schedule_retry(&self, job: &PendingWebhook, now: i64, err_msg: String) {
        let attempts = job.attempts.saturating_add(1);
        if attempts >= MAX_ATTEMPTS {
            error!(
                app = %job.app,
                id = job.id,
                attempts,
                error = %err_msg,
                "dropping webhook after max retry attempts"
            );
            let _ = self.store.complete_webhook(job.id).await;
            return;
        }
        let delay = backoff_secs(attempts);
        warn!(
            app = %job.app,
            id = job.id,
            attempts,
            retry_in_secs = delay,
            error = %err_msg,
            "webhook delivery failed; scheduled retry"
        );
        let _ = self
            .store
            .retry_webhook(job.id, attempts, now.saturating_add(delay), err_msg)
            .await;
    }
}

/// Compute `sha256=<hex>` over `"{timestamp}.{body}"`.
pub fn sign_payload(secret: &str, timestamp: &str, body: &str) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any size");
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body.as_bytes());
    let digest = mac.finalize().into_bytes();
    format!("sha256={}", hex::encode(digest))
}

fn backoff_secs(attempts: i64) -> i64 {
    let exp = (attempts.saturating_sub(1)).clamp(0, 10) as u32;
    let factor = 1_i64.checked_shl(exp).unwrap_or(i64::MAX);
    BASE_BACKOFF_SECS
        .saturating_mul(factor)
        .min(MAX_BACKOFF_SECS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_is_deterministic_hex_sha256() {
        let sig = sign_payload("topsecret", "1700000000", r#"{"event":"logout"}"#);
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), 7 + 64);
        assert_eq!(
            sig,
            sign_payload("topsecret", "1700000000", r#"{"event":"logout"}"#)
        );
        assert_ne!(
            sig,
            sign_payload("other", "1700000000", r#"{"event":"logout"}"#)
        );
    }

    #[test]
    fn backoff_is_exponential_and_capped() {
        assert_eq!(backoff_secs(1), 5);
        assert_eq!(backoff_secs(2), 10);
        assert_eq!(backoff_secs(3), 20);
        assert_eq!(backoff_secs(15), MAX_BACKOFF_SECS);
    }
}
