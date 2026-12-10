use apex_db::notification::{NotificationChannel, NOTIFY_MODE_DIGEST};
use apex_db::notification_delivery::{
    NotificationDelivery, MAX_DIGEST_BATCH_SIZE, MAX_NOTIFY_ATTEMPTS,
};
use apex_db::DB;
use apex_notify::{CallContext, ConfigMap, Item, Limits, Message, Snapshot};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use tracing::warn;

pub const SETTING_NOTIFY_ENABLED: &str = "notify_enabled";
pub const SETTING_NOTIFY_PUBLIC_BASE_URL: &str = "notify_public_base_url";
pub const SETTING_NOTIFY_DIGEST_MINUTES: &str = "notify_digest_interval_min";
pub const SETTING_NOTIFY_SUMMARY_MAX_RUNES: &str = "notify_summary_max_runes";
pub const SETTING_NOTIFY_ASSETS_MAX_SHOWN: &str = "notify_assets_max_shown";

pub const NOTIFY_TICK: Duration = Duration::from_secs(3);
pub const NOTIFY_LEASE: Duration = Duration::from_secs(3 * 60);
pub const NOTIFY_FAN_OUT_PER_TICK: i64 = 200;
pub const NOTIFY_DEFAULT_DIGEST_MINUTES: i32 = 30;
pub const NOTIFY_SUMMARY_MAX_RUNES_CAP: isize = 4000;
pub const NOTIFY_ASSETS_MAX_SHOWN_CAP: isize = 50;
pub const NOTIFY_MAX_SENDS_PER_CHANNEL_PER_TICK: usize = 5;
pub const NOTIFY_SEND_TIMEOUT: Duration = Duration::from_secs(30);

pub const NOTIFY_BACKOFF: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(5),
    Duration::from_secs(30),
];

#[derive(Debug, Clone)]
struct NotifyBucket {
    tokens: f64,
    last_fill: Instant,
}

/// Delivery engine for vulnerability notifications, wiring `apex_notify` channels
/// to `apex_db` notification events/deliveries with per-channel token-bucket rate limiting.
pub struct Notifier {
    db: Arc<DB>,
    buckets: Mutex<HashMap<i64, NotifyBucket>>,
    cancel: CancellationToken,
}

impl Notifier {
    pub fn new(db: Arc<DB>) -> Arc<Self> {
        Arc::new(Self {
            db,
            buckets: Mutex::new(HashMap::new()),
            cancel: CancellationToken::new(),
        })
    }

    pub fn stop(&self) {
        self.cancel.cancel();
    }

    pub fn start(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            this.run().await;
        })
    }

    pub async fn run(&self) {
        let mut ticker = tokio::time::interval(NOTIFY_TICK);
        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => return,
                _ = ticker.tick() => {
                    self.step().await;
                }
            }
        }
    }

    /// Runs one delivery round: fan out pending events, then deliver due realtime
    /// and digest tasks per enabled channel.
    pub async fn step(&self) {
        if !self.enabled().await {
            return;
        }
        if let Err(err) = self.db.fan_out_pending_events(NOTIFY_FAN_OUT_PER_TICK).await {
            warn!(err = %err, "[notify] failed to fan out events");
            return;
        }
        let channels = match self.db.list_notification_channels().await {
            Ok(c) => c,
            Err(err) => {
                warn!(err = %err, "[notify] failed to read channels");
                return;
            }
        };
        let base_url = self.public_base_url().await;
        let limits = self.render_limits().await;
        let now = Instant::now();

        for ch in &channels {
            if !ch.is_enabled() {
                continue;
            }
            if ch.mode == NOTIFY_MODE_DIGEST {
                let (tokens, claim_limit) = digest_tick_plan();
                if self.take_tokens(ch.id, ch.rate_per_min, tokens, now) == 0 {
                    continue;
                }
                self.step_digest(ch, claim_limit, &base_url, limits).await;
            } else {
                let allow = self.take_tokens(
                    ch.id,
                    ch.rate_per_min,
                    NOTIFY_MAX_SENDS_PER_CHANNEL_PER_TICK,
                    now,
                );
                if allow == 0 {
                    continue;
                }
                self.step_realtime(ch, allow as i64, &base_url, limits).await;
            }
        }
    }

    async fn step_realtime(
        &self,
        ch: &NotificationChannel,
        allow: i64,
        base_url: &str,
        limits: Option<Limits>,
    ) {
        let deliveries = match self
            .db
            .claim_realtime_deliveries(ch.id, allow, NOTIFY_LEASE)
            .await
        {
            Ok(d) if !d.is_empty() => d,
            Ok(_) => return,
            Err(err) => {
                warn!(channel_id = ch.id, err = %err, "[notify] claim realtime failed");
                return;
            }
        };

        let Some(cfg) = channel_config_map(ch) else {
            let ids = delivery_ids(&deliveries);
            let _ = self
                .db
                .fail_deliveries(&ids, "channel configuration is not a JSON object")
                .await;
            return;
        };
        if apex_notify::get_channel(&ch.kind).is_none() {
            let ids = delivery_ids(&deliveries);
            let _ = self
                .db
                .fail_deliveries(&ids, &format!("channel type {:?} is not registered", ch.kind))
                .await;
            return;
        }

        for dl in deliveries {
            match self.render_single(&dl, base_url, limits).await {
                Ok(msg) => {
                    self.send_and_record(&ch.kind, cfg.clone(), msg, &[dl]).await;
                }
                Err(err) => {
                    let _ = self.db.fail_deliveries(&[dl.id], &err).await;
                }
            }
        }
    }

    async fn step_digest(
        &self,
        ch: &NotificationChannel,
        claim_limit: i64,
        base_url: &str,
        limits: Option<Limits>,
    ) {
        let digest_mins = self.digest_minutes().await;
        let due = self
            .db
            .digest_batch_due(ch.id, Duration::from_secs(u64::try_from(digest_mins).unwrap_or(30) * 60))
            .await
            .unwrap_or(false);
        if !due {
            return;
        }
        let deliveries = match self
            .db
            .claim_digest_batch(
                ch.id,
                claim_limit,
                NOTIFY_LEASE,
            )
            .await
        {
            Ok(d) if !d.is_empty() => d,
            _ => return,
        };

        let Some(cfg) = channel_config_map(ch) else {
            let ids = delivery_ids(&deliveries);
            let _ = self
                .db
                .fail_deliveries(&ids, "channel configuration is not a JSON object")
                .await;
            return;
        };

        let mut items = Vec::with_capacity(deliveries.len());
        for dl in &deliveries {
            if let Ok(item) = self.build_item(dl, base_url).await {
                items.push(item);
            }
        }
        if items.is_empty() {
            let ids = delivery_ids(&deliveries);
            let _ = self.db.fail_deliveries(&ids, "empty digest payload").await;
            return;
        }
        let msg = Message {
            items,
            batch: true,
            window_minutes: digest_mins,
            home_url: base_url.to_string(),
            limits,
        };
        self.send_and_record(&ch.kind, cfg, msg, &deliveries).await;
    }

    async fn send_and_record(
        &self,
        kind: &str,
        cfg: ConfigMap,
        msg: Message,
        deliveries: &[NotificationDelivery],
    ) {
        let ids = delivery_ids(deliveries);
        let kind_owned = kind.to_string();
        let res = tokio::task::spawn_blocking(move || {
            let Some(channel) = apex_notify::get_channel(&kind_owned) else {
                return Err(apex_notify::NotifyError::permanent(format!(
                    "channel type {kind_owned:?} is not registered"
                )));
            };
            let ctx = CallContext::background();
            channel.send(&ctx, &cfg, &msg)
        })
        .await;

        match res {
            Ok(Ok(_count)) => {
                let _ = self.db.mark_deliveries_sent(&ids).await;
            }
            Ok(Err(err)) => {
                let max_attempts = deliveries.iter().map(|d| d.attempts).max().unwrap_or(1);
                if err.permanent || max_attempts >= MAX_NOTIFY_ATTEMPTS {
                    let _ = self.db.fail_deliveries(&ids, &err.message).await;
                } else {
                    let delay = backoff_for_attempt(max_attempts);
                    let _ = self
                        .db
                        .reschedule_deliveries(&ids, delay, &err.message)
                        .await;
                }
            }
            Err(join_err) => {
                let _ = self
                    .db
                    .fail_deliveries(&ids, &format!("notifier task failed: {join_err}"))
                    .await;
            }
        }
    }

    /// Sends a synthetic test notification to verify a configured channel.
    pub async fn test_channel(&self, ch: &NotificationChannel) -> Result<usize, String> {
        let cfg = channel_config_map(ch)
            .ok_or_else(|| "channel configuration is not a JSON object".to_string())?;
        let kind = ch.kind.clone();
        let base_url = self.public_base_url().await;
        let msg = Message {
            items: vec![Item {
                finding_id: 0,
                name: "ARTEX Notification Test".to_string(),
                vulnclass: "test".to_string(),
                severity: "low".to_string(),
                summary: "Test notification from APEX notification engine.".to_string(),
                assets: vec![],
                detail_url: base_url.clone(),
                from_status: String::new(),
                to_status: String::new(),
            }],
            batch: false,
            window_minutes: 0,
            home_url: base_url,
            limits: None,
        };
        tokio::task::spawn_blocking(move || {
            let channel = apex_notify::get_channel(&kind)
                .ok_or_else(|| format!("channel type {kind:?} is not registered"))?;
            channel.validate(&cfg)?;
            let ctx = CallContext::background();
            channel.send(&ctx, &cfg, &msg).map_err(|e| e.message)
        })
        .await
        .map_err(|e| format!("notification worker panicked: {e}"))?
    }

    /// Token-bucket rate limiter per channel.
    pub fn take_tokens(&self, channel_id: i64, rate_per_min: i32, want: usize, now: Instant) -> usize {
        if want == 0 {
            return 0;
        }
        if rate_per_min <= 0 {
            return want;
        }
        let capacity = (rate_per_min as f64).max(1.0);
        let rate_per_sec = capacity / 60.0;
        let mut guard = self.buckets.lock();
        let b = guard.entry(channel_id).or_insert_with(|| NotifyBucket {
            tokens: capacity,
            last_fill: now,
        });
        let elapsed = now.saturating_duration_since(b.last_fill).as_secs_f64();
        b.tokens = (b.tokens + elapsed * rate_per_sec).min(capacity);
        b.last_fill = now;

        let granted = (b.tokens.floor() as usize).min(want);
        if granted > 0 {
            b.tokens -= granted as f64;
        }
        granted
    }

    async fn render_single(
        &self,
        dl: &NotificationDelivery,
        base_url: &str,
        limits: Option<Limits>,
    ) -> Result<Message, String> {
        let item = self.build_item(dl, base_url).await?;
        Ok(Message {
            items: vec![item],
            batch: false,
            window_minutes: 0,
            home_url: base_url.to_string(),
            limits,
        })
    }

    async fn build_item(&self, dl: &NotificationDelivery, base_url: &str) -> Result<Item, String> {
        let snap: Snapshot = serde_json::from_value(dl.snapshot.clone())
            .map_err(|e| format!("invalid notification snapshot: {e}"))?;
        let assets = if snap.asset_ids.is_empty() {
            Vec::new()
        } else {
            self.db
                .notification_asset_names(&snap.asset_ids)
                .await
                .unwrap_or_default()
        };
        let detail_url = if base_url.is_empty() || snap.finding_id <= 0 {
            String::new()
        } else {
            format!("{}/findings/{}", base_url.trim_end_matches('/'), snap.finding_id)
        };
        Ok(Item {
            finding_id: snap.finding_id,
            name: snap.name,
            vulnclass: snap.vulnclass,
            severity: snap.severity,
            summary: snap.summary,
            assets,
            detail_url,
            from_status: snap.from_status,
            to_status: snap.to_status,
        })
    }

    async fn enabled(&self) -> bool {
        match self.db.get_setting(SETTING_NOTIFY_ENABLED).await {
            Ok(Some(v)) if v.eq_ignore_ascii_case("false") || v == "0" => false,
            _ => true,
        }
    }

    async fn public_base_url(&self) -> String {
        self.db
            .get_setting(SETTING_NOTIFY_PUBLIC_BASE_URL)
            .await
            .ok()
            .flatten()
            .unwrap_or_default()
            .trim()
            .to_string()
    }

    async fn digest_minutes(&self) -> i32 {
        self.db
            .get_setting(SETTING_NOTIFY_DIGEST_MINUTES)
            .await
            .ok()
            .flatten()
            .and_then(|s| s.trim().parse::<i32>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(NOTIFY_DEFAULT_DIGEST_MINUTES)
    }

    async fn render_limits(&self) -> Option<Limits> {
        let sum = self
            .db
            .get_setting(SETTING_NOTIFY_SUMMARY_MAX_RUNES)
            .await
            .ok()
            .flatten()
            .and_then(|s| s.trim().parse::<isize>().ok());
        let assets = self
            .db
            .get_setting(SETTING_NOTIFY_ASSETS_MAX_SHOWN)
            .await
            .ok()
            .flatten()
            .and_then(|s| s.trim().parse::<isize>().ok());
        if sum.is_none() && assets.is_none() {
            return None;
        }
        Some(Limits {
            summary_runes: sum.unwrap_or(120).clamp(0, NOTIFY_SUMMARY_MAX_RUNES_CAP),
            assets_shown: assets.unwrap_or(3).clamp(0, NOTIFY_ASSETS_MAX_SHOWN_CAP),
        })
    }
}

/// Decouples digest message token cost (always 1 HTTP message) from batch size
/// (up to `MAX_DIGEST_BATCH_SIZE`).
pub fn digest_tick_plan() -> (usize, i64) {
    (1, MAX_DIGEST_BATCH_SIZE)
}

pub fn backoff_for_attempt(attempt: i32) -> Duration {
    let idx = (attempt.saturating_sub(1) as usize).min(NOTIFY_BACKOFF.len() - 1);
    NOTIFY_BACKOFF[idx]
}

fn channel_config_map(ch: &NotificationChannel) -> Option<ConfigMap> {
    ch.config.as_object().cloned()
}

fn delivery_ids(deliveries: &[NotificationDelivery]) -> Vec<i64> {
    deliveries.iter().map(|d| d.id).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tick_budget_fits_within_lease_and_digest_decouples_batch_size() {
        let worst_case = NOTIFY_SEND_TIMEOUT * (NOTIFY_MAX_SENDS_PER_CHANNEL_PER_TICK as u32);
        assert!(worst_case < NOTIFY_LEASE);
        let (tokens, claim_limit) = digest_tick_plan();
        assert_eq!(tokens, 1);
        assert_eq!(claim_limit, MAX_DIGEST_BATCH_SIZE);
        assert_eq!(backoff_for_attempt(1), Duration::from_secs(1));
        assert_eq!(backoff_for_attempt(2), Duration::from_secs(5));
        assert_eq!(backoff_for_attempt(3), Duration::from_secs(30));
    }
}
