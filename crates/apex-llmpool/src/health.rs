use crate::pool::{is_content_policy_refusal, is_hard_failure, should_failover, trim_err};
use apex_support::llm::{Context, LlmError};
use chrono::{DateTime, Duration, Utc};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;

/// backoff is the cooling-off ladder, indexed by trip count: 1m, 5m, 30m.
pub const BACKOFF_SECS: &[i64] = &[60, 300, 1800];

/// SOFT_TRIP_AFTER is the DEFAULT number of consecutive TRANSIENT failures that trip the breaker.
pub const SOFT_TRIP_AFTER: i32 = 3;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    pub fails: i32,
    pub trips: i32,
    pub open_until: Option<DateTime<Utc>>,
    pub last_error: String,
    pub last_at: Option<DateTime<Utc>>,
}

impl State {
    /// Open reports whether the breaker is currently open (profile should be skipped).
    pub fn open(&self) -> bool {
        match self.open_until {
            Some(until) => Utc::now() < until,
            None => false,
        }
    }
}

pub type PersistFn = Arc<dyn Fn(i64, State) + Send + Sync>;
pub type ForgetFn = Arc<dyn Fn(i64) + Send + Sync>;

struct Inner {
    m: HashMap<i64, State>,
    soft_trip: i32,
    cooldown: Option<Duration>,
}

/// Registry holds the circuit-breaker state of every profile, keyed by profile id.
pub struct Registry {
    inner: Mutex<Inner>,
    persist: Option<PersistFn>,
    forget: Option<ForgetFn>,
}

impl Registry {
    pub fn new(persist: Option<PersistFn>, forget: Option<ForgetFn>) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Inner {
                m: HashMap::new(),
                soft_trip: 0,
                cooldown: None,
            }),
            persist,
            forget,
        })
    }

    pub fn set_policy(&self, soft_trip: i32, cooldown: Option<Duration>) {
        let mut g = self.inner.lock();
        g.soft_trip = soft_trip;
        g.cooldown = match cooldown {
            Some(d) if d > Duration::zero() => Some(d),
            _ => None,
        };
    }

    fn trip_after(soft_trip: i32) -> i32 {
        if soft_trip == 0 {
            SOFT_TRIP_AFTER
        } else {
            soft_trip.max(0)
        }
    }

    fn cool_for(cooldown: Option<Duration>, trips: i32) -> Duration {
        if let Some(d) = cooldown {
            if d > Duration::zero() {
                return d;
            }
        }
        let idx = (trips - 1).max(0) as usize;
        if idx < BACKOFF_SECS.len() {
            Duration::seconds(BACKOFF_SECS[idx])
        } else {
            Duration::seconds(BACKOFF_SECS[BACKOFF_SECS.len() - 1])
        }
    }

    pub fn restore(&self, id: i64, st: State) {
        let mut g = self.inner.lock();
        g.m.insert(id, st);
    }

    pub fn get(&self, id: i64) -> State {
        let g = self.inner.lock();
        g.m.get(&id).cloned().unwrap_or_default()
    }

    pub fn is_open(&self, id: i64) -> bool {
        self.get(id).open()
    }

    pub fn pass(&self, id: i64) {
        let g = self.inner.lock();
        let mut g = g;
        let clean = match g.m.get(&id) {
            None => true,
            Some(st) => st.fails == 0 && st.trips == 0 && st.open_until.is_none(),
        };
        if clean {
            return;
        }
        g.m.remove(&id);
        if let Some(ref f) = self.forget {
            f(id);
        }
    }

    pub fn trip(&self, id: i64, err_msg: &str, hard: bool) -> bool {
        let mut g = self.inner.lock();
        let soft_trip = Self::trip_after(g.soft_trip);
        let cooldown = g.cooldown;
        let st = g.m.entry(id).or_default();
        st.fails += 1;
        st.last_error = err_msg.to_string();
        st.last_at = Some(Utc::now());
        let mut tripped = false;
        if hard || (soft_trip > 0 && st.fails >= soft_trip) {
            st.trips += 1;
            st.open_until = Some(Utc::now() + Self::cool_for(cooldown, st.trips));
            st.fails = 0;
            tripped = true;
        }
        let st_clone = st.clone();
        if let Some(ref p) = self.persist {
            p(id, st_clone);
        }
        tripped
    }

    pub fn record_call(
        &self,
        ctx: &Context,
        id: i64,
        stream: bool,
        committed: bool,
        err: Option<&LlmError>,
    ) -> (bool, String) {
        if id == 0 {
            return (false, String::new());
        }
        let Some(err) = err else {
            self.pass(id);
            return (false, String::new());
        };
        if !should_failover(ctx, err) {
            if !stream {
                self.pass(id);
            }
            return (false, String::new());
        }
        if is_content_policy_refusal(err) {
            return (false, String::new());
        }
        if stream && committed {
            return (false, String::new());
        }
        let msg = trim_err(err);
        let tripped = self.trip(id, &msg, is_hard_failure(err));
        (tripped, msg)
    }

    pub fn reset(&self, id: i64) {
        let mut g = self.inner.lock();
        g.m.remove(&id);
        if let Some(ref f) = self.forget {
            f(id);
        }
    }

    pub fn snapshot(&self) -> HashMap<i64, State> {
        let g = self.inner.lock();
        g.m.clone()
    }
}
