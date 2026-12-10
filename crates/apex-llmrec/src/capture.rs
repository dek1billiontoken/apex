use parking_lot::Mutex;
use std::future::Future;
use std::sync::Arc;

pub const MAX_ATTEMPT_BODY: usize = 1 << 20;
pub const MAX_CAPTURE_ATTEMPTS: usize = 8;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Attempt {
    pub status: u16,
    pub body: String,
}

#[derive(Default)]
struct AttemptInner {
    status: u16,
    body: Vec<u8>,
    full: bool,
}

#[derive(Default)]
struct CaptureInner {
    request: String,
    attempts: Vec<Arc<Mutex<AttemptInner>>>,
}

#[derive(Default)]
pub struct Capture {
    inner: Mutex<CaptureInner>,
}

tokio::task_local! {
    static CAPTURE_LOCAL: Arc<Capture>;
}

pub async fn with_capture<F, R>(capt: Arc<Capture>, fut: F) -> R
where
    F: Future<Output = R>,
{
    CAPTURE_LOCAL.scope(capt, fut).await
}

pub fn current_capture() -> Option<Arc<Capture>> {
    CAPTURE_LOCAL.try_with(|c| c.clone()).ok()
}

impl Capture {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn set_request(&self, body: &str) {
        if body.is_empty() {
            return;
        }
        let mut g = self.inner.lock();
        if g.request.is_empty() {
            g.request = body.to_string();
        }
    }

    pub fn record_attempt_bytes(&self, status: u16, bytes: &[u8]) {
        let mut g = self.inner.lock();
        if g.attempts.len() >= MAX_CAPTURE_ATTEMPTS {
            return;
        }
        let mut att = AttemptInner {
            status,
            body: Vec::new(),
            full: false,
        };
        let take = bytes.len().min(MAX_ATTEMPT_BODY);
        att.body.extend_from_slice(&bytes[..take]);
        if bytes.len() > MAX_ATTEMPT_BODY {
            att.full = true;
        }
        g.attempts.push(Arc::new(Mutex::new(att)));
    }

    pub fn open_attempt(&self, status: u16) -> Option<AttemptWriter> {
        let mut g = self.inner.lock();
        if g.attempts.len() >= MAX_CAPTURE_ATTEMPTS {
            return None;
        }
        let att = Arc::new(Mutex::new(AttemptInner {
            status,
            body: Vec::new(),
            full: false,
        }));
        g.attempts.push(att.clone());
        Some(AttemptWriter { inner: att })
    }

    pub fn raw_request(&self) -> String {
        self.inner.lock().request.clone()
    }

    pub fn raw_response(&self) -> String {
        let g = self.inner.lock();
        match g.attempts.len() {
            0 => String::new(),
            1 => String::from_utf8_lossy(&g.attempts[0].lock().body).to_string(),
            _ => {
                let mut b = String::new();
                for (i, a) in g.attempts.iter().enumerate() {
                    let ag = a.lock();
                    b.push_str(&format!(
                        "===== attempt {}/{} — HTTP {} =====\n",
                        i + 1,
                        g.attempts.len(),
                        ag.status
                    ));
                    let body = String::from_utf8_lossy(&ag.body);
                    b.push_str(&body);
                    if !body.ends_with('\n') {
                        b.push('\n');
                    }
                }
                b
            }
        }
    }

    pub fn attempts(&self) -> Vec<Attempt> {
        let g = self.inner.lock();
        g.attempts
            .iter()
            .map(|a| {
                let ag = a.lock();
                Attempt {
                    status: ag.status,
                    body: String::from_utf8_lossy(&ag.body).to_string(),
                }
            })
            .collect()
    }
}

pub struct AttemptWriter {
    inner: Arc<Mutex<AttemptInner>>,
}

impl AttemptWriter {
    pub fn write_chunk(&self, p: &[u8]) {
        let mut ag = self.inner.lock();
        if !ag.full {
            let remain = MAX_ATTEMPT_BODY.saturating_sub(ag.body.len());
            if p.len() > remain {
                ag.body.extend_from_slice(&p[..remain]);
                ag.full = true;
            } else {
                ag.body.extend_from_slice(p);
            }
        }
    }
}
