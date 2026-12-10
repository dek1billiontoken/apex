use http::HeaderMap;
use std::fmt;
use tokio::io::{AsyncRead, AsyncReadExt};

/// BotCheckpoint identifies a non-retryable JS bot-mitigation checkpoint. It is
/// returned as an error so HTTP tools that omit response headers still surface
/// the browser fallback guidance to the agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BotCheckpoint {
    pub provider: String,
    pub reason: String,
}

impl BotCheckpoint {
    pub fn new(provider: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            provider: provider.into(),
            reason: reason.into(),
        }
    }
}

impl fmt::Display for BotCheckpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "egress: non-retryable {} JS bot-mitigation checkpoint ({}); stop raw HTTP retries and use browser tooling (playwright-cli / Playwright MCP)",
            self.provider, self.reason
        )
    }
}

impl std::error::Error for BotCheckpoint {}

pub const MAX_CHECKPOINT_BODY_PREFIX: usize = 8 << 10;

pub fn bot_checkpoint_status(code: u16) -> bool {
    code == 403 || code == 429 || code == 503
}

/// An empty value matches header presence, including an empty field value.
/// Iterate keys as well as values to support non-canonical headers.
pub fn checkpoint_header(headers: &HeaderMap, name: &str, value: &str) -> bool {
    for (k, v) in headers.iter() {
        if !k.as_str().eq_ignore_ascii_case(name) {
            continue;
        }
        if value.is_empty() {
            return true;
        }
        if let Ok(s) = v.to_str() {
            // Also handle comma-separated multi-value headers if stored in one HeaderValue
            for part in s.split(',') {
                if part.trim().eq_ignore_ascii_case(value) {
                    return true;
                }
            }
            if s.trim().eq_ignore_ascii_case(value) {
                return true;
            }
        }
    }
    false
}

/// Recognizes explicit mitigation headers or Vercel HTML markers on 403/429/503 responses.
/// Generic CDN headers and Retry-After alone are not evidence of a JS checkpoint.
pub fn detect_bot_checkpoint(
    status_code: u16,
    headers: &HeaderMap,
    body_prefix: &str,
) -> Option<BotCheckpoint> {
    if !bot_checkpoint_status(status_code) {
        return None;
    }
    if checkpoint_header(headers, "X-Vercel-Mitigated", "") {
        return Some(BotCheckpoint::new("vercel", "x-vercel-mitigated"));
    }
    if checkpoint_header(headers, "Cf-Mitigated", "challenge") {
        return Some(BotCheckpoint::new("cloudflare", "cf-mitigated"));
    }
    if checkpoint_header(headers, "X-Amzn-Waf-Action", "challenge") {
        return Some(BotCheckpoint::new("aws-waf", "x-amzn-waf-action"));
    }
    let lower = body_prefix.to_ascii_lowercase();
    if lower.contains("vercel security checkpoint")
        || lower.contains("/.well-known/vercel/security/request-challenge")
    {
        return Some(BotCheckpoint::new("vercel", "html-challenge-marker"));
    }
    None
}

/// Convenience helper for buffered bodies.
pub fn detect_response_bot_checkpoint_bytes(
    status_code: u16,
    headers: &HeaderMap,
    body: &[u8],
) -> Option<BotCheckpoint> {
    if let Some(c) = detect_bot_checkpoint(status_code, headers, "") {
        return Some(c);
    }
    if !bot_checkpoint_status(status_code) || body.is_empty() {
        return None;
    }
    let prefix_len = body.len().min(MAX_CHECKPOINT_BODY_PREFIX);
    let prefix = String::from_utf8_lossy(&body[..prefix_len]);
    detect_bot_checkpoint(status_code, headers, &prefix)
}

/// Peek up to `MAX_CHECKPOINT_BODY_PREFIX` from an `AsyncRead` stream if headers are inconclusive,
/// returning `(detected_checkpoint, replayed_reader)` so the original body bytes and any read error
/// are preserved.
pub async fn detect_stream_bot_checkpoint<R>(
    status_code: u16,
    headers: &HeaderMap,
    mut body: R,
) -> (Option<BotCheckpoint>, CheckpointBody<R>)
where
    R: AsyncRead + Unpin + Send,
{
    if let Some(c) = detect_bot_checkpoint(status_code, headers, "") {
        return (
            Some(c),
            CheckpointBody {
                inner: body,
                prefix: Vec::new(),
                pos: 0,
                err: None,
            },
        );
    }
    if !bot_checkpoint_status(status_code) {
        return (
            None,
            CheckpointBody {
                inner: body,
                prefix: Vec::new(),
                pos: 0,
                err: None,
            },
        );
    }
    let mut prefix = Vec::new();
    let mut buf = [0u8; 4096];
    let mut read_err = None;
    while prefix.len() < MAX_CHECKPOINT_BODY_PREFIX {
        let want = (MAX_CHECKPOINT_BODY_PREFIX - prefix.len()).min(buf.len());
        match body.read(&mut buf[..want]).await {
            Ok(0) => break,
            Ok(n) => prefix.extend_from_slice(&buf[..n]),
            Err(e) => {
                read_err = Some(e);
                break;
            }
        }
    }
    let text = String::from_utf8_lossy(&prefix);
    let detected = detect_bot_checkpoint(status_code, headers, &text);
    (
        detected,
        CheckpointBody {
            inner: body,
            prefix,
            pos: 0,
            err: read_err,
        },
    )
}

pub struct CheckpointBody<R> {
    inner: R,
    prefix: Vec<u8>,
    pos: usize,
    err: Option<std::io::Error>,
}

impl<R: AsyncRead + Unpin> AsyncRead for CheckpointBody<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.pos += n;
            return std::task::Poll::Ready(Ok(()));
        }
        if let Some(e) = self.err.take() {
            return std::task::Poll::Ready(Err(e));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
