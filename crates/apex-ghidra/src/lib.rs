use apex_support::llm::Context;
use reqwest::redirect::Policy;
use serde_json::Value;
use std::time::Duration;
use url::Url;

pub const MAX_RESPONSE_BYTES: usize = 8 << 20;
pub const DEFAULT_MAX_UPLOAD_BYTES: usize = 512 << 20;
pub const UPLOAD_TIMEOUT: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, thiserror::Error)]
pub enum GhidraError {
    #[error("ghidra sidecar is not configured: set APEX_GHIDRA_URL")]
    NotConfigured,
    #[error("{0}")]
    InvalidConfig(String),
    #[error("{0}")]
    Validation(String),
    #[error("ghidra request failed: {0}")]
    Request(String),
    #[error("read ghidra response: {0}")]
    Read(String),
    #[error("ghidra response exceeds {0} bytes")]
    ResponseTooLarge(usize),
    #[error("ghidra returned HTTP {status}: {body}")]
    HttpStatus { status: u16, body: String },
    #[error("context canceled")]
    Canceled,
}

#[derive(Clone)]
pub struct Client {
    base_url: String,
    base_parsed: Option<Url>,
    base_err: Option<String>,
    api_key: String,
    max_upload_bytes: usize,
    http: reqwest::Client,
}

impl Client {
    pub fn from_env() -> Self {
        let url = std::env::var("APEX_GHIDRA_URL")
            .or_else(|_| std::env::var("ARTEX_GHIDRA_URL"))
            .unwrap_or_default();
        let key = std::env::var("APEX_GHIDRA_API_KEY")
            .or_else(|_| std::env::var("ARTEX_GHIDRA_API_KEY"))
            .unwrap_or_default();
        Self::new(&url, &key)
    }

    pub fn new(base_url: &str, api_key: &str) -> Self {
        let trimmed = base_url.trim().trim_end_matches('/').to_string();
        let (base_parsed, base_err) = if trimmed.is_empty() {
            (None, None)
        } else {
            match parse_base_url(&trimmed) {
                Ok(u) => (Some(u), None),
                Err(e) => (None, Some(e)),
            }
        };

        let expected_origin = base_parsed.clone();
        let policy = Policy::custom(move |attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.error("ghidra: stopped after 5 redirects");
            }
            if let Some(ref base) = expected_origin {
                if !same_origin_url(base, attempt.url()) {
                    let host = attempt.url().host_str().unwrap_or("").to_string();
                    return attempt.error(format!("ghidra: refusing redirect to different host {}", host));
                }
            }
            attempt.follow()
        });

        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(policy)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            base_url: trimmed,
            base_parsed,
            base_err,
            api_key: api_key.trim().to_string(),
            max_upload_bytes: DEFAULT_MAX_UPLOAD_BYTES,
            http,
        }
    }

    pub fn with_max_upload_bytes(mut self, limit: usize) -> Self {
        self.max_upload_bytes = limit;
        self
    }

    pub fn configured(&self) -> bool {
        !self.base_url.is_empty()
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn base_parsed(&self) -> Option<&Url> {
        self.base_parsed.as_ref()
    }

    async fn do_request(
        &self,
        ctx: &Context,
        method: reqwest::Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<Vec<u8>>,
        content_type: Option<&str>,
    ) -> Result<Value, GhidraError> {
        if !self.configured() {
            return Err(GhidraError::NotConfigured);
        }
        if let Some(ref err) = self.base_err {
            return Err(GhidraError::InvalidConfig(err.clone()));
        }
        if ctx.is_cancelled() {
            return Err(GhidraError::Canceled);
        }

        let mut u = format!("{}{}", self.base_url, path);
        if !query.is_empty() {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in query {
                ser.append_pair(k, v);
            }
            u.push('?');
            u.push_str(&ser.finish());
        }

        let mut req = self.http.request(method, &u);
        if let Some(ct) = content_type {
            req = req.header("Content-Type", ct);
        }
        if !self.api_key.is_empty() {
            req = req.header("Authorization", format!("Bearer {}", self.api_key));
        }
        req = req.header("Accept", "application/json");
        if let Some(b) = body {
            req = req.body(b);
        }

        let resp = tokio::select! {
            _ = ctx.cancel.cancelled() => return Err(GhidraError::Canceled),
            r = req.send() => r.map_err(|e| GhidraError::Request(e.to_string()))?,
        };
        let status = resp.status().as_u16();

        let bytes = tokio::select! {
            _ = ctx.cancel.cancelled() => return Err(GhidraError::Canceled),
            b = resp.bytes() => b.map_err(|e| GhidraError::Read(e.to_string()))?,
        };
        if bytes.len() > MAX_RESPONSE_BYTES {
            return Err(GhidraError::ResponseTooLarge(MAX_RESPONSE_BYTES));
        }
        if !(200..=299).contains(&status) {
            return Err(GhidraError::HttpStatus {
                status,
                body: trim_message(&bytes),
            });
        }
        serde_json::from_slice(&bytes).map_err(|e| GhidraError::Read(e.to_string()))
    }

    pub async fn health(&self, ctx: &Context) -> Result<Value, GhidraError> {
        self.do_request(ctx, reqwest::Method::GET, "/v1/health", &[], None, None)
            .await
    }

    pub async fn version(&self, ctx: &Context) -> Result<Value, GhidraError> {
        self.do_request(ctx, reqwest::Method::GET, "/v1/version", &[], None, None)
            .await
    }

    pub async fn capabilities(&self, ctx: &Context) -> Result<Value, GhidraError> {
        self.do_request(ctx, reqwest::Method::GET, "/v1/capabilities", &[], None, None)
            .await
    }

    pub async fn upload(
        &self,
        ctx: &Context,
        filename: &str,
        data: &[u8],
    ) -> Result<Value, GhidraError> {
        if !self.configured() {
            return Err(GhidraError::NotConfigured);
        }
        if let Some(ref err) = self.base_err {
            return Err(GhidraError::InvalidConfig(err.clone()));
        }
        if filename.trim().is_empty() {
            return Err(GhidraError::Validation("filename is required".to_string()));
        }
        let limit = if self.max_upload_bytes == 0 {
            DEFAULT_MAX_UPLOAD_BYTES
        } else {
            self.max_upload_bytes
        };
        if data.len() > limit {
            return Err(GhidraError::Validation(format!(
                "upload exceeds maximum client limit of {} bytes",
                limit
            )));
        }

        let boundary = "----ApexGhidraBoundary7MA4YWxkTrZu0gW";
        let mut body = Vec::with_capacity(data.len() + 256);
        let safe_name = filename.replace(['"', '\r', '\n'], "_");
        body.extend_from_slice(format!("--{}\r\n", boundary).as_bytes());
        body.extend_from_slice(
            format!(
                "Content-Disposition: form-data; name=\"file\"; filename=\"{}\"\r\n",
                safe_name
            )
            .as_bytes(),
        );
        body.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
        body.extend_from_slice(data);
        body.extend_from_slice(format!("\r\n--{}--\r\n", boundary).as_bytes());

        let ct = format!("multipart/form-data; boundary={}", boundary);
        let raw = self
            .do_request(
                ctx,
                reqwest::Method::POST,
                "/v1/jobs",
                &[],
                Some(body),
                Some(&ct),
            )
            .await?;
        Ok(normalize_upload(raw))
    }

    pub async fn job(&self, ctx: &Context, id: &str) -> Result<Value, GhidraError> {
        valid_id(id)?;
        let path = format!("/v1/jobs/{}", path_escape(id));
        self.do_request(ctx, reqwest::Method::GET, &path, &[], None, None)
            .await
    }

    pub async fn jobs(&self, ctx: &Context, limit: usize) -> Result<Value, GhidraError> {
        let mut q = Vec::new();
        if limit > 0 {
            q.push(("limit", limit.to_string()));
        }
        self.do_request(ctx, reqwest::Method::GET, "/v1/jobs", &q, None, None)
            .await
    }

    pub async fn cancel(&self, ctx: &Context, id: &str) -> Result<Value, GhidraError> {
        valid_id(id)?;
        let path = format!("/v1/jobs/{}/cancel", path_escape(id));
        self.do_request(
            ctx,
            reqwest::Method::POST,
            &path,
            &[],
            Some(Vec::new()),
            Some("application/json"),
        )
        .await
    }

    pub async fn summary(&self, ctx: &Context, id: &str) -> Result<Value, GhidraError> {
        valid_id(id)?;
        let path = format!("/v1/results/{}/summary", path_escape(id));
        self.do_request(ctx, reqwest::Method::GET, &path, &[], None, None)
            .await
    }

    pub async fn functions(
        &self,
        ctx: &Context,
        id: &str,
        search: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Value, GhidraError> {
        valid_id(id)?;
        let mut q = page_query(offset, limit);
        if !search.trim().is_empty() {
            q.push(("q", search.to_string()));
        }
        let path = format!("/v1/results/{}/functions", path_escape(id));
        self.do_request(ctx, reqwest::Method::GET, &path, &q, None, None)
            .await
    }

    pub async fn decompile(&self, ctx: &Context, id: &str, addr: &str) -> Result<Value, GhidraError> {
        valid_id(id)?;
        let clean_addr = valid_addr(addr)?;
        let path = format!(
            "/v1/results/{}/function/{}/decompile",
            path_escape(id),
            path_escape(&clean_addr)
        );
        self.do_request(ctx, reqwest::Method::GET, &path, &[], None, None)
            .await
    }

    pub async fn xrefs(&self, ctx: &Context, id: &str, addr: &str) -> Result<Value, GhidraError> {
        valid_id(id)?;
        let clean_addr = valid_addr(addr)?;
        let path = format!(
            "/v1/results/{}/xrefs/{}",
            path_escape(id),
            path_escape(&clean_addr)
        );
        self.do_request(ctx, reqwest::Method::GET, &path, &[], None, None)
            .await
    }

    pub async fn strings(
        &self,
        ctx: &Context,
        id: &str,
        min_length: usize,
        offset: usize,
        limit: usize,
    ) -> Result<Value, GhidraError> {
        valid_id(id)?;
        let mut q = page_query(offset, limit);
        if min_length > 0 {
            q.push(("min_length", min_length.to_string()));
        }
        let path = format!("/v1/results/{}/strings", path_escape(id));
        self.do_request(ctx, reqwest::Method::GET, &path, &q, None, None)
            .await
    }

    pub async fn imports(
        &self,
        ctx: &Context,
        id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Value, GhidraError> {
        valid_id(id)?;
        let q = page_query(offset, limit);
        let path = format!("/v1/results/{}/imports", path_escape(id));
        self.do_request(ctx, reqwest::Method::GET, &path, &q, None, None)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn security_functions(
        &self,
        ctx: &Context,
        id: &str,
        band: &str,
        category: &str,
        search: &str,
        min_score: usize,
        offset: usize,
        limit: usize,
    ) -> Result<Value, GhidraError> {
        valid_id(id)?;
        let mut q = page_query(offset, limit);
        if !band.is_empty() {
            q.push(("band", band.to_string()));
        }
        if !category.is_empty() {
            q.push(("category", category.to_string()));
        }
        if !search.trim().is_empty() {
            q.push(("q", search.to_string()));
        }
        if min_score > 0 {
            q.push(("min_score", min_score.to_string()));
        }
        let path = format!("/v1/results/{}/security/functions", path_escape(id));
        self.do_request(ctx, reqwest::Method::GET, &path, &q, None, None)
            .await
    }
}

fn parse_base_url(raw: &str) -> Result<Url, String> {
    let u = Url::parse(raw).map_err(|e| format!("invalid ghidra URL: {}", e))?;
    let scheme = u.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!(
            "ghidra URL scheme {:?} is not allowed (only http and https)",
            u.scheme()
        ));
    }
    if u.host_str().unwrap_or("").is_empty() {
        return Err("ghidra URL must include a host".to_string());
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("ghidra URL must not contain embedded credentials; use APEX_GHIDRA_API_KEY".to_string());
    }
    Ok(u)
}

fn same_origin_url(a: &Url, b: &Url) -> bool {
    a.scheme().eq_ignore_ascii_case(b.scheme())
        && a.host_str()
            .unwrap_or("")
            .eq_ignore_ascii_case(b.host_str().unwrap_or(""))
        && a.port_or_known_default() == b.port_or_known_default()
}

fn trim_message(b: &[u8]) -> String {
    let s = String::from_utf8_lossy(b);
    let s = s.trim();
    if s.len() > 400 {
        let mut cut = 400;
        while cut > 0 && !s.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}...", &s[..cut])
    } else {
        s.to_string()
    }
}

pub fn normalize_upload(mut v: Value) -> Value {
    if let Some(obj) = v.as_object_mut() {
        if !obj.contains_key("job_id") {
            if let Some(reused) = obj.get("reused_job_id").and_then(|x| x.as_str()).map(str::to_string) {
                if !reused.is_empty() {
                    obj.insert("job_id".to_string(), Value::String(reused));
                }
            }
        }
    }
    v
}

fn page_query(offset: usize, limit: usize) -> Vec<(&'static str, String)> {
    let mut q = Vec::new();
    if offset > 0 {
        q.push(("offset", offset.to_string()));
    }
    if limit > 0 {
        q.push(("limit", limit.to_string()));
    }
    q
}

fn path_escape(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

pub fn valid_id(id: &str) -> Result<(), GhidraError> {
    let id = id.trim();
    if id.is_empty() {
        return Err(GhidraError::Validation("job id is required".to_string()));
    }
    if id.len() > 128 {
        return Err(GhidraError::Validation("job id is too long".to_string()));
    }
    for c in id.chars() {
        match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' => {}
            _ => {
                return Err(GhidraError::Validation(
                    "job id contains invalid characters".to_string(),
                ))
            }
        }
    }
    Ok(())
}

pub fn valid_addr(addr: &str) -> Result<String, GhidraError> {
    let addr = addr.trim();
    if addr.is_empty() {
        return Err(GhidraError::Validation("addr is required".to_string()));
    }
    if addr.len() > 64 {
        return Err(GhidraError::Validation("addr is too long".to_string()));
    }
    if addr.contains("..") {
        return Err(GhidraError::Validation(
            "addr contains invalid path traversal sequence".to_string(),
        ));
    }
    for c in addr.chars() {
        match c {
            '0'..='9' | 'a'..='f' | 'A'..='F' | 'x' | 'X' | ':' | '_' => {}
            _ => {
                return Err(GhidraError::Validation(
                    "addr contains invalid characters".to_string(),
                ))
            }
        }
    }
    Ok(addr.to_string())
}
