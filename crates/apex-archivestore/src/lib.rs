//! Package `apex-archivestore` stores immutable cold-task packages in S3-compatible storage.

use chrono::Utc;
use hmac::{Hmac, Mac};
mod http_client;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use http_client::{HttpClient, HttpResponse, ParsedUrl};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use std::fmt;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

type HmacSha256 = Hmac<Sha256>;

pub const ARCHIVE_READ_CHUNK_SIZE: usize = 8 << 20;
pub const ARCHIVE_READ_ATTEMPTS: usize = 5;
const MULTIPART_PART_SIZE: usize = 8 << 20;

#[derive(Debug)]
pub enum ArchiveError {
    InvalidStorageBackend,
    InvalidEndpoint,
    InvalidPrefix,
    InvalidBucket,
    IncompleteCredentials,
    InvalidSse,
    KmsRequiresAwsKms,
    InvalidKmsKeyArn,
    NotConfigured,
    OutsideBucket,
    OutsidePrefix,
    InvalidSha256,
    InvalidSize,
    UnconfirmedEncryption,
    SizeOrEtagMismatch,
    ChecksumMismatch,
    InvalidRange,
    RangeExceedsSize,
    Cancelled,
    UnexpectedEof,
    ShortWrite,
    AwsConfig(String),
    Upload(String),
    Inspect(String),
    ReadRange(String),
    ExhaustedRetries {
        start: usize,
        end: usize,
        attempts: usize,
        source: Box<ArchiveError>,
    },
    UploadAndAbort(String, String),
    VerifyAndDelete(String, String),
    Io(std::io::Error),
    Http(String),
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidStorageBackend => write!(f, "ARTEX_ARCHIVE_STORAGE must be local or s3"),
            Self::InvalidEndpoint => write!(f, "archive S3 endpoint must be an HTTPS origin (HTTP allowed only on loopback)"),
            Self::InvalidPrefix => write!(f, "invalid archive S3 prefix"),
            Self::InvalidBucket => write!(f, "a valid archive S3 bucket is required"),
            Self::IncompleteCredentials => write!(f, "archive S3 access key and secret key must both be set when overriding AWS credentials"),
            Self::InvalidSse => write!(f, "archive S3 SSE must be AES256 or aws:kms; encryption cannot be disabled"),
            Self::KmsRequiresAwsKms => write!(f, "archive S3 KMS key requires SSE=aws:kms"),
            Self::InvalidKmsKeyArn => write!(f, "archive S3 KMS key must be a full key ARN, not an alias or bare key ID"),
            Self::NotConfigured => write!(f, "S3 archive storage is not configured"),
            Self::OutsideBucket => write!(f, "archive object is outside the configured bucket"),
            Self::OutsidePrefix => write!(f, "archive object is outside the configured prefix"),
            Self::InvalidSha256 => write!(f, "invalid archive SHA-256"),
            Self::InvalidSize => write!(f, "invalid archive size"),
            Self::UnconfirmedEncryption => write!(f, "remote archive did not confirm the requested server-side encryption; source data retained"),
            Self::SizeOrEtagMismatch => write!(f, "remote archive size mismatch or missing ETag; source data retained"),
            Self::ChecksumMismatch => write!(f, "remote archive size or SHA-256 mismatch; source data retained"),
            Self::InvalidRange => write!(f, "remote archive changed or returned an invalid byte range; source data retained"),
            Self::RangeExceedsSize => write!(f, "remote archive range exceeds its declared size"),
            Self::Cancelled => write!(f, "cancelled"),
            Self::UnexpectedEof => write!(f, "unexpected EOF"),
            Self::ShortWrite => write!(f, "short write"),
            Self::AwsConfig(s) => write!(f, "load archive S3 AWS configuration: {s}"),
            Self::Upload(s) => write!(f, "upload archive: {s}"),
            Self::Inspect(s) => write!(f, "inspect archive: {s}"),
            Self::ReadRange(s) => write!(f, "read archive range: {s}"),
            Self::ExhaustedRetries { start, end, attempts, source } => write!(f, "read archive bytes {start}-{end} after {attempts} attempts: {source}"),
            Self::UploadAndAbort(a, b) => write!(f, "{a}; abort archive multipart upload: {b}"),
            Self::VerifyAndDelete(a, b) => write!(f, "{a}; delete unverified archive: {b}"),
            Self::Io(e) => write!(f, "io error: {e}"),
            Self::Http(s) => write!(f, "http error: {s}"),
        }
    }
}

impl std::error::Error for ArchiveError {}

impl From<std::io::Error> for ArchiveError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub prefix: String,
    pub access_key: String,
    pub secret_key: String,
    pub path_style: bool,
    pub session_token: String,
    pub sse: String,
    pub kms_key_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    pub can_expire: bool,
}

#[derive(Debug, Clone)]
enum CredentialSource {
    Static(Credentials),
    Container {
        uri: String,
        auth_token: Option<String>,
        auth_token_file: Option<String>,
    },
    WebIdentity {
        token_file: String,
        role_arn: String,
        role_session_name: String,
        sts_endpoint: String,
    },
    Imds {
        endpoint: String,
    },
    None,
}

#[derive(Debug, Clone)]
struct CredentialChain {
    source: CredentialSource,
    client: HttpClient,
    cached: Arc<Mutex<Option<Credentials>>>,
}

impl CredentialChain {
    fn from_config_and_env(c: &Config, client: HttpClient) -> Self {
        let explicit = !c.access_key.is_empty() || !c.secret_key.is_empty() || !c.session_token.is_empty();
        if explicit {
            return Self {
                source: CredentialSource::Static(Credentials {
                    access_key_id: c.access_key.clone(),
                    secret_access_key: c.secret_key.clone(),
                    session_token: c.session_token.clone(),
                    can_expire: false,
                }),
                client,
                cached: Arc::new(Mutex::new(None)),
            };
        }

        // 1. Environment variables (standard and alternate AWS_ACCESS_KEY / AWS_SECRET_KEY).
        let env_ak = std::env::var("AWS_ACCESS_KEY_ID")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| std::env::var("AWS_ACCESS_KEY").ok().filter(|s| !s.is_empty()));
        let env_sk = std::env::var("AWS_SECRET_ACCESS_KEY")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| std::env::var("AWS_SECRET_KEY").ok().filter(|s| !s.is_empty()));
        if let (Some(ak), Some(sk)) = (env_ak, env_sk) {
            let st = std::env::var("AWS_SESSION_TOKEN").unwrap_or_default();
            return Self {
                source: CredentialSource::Static(Credentials {
                    access_key_id: ak,
                    secret_access_key: sk,
                    session_token: st,
                    can_expire: false,
                }),
                client,
                cached: Arc::new(Mutex::new(None)),
            };
        }

        // 2. Shared credentials file.
        if let Some(creds) = load_shared_profile_credentials() {
            return Self {
                source: CredentialSource::Static(creds),
                client,
                cached: Arc::new(Mutex::new(None)),
            };
        }

        // 3. ECS container credentials.
        let full_uri = std::env::var("AWS_CONTAINER_CREDENTIALS_FULL_URI")
            .ok()
            .filter(|s| !s.is_empty());
        let rel_uri = std::env::var("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI")
            .ok()
            .filter(|s| !s.is_empty())
            .map(|rel| format!("http://169.254.170.2{rel}"));
        if let Some(uri) = full_uri.or(rel_uri) {
            let auth_token = std::env::var("AWS_CONTAINER_AUTHORIZATION_TOKEN")
                .ok()
                .filter(|s| !s.is_empty());
            let auth_token_file = std::env::var("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE")
                .ok()
                .filter(|s| !s.is_empty());
            return Self {
                source: CredentialSource::Container {
                    uri,
                    auth_token,
                    auth_token_file,
                },
                client,
                cached: Arc::new(Mutex::new(None)),
            };
        }

        // 4. Web identity (STS AssumeRoleWithWebIdentity).
        if let (Ok(token_file), Ok(role_arn)) = (
            std::env::var("AWS_WEB_IDENTITY_TOKEN_FILE"),
            std::env::var("AWS_ROLE_ARN"),
        ) {
            if !token_file.is_empty() && !role_arn.is_empty() {
                let role_session_name = std::env::var("AWS_ROLE_SESSION_NAME")
                    .ok()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "apex-archivestore".to_string());
                let sts_endpoint = std::env::var("AWS_ENDPOINT_URL_STS")
                    .ok()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("https://sts.{}.amazonaws.com", c.region));
                return Self {
                    source: CredentialSource::WebIdentity {
                        token_file,
                        role_arn,
                        role_session_name,
                        sts_endpoint,
                    },
                    client,
                    cached: Arc::new(Mutex::new(None)),
                };
            }
        }

        // 5. IMDSv2.
        let imds_disabled = std::env::var("AWS_EC2_METADATA_DISABLED")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if !imds_disabled {
            let endpoint = std::env::var("AWS_EC2_METADATA_SERVICE_ENDPOINT")
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "http://169.254.169.254".to_string());
            return Self {
                source: CredentialSource::Imds { endpoint },
                client,
                cached: Arc::new(Mutex::new(None)),
            };
        }

        Self {
            source: CredentialSource::None,
            client,
            cached: Arc::new(Mutex::new(None)),
        }
    }

    async fn retrieve(&self) -> Result<Credentials, ArchiveError> {
        if let Some(c) = self.cached.lock().await.clone() {
            return Ok(c);
        }
        let creds = match &self.source {
            CredentialSource::Static(c) => c.clone(),
            CredentialSource::Container {
                uri,
                auth_token,
                auth_token_file,
            } => {
                let url = ParsedUrl::parse(uri).map_err(ArchiveError::AwsConfig)?;
                let mut headers = HeaderMap::new();
                if let Some(tok) = auth_token {
                    headers.insert(
                        HeaderName::from_static("authorization"),
                        HeaderValue::from_str(tok).map_err(|e| ArchiveError::AwsConfig(e.to_string()))?,
                    );
                } else if let Some(path) = auth_token_file {
                    let tok = fs::read_to_string(path)
                        .map_err(|e| ArchiveError::AwsConfig(e.to_string()))?;
                    headers.insert(
                        HeaderName::from_static("authorization"),
                        HeaderValue::from_str(tok.trim()).map_err(|e| ArchiveError::AwsConfig(e.to_string()))?,
                    );
                }
                let resp = self
                    .client
                    .send(Method::GET, &url, &headers, &[], None)
                    .await
                    .map_err(ArchiveError::AwsConfig)?;
                if !resp.status.is_success() {
                    return Err(ArchiveError::AwsConfig(format!(
                        "container credentials status {}",
                        resp.status
                    )));
                }
                let text = String::from_utf8_lossy(&resp.body).into_owned();
                let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| ArchiveError::AwsConfig(e.to_string()))?;
                Credentials {
                    access_key_id: v["AccessKeyId"].as_str().unwrap_or("").to_string(),
                    secret_access_key: v["SecretAccessKey"].as_str().unwrap_or("").to_string(),
                    session_token: v["Token"].as_str().unwrap_or("").to_string(),
                    can_expire: true,
                }
            }
            CredentialSource::WebIdentity {
                token_file,
                role_arn,
                role_session_name,
                sts_endpoint,
            } => {
                let token = fs::read_to_string(token_file)
                    .map_err(|e| ArchiveError::AwsConfig(e.to_string()))?;
                let url = ParsedUrl::parse(sts_endpoint).map_err(ArchiveError::AwsConfig)?;
                let mut headers = HeaderMap::new();
                headers.insert(
                    HeaderName::from_static("content-type"),
                    HeaderValue::from_static("application/x-www-form-urlencoded"),
                );
                let form_body = format!(
                    "Action=AssumeRoleWithWebIdentity&Version=2011-06-15&RoleArn={}&RoleSessionName={}&WebIdentityToken={}",
                    role_arn, role_session_name, token.trim()
                );
                let resp = self
                    .client
                    .send(Method::POST, &url, &headers, form_body.as_bytes(), None)
                    .await
                    .map_err(ArchiveError::AwsConfig)?;
                let text = String::from_utf8_lossy(&resp.body).into_owned();
                let ak = extract_xml_tag(&text, "AccessKeyId")
                    .ok_or_else(|| ArchiveError::AwsConfig("missing AccessKeyId in STS response".into()))?;
                let sk = extract_xml_tag(&text, "SecretAccessKey")
                    .ok_or_else(|| ArchiveError::AwsConfig("missing SecretAccessKey in STS response".into()))?;
                let st = extract_xml_tag(&text, "SessionToken").unwrap_or_default();
                Credentials {
                    access_key_id: ak,
                    secret_access_key: sk,
                    session_token: st,
                    can_expire: true,
                }
            }
            CredentialSource::Imds { endpoint } => {
                let base = endpoint.trim_end_matches('/');
                let mut tok_headers = HeaderMap::new();
                tok_headers.insert(
                    HeaderName::from_static("x-aws-ec2-metadata-token-ttl-seconds"),
                    HeaderValue::from_static("21600"),
                );
                let token_url = ParsedUrl::parse(&format!("{base}/latest/api/token")).map_err(ArchiveError::AwsConfig)?;
                let token_resp = self
                    .client
                    .send(Method::PUT, &token_url, &tok_headers, &[], None)
                    .await
                    .map_err(ArchiveError::AwsConfig)?;
                let imds_token = String::from_utf8_lossy(&token_resp.body).into_owned();
                let mut auth_headers = HeaderMap::new();
                auth_headers.insert(
                    HeaderName::from_static("x-aws-ec2-metadata-token"),
                    HeaderValue::from_str(&imds_token).map_err(|e| ArchiveError::AwsConfig(e.to_string()))?,
                );
                let role_url = ParsedUrl::parse(&format!("{base}/latest/meta-data/iam/security-credentials/")).map_err(ArchiveError::AwsConfig)?;
                let role_resp = self
                    .client
                    .send(Method::GET, &role_url, &auth_headers, &[], None)
                    .await
                    .map_err(ArchiveError::AwsConfig)?;
                let role_name = String::from_utf8_lossy(&role_resp.body);
                let role_name = role_name.lines().next().unwrap_or("").trim();
                let cred_url = ParsedUrl::parse(&format!("{base}/latest/meta-data/iam/security-credentials/{role_name}")).map_err(ArchiveError::AwsConfig)?;
                let cred_resp = self
                    .client
                    .send(Method::GET, &cred_url, &auth_headers, &[], None)
                    .await
                    .map_err(ArchiveError::AwsConfig)?;
                let text = String::from_utf8_lossy(&cred_resp.body).into_owned();
                let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| ArchiveError::AwsConfig(e.to_string()))?;
                Credentials {
                    access_key_id: v["AccessKeyId"].as_str().unwrap_or("").to_string(),
                    secret_access_key: v["SecretAccessKey"].as_str().unwrap_or("").to_string(),
                    session_token: v["Token"].as_str().unwrap_or("").to_string(),
                    can_expire: true,
                }
            }
            CredentialSource::None => {
                return Err(ArchiveError::AwsConfig(
                    "no AWS credentials found".to_string(),
                ));
            }
        };
        *self.cached.lock().await = Some(creds.clone());
        Ok(creds)
    }
}

fn load_shared_profile_credentials() -> Option<Credentials> {
    let path = std::env::var("AWS_SHARED_CREDENTIALS_FILE")
        .ok()
        .filter(|s| !s.is_empty())?;
    let content = fs::read_to_string(path).ok()?;
    let profile = std::env::var("AWS_PROFILE")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("AWS_DEFAULT_PROFILE")
                .ok()
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "default".to_string());

    let mut in_section = false;
    let mut ak = None;
    let mut sk = None;
    let mut st = String::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let sec = line[1..line.len() - 1].trim();
            in_section = sec == profile;
            continue;
        }
        if in_section {
            if let Some((k, v)) = line.split_once('=') {
                let k = k.trim();
                let v = v.trim();
                match k {
                    "aws_access_key_id" => ak = Some(v.to_string()),
                    "aws_secret_access_key" => sk = Some(v.to_string()),
                    "aws_session_token" => st = v.to_string(),
                    _ => {}
                }
            }
        }
    }
    Some(Credentials {
        access_key_id: ak?,
        secret_access_key: sk?,
        session_token: st,
        can_expire: false,
    })
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_string())
}

#[derive(Debug, Clone)]
pub struct Store {
    client: HttpClient,
    creds: CredentialChain,
    endpoint: String,
    region: String,
    bucket: String,
    prefix: String,
    path_style: bool,
    encryption: String,
    kms_key_id: String,
}

impl Store {
    /// Returns `Ok(None)` for the default local backend. A configured but invalid
    /// backend is an error, never a silent fallback to the machine's local disk.
    pub fn from_env() -> Result<Option<Self>, ArchiveError> {
        let backend = std::env::var("ARTEX_ARCHIVE_STORAGE").unwrap_or_default();
        match backend.as_str() {
            "" | "local" => Ok(None),
            "s3" => {
                let cfg = Config {
                    endpoint: std::env::var("ARTEX_ARCHIVE_S3_ENDPOINT").unwrap_or_default(),
                    region: std::env::var("ARTEX_ARCHIVE_S3_REGION").unwrap_or_default(),
                    bucket: std::env::var("ARTEX_ARCHIVE_S3_BUCKET").unwrap_or_default(),
                    prefix: std::env::var("ARTEX_ARCHIVE_S3_PREFIX").unwrap_or_default(),
                    access_key: std::env::var("ARTEX_ARCHIVE_S3_ACCESS_KEY_ID").unwrap_or_default(),
                    secret_key: std::env::var("ARTEX_ARCHIVE_S3_SECRET_ACCESS_KEY")
                        .unwrap_or_default(),
                    path_style: std::env::var("ARTEX_ARCHIVE_S3_PATH_STYLE")
                        .map(|v| v == "true")
                        .unwrap_or(false),
                    session_token: std::env::var("ARTEX_ARCHIVE_S3_SESSION_TOKEN")
                        .unwrap_or_default(),
                    sse: std::env::var("ARTEX_ARCHIVE_S3_SSE").unwrap_or_default(),
                    kms_key_id: std::env::var("ARTEX_ARCHIVE_S3_KMS_KEY_ID").unwrap_or_default(),
                };
                Self::new(cfg).map(Some)
            }
            _ => Err(ArchiveError::InvalidStorageBackend),
        }
    }

    pub fn new(mut c: Config) -> Result<Self, ArchiveError> {
        let parsed = ParsedUrl::parse(&c.endpoint).map_err(|_| ArchiveError::InvalidEndpoint)?;
        let host = parsed.host_str();
        let loopback = host == "localhost"
            || host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .map(|ip| ip.is_loopback())
                .unwrap_or(false);
        let valid_scheme = parsed.scheme == "https" || (parsed.scheme == "http" && loopback);
        if host.is_empty()
            || !parsed.userinfo.is_empty()
            || parsed.query.is_some()
            || parsed.fragment.is_some()
            || (parsed.path != "" && parsed.path != "/")
            || !valid_scheme
        {
            return Err(ArchiveError::InvalidEndpoint);
        }

        c.prefix = c.prefix.trim_matches('/').to_string();
        if c.prefix.is_empty() {
            c.prefix = "artex/tasks".to_string();
        }
        if clean_posix_path(&c.prefix) != c.prefix
            || c.prefix.contains("..")
            || c.prefix.contains(['\\', '?', '#'])
        {
            return Err(ArchiveError::InvalidPrefix);
        }

        if c.bucket.is_empty() || c.bucket.contains(['/', '\\', ':', '@', '?', '#', ' ']) {
            return Err(ArchiveError::InvalidBucket);
        }

        let explicit_creds =
            !c.access_key.is_empty() || !c.secret_key.is_empty() || !c.session_token.is_empty();
        if explicit_creds && (c.access_key.is_empty() || c.secret_key.is_empty()) {
            return Err(ArchiveError::IncompleteCredentials);
        }

        if c.sse.is_empty() {
            c.sse = "AES256".to_string();
        }
        if c.sse != "AES256" && c.sse != "aws:kms" {
            return Err(ArchiveError::InvalidSse);
        }
        if !c.kms_key_id.is_empty() && c.sse != "aws:kms" {
            return Err(ArchiveError::KmsRequiresAwsKms);
        }
        if !c.kms_key_id.is_empty() && !is_valid_kms_key_arn(&c.kms_key_id) {
            return Err(ArchiveError::InvalidKmsKeyArn);
        }

        if c.region.is_empty() {
            c.region = "us-east-1".to_string();
        }

        let ca_bundle = std::env::var("AWS_CA_BUNDLE").ok().filter(|s| !s.is_empty());
        let client = HttpClient::new(ca_bundle.as_deref()).map_err(ArchiveError::AwsConfig)?;

        let creds = CredentialChain::from_config_and_env(&c, client.clone());

        Ok(Self {
            client,
            creds,
            endpoint: c.endpoint.trim_end_matches('/').to_string(),
            region: c.region,
            bucket: c.bucket,
            prefix: format!("{}/", c.prefix),
            path_style: c.path_style,
            encryption: c.sse,
            kms_key_id: c.kms_key_id,
        })
    }

    pub async fn credentials(&self) -> Result<Credentials, ArchiveError> {
        self.creds.retrieve().await
    }

    pub fn uri(&self, task_id: i64, archive_id: i64, checksum: &str) -> String {
        format!(
            "s3://{}/{}task-{task_id}-{archive_id}-{checksum}.tar.zst",
            self.bucket, self.prefix
        )
    }

    fn key(&self, uri: &str) -> Result<String, ArchiveError> {
        let u = ParsedUrl::parse(uri).map_err(|_| ArchiveError::OutsideBucket)?;
        if u.scheme != "s3"
            || u.host_str() != self.bucket.as_str()
            || !u.userinfo.is_empty()
            || u.query.is_some()
            || u.fragment.is_some()
        {
            return Err(ArchiveError::OutsideBucket);
        }
        let key = u.path.trim_start_matches('/');
        if !key.starts_with(&self.prefix)
            || key.len() <= self.prefix.len()
            || clean_posix_path(key) != key
            || key.contains('\\')
        {
            return Err(ArchiveError::OutsidePrefix);
        }
        Ok(key.to_string())
    }

    pub fn validate(store: Option<&Store>, uri: &str) -> Result<(), ArchiveError> {
        let s = store.ok_or(ArchiveError::NotConfigured)?;
        s.key(uri).map(|_| ())
    }

    fn object_url(&self, key: &str, query: Option<&str>) -> Result<ParsedUrl, ArchiveError> {
        let mut url = ParsedUrl::parse(&self.endpoint).map_err(|_| ArchiveError::InvalidEndpoint)?;
        if self.path_style {
            url.path = format!("/{}/{}", self.bucket, key);
        } else {
            url.host = format!("{}.{}", self.bucket, url.host);
            url.path = format!("/{key}");
        }
        url.query = query.map(ToOwned::to_owned);
        Ok(url)
    }

    async fn send_signed(
        &self,
        method: Method,
        key: &str,
        query: Option<&str>,
        extra_headers: HeaderMap,
        body: Vec<u8>,
        timeout: Option<Duration>,
    ) -> Result<HttpResponse, ArchiveError> {
        let creds = self.creds.retrieve().await?;
        let url = self.object_url(key, query)?;
        let mut headers = extra_headers;
        let payload_hash = hex::encode(Sha256::digest(&body));
        let now = Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();

        let host_header = url.host_header();
        headers.insert(
            HeaderName::from_static("host"),
            HeaderValue::from_str(&host_header).map_err(|e| ArchiveError::Http(e.to_string()))?,
        );
        headers.insert(
            HeaderName::from_static("x-amz-date"),
            HeaderValue::from_str(&amz_date).map_err(|e| ArchiveError::Http(e.to_string()))?,
        );
        headers.insert(
            HeaderName::from_static("x-amz-content-sha256"),
            HeaderValue::from_str(&payload_hash).map_err(|e| ArchiveError::Http(e.to_string()))?,
        );
        if !creds.session_token.is_empty() {
            headers.insert(
                HeaderName::from_static("x-amz-security-token"),
                HeaderValue::from_str(&creds.session_token)
                    .map_err(|e| ArchiveError::Http(e.to_string()))?,
            );
        }

        let auth = sign_v4(
            method.as_str(),
            &url,
            &headers,
            &payload_hash,
            &amz_date,
            &date_stamp,
            &self.region,
            &creds.access_key_id,
            &creds.secret_access_key,
        );
        headers.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_str(&auth).map_err(|e| ArchiveError::Http(e.to_string()))?,
        );

        self.client.send(method, &url, &headers, &body, timeout).await.map_err(ArchiveError::Http)
    }

    pub async fn upload(
        &self,
        cancel: &CancellationToken,
        uri: &str,
        filename: &Path,
        checksum: &str,
    ) -> Result<(), ArchiveError> {
        let key = self.key(uri)?;
        validate_sha256_hex(checksum)?;
        let data = fs::read(filename)?;
        let expected_size = data.len();

        let version_id = if expected_size > MULTIPART_PART_SIZE {
            self.upload_multipart(cancel, &key, &data, checksum).await?
        } else {
            self.upload_single(cancel, &key, data, checksum).await?
        };

        let mut sink = std::io::sink();
        if let Err(err) = self
            .read_verified(cancel, &key, &mut sink, checksum, expected_size, true)
            .await
        {
            let query = version_id.as_deref().map(|v| format!("versionId={v}"));
            let del_res = self
                .send_signed(
                    Method::DELETE,
                    &key,
                    query.as_deref(),
                    HeaderMap::new(),
                    Vec::new(),
                    Some(Duration::from_secs(30)),
                )
                .await;
            match del_res {
                Ok(resp) if resp.status.is_success() => return Err(err),
                Ok(resp) => {
                    return Err(ArchiveError::VerifyAndDelete(
                        err.to_string(),
                        format!("status {}", resp.status),
                    ))
                }
                Err(cleanup_err) => {
                    return Err(ArchiveError::VerifyAndDelete(
                        err.to_string(),
                        cleanup_err.to_string(),
                    ))
                }
            }
        }
        Ok(())
    }

    async fn upload_single(
        &self,
        cancel: &CancellationToken,
        key: &str,
        data: Vec<u8>,
        checksum: &str,
    ) -> Result<Option<String>, ArchiveError> {
        if cancel.is_cancelled() {
            return Err(ArchiveError::Cancelled);
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("application/zstd"),
        );
        headers.insert(
            HeaderName::from_static("x-amz-meta-sha256"),
            HeaderValue::from_str(checksum).map_err(|e| ArchiveError::Upload(e.to_string()))?,
        );
        headers.insert(
            HeaderName::from_static("x-amz-server-side-encryption"),
            HeaderValue::from_str(&self.encryption)
                .map_err(|e| ArchiveError::Upload(e.to_string()))?,
        );
        if !self.kms_key_id.is_empty() {
            headers.insert(
                HeaderName::from_static("x-amz-server-side-encryption-aws-kms-key-id"),
                HeaderValue::from_str(&self.kms_key_id)
                    .map_err(|e| ArchiveError::Upload(e.to_string()))?,
            );
        }
        let resp = cancel
            .run_until_cancelled(self.send_signed(Method::PUT, key, None, headers, data, None))
            .await
            .ok_or(ArchiveError::Cancelled)?
            .map_err(|e| ArchiveError::Upload(e.to_string()))?;
        if !resp.status.is_success() {
            return Err(ArchiveError::Upload(format!("status {}", resp.status)));
        }
        let version_id = resp.headers
            .get("x-amz-version-id")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        Ok(version_id)
    }

    async fn upload_multipart(
        &self,
        cancel: &CancellationToken,
        key: &str,
        data: &[u8],
        checksum: &str,
    ) -> Result<Option<String>, ArchiveError> {
        if cancel.is_cancelled() {
            return Err(ArchiveError::Cancelled);
        }
        let mut init_headers = HeaderMap::new();
        init_headers.insert(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("application/zstd"),
        );
        init_headers.insert(
            HeaderName::from_static("x-amz-meta-sha256"),
            HeaderValue::from_str(checksum).map_err(|e| ArchiveError::Upload(e.to_string()))?,
        );
        init_headers.insert(
            HeaderName::from_static("x-amz-server-side-encryption"),
            HeaderValue::from_str(&self.encryption)
                .map_err(|e| ArchiveError::Upload(e.to_string()))?,
        );
        if !self.kms_key_id.is_empty() {
            init_headers.insert(
                HeaderName::from_static("x-amz-server-side-encryption-aws-kms-key-id"),
                HeaderValue::from_str(&self.kms_key_id)
                    .map_err(|e| ArchiveError::Upload(e.to_string()))?,
            );
        }
        let init_resp = cancel
            .run_until_cancelled(self.send_signed(Method::POST, key, Some("uploads"), init_headers, Vec::new(), None))
            .await
            .ok_or(ArchiveError::Cancelled)?
            .map_err(|e| ArchiveError::Upload(e.to_string()))?;
        if !init_resp.status.is_success() {
            return Err(ArchiveError::Upload(format!(
                "initiate multipart status {}",
                init_resp.status
            )));
        }
        let init_xml = String::from_utf8_lossy(&init_resp.body).into_owned();
        let upload_id = extract_xml_tag(&init_xml, "UploadId")
            .ok_or_else(|| ArchiveError::Upload("missing UploadId".into()))?;

        let mut parts_xml = String::from("<CompleteMultipartUpload>");
        let mut upload_err: Option<ArchiveError> = None;

        for (idx, chunk) in data.chunks(MULTIPART_PART_SIZE).enumerate() {
            let part_number = idx + 1;
            let q = format!("partNumber={part_number}&uploadId={upload_id}");
            let Some(res) = cancel
                .run_until_cancelled(self.send_signed(Method::PUT, key, Some(&q), HeaderMap::new(), chunk.to_vec(), None))
                .await
            else {
                upload_err = Some(ArchiveError::Cancelled);
                break;
            };
            match res {
                Ok(resp) if resp.status.is_success() => {
                    let etag = resp.headers
                        .get("etag")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("\"part\"")
                        .to_string();
                    parts_xml.push_str(&format!(
                        "<Part><PartNumber>{part_number}</PartNumber><ETag>{etag}</ETag></Part>"
                    ));
                }
                Ok(resp) => {
                    if cancel.is_cancelled() {
                        upload_err = Some(ArchiveError::Cancelled);
                    } else {
                        upload_err = Some(ArchiveError::Upload(format!(
                            "part {part_number} status {}",
                            resp.status
                        )));
                    }
                    break;
                }
                Err(e) => {
                    upload_err = Some(ArchiveError::Upload(e.to_string()));
                    break;
                }
            }
        }

        if let Some(err) = upload_err {
            let abort_q = format!("uploadId={upload_id}");
            let abort_res = self
                .send_signed(
                    Method::DELETE,
                    key,
                    Some(&abort_q),
                    HeaderMap::new(),
                    Vec::new(),
                    Some(Duration::from_secs(30)),
                )
                .await;
            return match abort_res {
                Ok(resp) if resp.status.is_success() => Err(err),
                Ok(resp) => Err(ArchiveError::UploadAndAbort(
                    err.to_string(),
                    format!("status {}", resp.status),
                )),
                Err(abort_err) => Err(ArchiveError::UploadAndAbort(
                    err.to_string(),
                    abort_err.to_string(),
                )),
            };
        }

        parts_xml.push_str("</CompleteMultipartUpload>");
        let complete_q = format!("uploadId={upload_id}");
        let complete_resp = cancel
            .run_until_cancelled(self.send_signed(
                Method::POST,
                key,
                Some(&complete_q),
                HeaderMap::new(),
                parts_xml.into_bytes(),
                None,
            ))
            .await
            .ok_or(ArchiveError::Cancelled)?
            .map_err(|e| ArchiveError::Upload(e.to_string()))?;
        if !complete_resp.status.is_success() {
            return Err(ArchiveError::Upload(format!(
                "complete multipart status {}",
                complete_resp.status
            )));
        }
        let version_id = complete_resp.headers
            .get("x-amz-version-id")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        Ok(version_id)
    }

    pub async fn read_verified<W: Write>(
        &self,
        cancel: &CancellationToken,
        key: &str,
        out: &mut W,
        checksum: &str,
        expected_size: usize,
        require_encryption: bool,
    ) -> Result<(), ArchiveError> {
        validate_sha256_hex(checksum)?;
        let head_resp = cancel
            .run_until_cancelled(self.send_signed(Method::HEAD, key, None, HeaderMap::new(), Vec::new(), None))
            .await
            .ok_or(ArchiveError::Cancelled)?
            .map_err(|e| ArchiveError::Inspect(e.to_string()))?;
        if !head_resp.status.is_success() {
            return Err(ArchiveError::Inspect(format!("status {}", head_resp.status)));
        }

        let headers = &head_resp.headers;
        if require_encryption {
            let sse = headers
                .get("x-amz-server-side-encryption")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let kms = headers
                .get("x-amz-server-side-encryption-aws-kms-key-id")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let sse_mismatch = sse != self.encryption;
            let kms_mismatch = self.encryption == "aws:kms"
                && (kms.is_empty() || (!self.kms_key_id.is_empty() && kms != self.kms_key_id));
            if sse_mismatch || kms_mismatch {
                return Err(ArchiveError::UnconfirmedEncryption);
            }
        }

        let content_len = headers
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok());
        let etag = headers
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        if content_len != Some(expected_size) || etag.is_empty() {
            return Err(ArchiveError::SizeOrEtagMismatch);
        }

        let mut hasher = Sha256::new();
        let mut offset = 0usize;
        while offset < expected_size {
            let chunk_len = (expected_size - offset).min(ARCHIVE_READ_CHUNK_SIZE);
            let end = offset + chunk_len - 1;
            let data = self
                .read_archive_chunk(cancel, key, &etag, offset, end, expected_size)
                .await?;
            let n = out.write(&data)?;
            if n != data.len() {
                return Err(ArchiveError::ShortWrite);
            }
            hasher.update(&data);
            offset += data.len();
        }
        let actual_hex = hex::encode(hasher.finalize());
        if !actual_hex.eq_ignore_ascii_case(checksum) {
            return Err(ArchiveError::ChecksumMismatch);
        }
        Ok(())
    }

    pub async fn read_archive_chunk(
        &self,
        cancel: &CancellationToken,
        key: &str,
        etag: &str,
        start: usize,
        end: usize,
        total: usize,
    ) -> Result<Vec<u8>, ArchiveError> {
        let mut last_err: Option<ArchiveError> = None;
        for attempt in 0..ARCHIVE_READ_ATTEMPTS {
            if cancel.is_cancelled() {
                return Err(ArchiveError::Cancelled);
            }
            if attempt > 0 {
                let backoff = Duration::from_millis(250u64 << (attempt - 1));
                if cancel.run_until_cancelled(tokio::time::sleep(backoff)).await.is_none() {
                    return Err(ArchiveError::Cancelled);
                }
            }
            match self
                .read_archive_chunk_once(cancel, key, etag, start, end, total)
                .await
            {
                Ok(data) => return Ok(data),
                Err((false, err)) => return Err(err),
                Err((true, err)) => last_err = Some(err),
            }
        }
        Err(ArchiveError::ExhaustedRetries {
            start,
            end,
            attempts: ARCHIVE_READ_ATTEMPTS,
            source: Box::new(last_err.unwrap_or(ArchiveError::UnexpectedEof)),
        })
    }

    async fn read_archive_chunk_once(
        &self,
        cancel: &CancellationToken,
        key: &str,
        etag: &str,
        start: usize,
        end: usize,
        total: usize,
    ) -> Result<Vec<u8>, (bool, ArchiveError)> {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("if-match"),
            HeaderValue::from_str(etag).map_err(|e| (false, ArchiveError::ReadRange(e.to_string())))?,
        );
        headers.insert(
            HeaderName::from_static("range"),
            HeaderValue::from_str(&format!("bytes={start}-{end}"))
                .map_err(|e| (false, ArchiveError::ReadRange(e.to_string())))?,
        );

        let resp = cancel
            .run_until_cancelled(self.send_signed(
                Method::GET,
                key,
                None,
                headers,
                Vec::new(),
                Some(Duration::from_secs(120)),
            ))
            .await
            .ok_or((false, ArchiveError::Cancelled))?
            .map_err(|e| (true, ArchiveError::ReadRange(e.to_string())))?;

        let status = resp.status;
        if status != StatusCode::PARTIAL_CONTENT && !status.is_success() {
            let retryable = matches!(
                status,
                StatusCode::TOO_MANY_REQUESTS
                    | StatusCode::INTERNAL_SERVER_ERROR
                    | StatusCode::BAD_GATEWAY
                    | StatusCode::SERVICE_UNAVAILABLE
                    | StatusCode::GATEWAY_TIMEOUT
            );
            return Err((retryable, ArchiveError::ReadRange(format!("status {status}"))));
        }

        let want = end - start + 1;
        let resp_etag = resp.headers
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let resp_range = resp.headers
            .get("content-range")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let resp_len = resp.headers
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok());

        if resp_etag != etag
            || resp_range != format!("bytes {start}-{end}/{total}")
            || resp_len != Some(want)
        {
            return Err((false, ArchiveError::InvalidRange));
        }

        let bytes = resp.body;
        if bytes.len() < want {
            return Err((true, ArchiveError::UnexpectedEof));
        }
        if bytes.len() != want {
            return Err((false, ArchiveError::RangeExceedsSize));
        }
        Ok(bytes.to_vec())
    }

    pub async fn download(
        &self,
        cancel: &CancellationToken,
        uri: &str,
        filename: &Path,
        checksum: &str,
        size: usize,
    ) -> Result<(), ArchiveError> {
        let key = self.key(uri)?;
        if size == 0 {
            return Err(ArchiveError::InvalidSize);
        }
        let mut f: File = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(filename)?;

        let res = self
            .read_verified(cancel, &key, &mut f, checksum, size, false)
            .await;
        let sync_res = if res.is_ok() { f.sync_all() } else { Ok(()) };
        drop(f);
        if res.is_err() || sync_res.is_err() {
            let _ = fs::remove_file(filename);
        }
        res?;
        sync_res?;
        Ok(())
    }

    pub async fn delete(&self, uri: &str) -> Result<(), ArchiveError> {
        let key = self.key(uri)?;
        let resp = self
            .send_signed(Method::DELETE, &key, None, HeaderMap::new(), Vec::new(), None)
            .await?;
        if !resp.status.is_success() {
            return Err(ArchiveError::Http(format!("delete status {}", resp.status)));
        }
        Ok(())
    }
}

fn validate_sha256_hex(checksum: &str) -> Result<(), ArchiveError> {
    let decoded = hex::decode(checksum).map_err(|_| ArchiveError::InvalidSha256)?;
    if decoded.len() != 32 {
        return Err(ArchiveError::InvalidSha256);
    }
    Ok(())
}

fn is_valid_kms_key_arn(arn: &str) -> bool {
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    if parts.len() != 6 {
        return false;
    }
    parts[0] == "arn"
        && !parts[1].is_empty()
        && parts[2] == "kms"
        && !parts[3].is_empty()
        && !parts[4].is_empty()
        && parts[5].starts_with("key/")
        && parts[5].len() > "key/".len()
}

fn clean_posix_path(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !parts.is_empty() {
                    parts.pop();
                } else {
                    parts.push("..");
                }
            }
            _ => parts.push(seg),
        }
    }
    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

#[allow(clippy::too_many_arguments)]
fn sign_v4(
    method: &str,
    url: &ParsedUrl,
    headers: &HeaderMap,
    payload_hash: &str,
    amz_date: &str,
    date_stamp: &str,
    region: &str,
    access_key: &str,
    secret_key: &str,
) -> String {
    let canonical_uri = if url.path.is_empty() {
        "/"
    } else {
        &url.path
    };
    let mut query_pairs: Vec<(String, String)> = url.query_pairs();
    query_pairs.sort();
    let canonical_query = query_pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let mut header_map: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in headers {
        if let Ok(val) = v.to_str() {
            header_map.insert(k.as_str().to_ascii_lowercase(), val.trim().to_string());
        }
    }
    let mut canonical_headers = String::new();
    let mut signed_headers = Vec::new();
    for (k, v) in &header_map {
        canonical_headers.push_str(&format!("{k}:{v}\n"));
        signed_headers.push(k.as_str());
    }
    let signed_headers_str = signed_headers.join(";");

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers_str}\n{payload_hash}"
    );
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );

    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers_str}, Signature={signature}"
    )
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC can take key of any size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
    use std::sync::Mutex as StdMutex;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    static ENV_LOCK: StdMutex<()> = StdMutex::new(());

    #[derive(Debug, Clone)]
    struct TestReq {
        method: String,
        path: String,
        query: HashMap<String, String>,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }

    #[derive(Debug, Clone)]
    struct TestResp {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        truncate_after: Option<usize>,
    }

    impl TestResp {
        fn ok(body: impl Into<Vec<u8>>) -> Self {
            Self {
                status: 200,
                headers: Vec::new(),
                body: body.into(),
                truncate_after: None,
            }
        }
        fn status(status: u16) -> Self {
            Self {
                status,
                headers: Vec::new(),
                body: Vec::new(),
                truncate_after: None,
            }
        }
        fn with_header(mut self, k: &str, v: &str) -> Self {
            self.headers.push((k.to_string(), v.to_string()));
            self
        }
    }

    async fn spawn_mock_server<F>(handler: F) -> (String, tokio::task::JoinHandle<()>)
    where
        F: Fn(TestReq) -> TestResp + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = handler.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 8192];
                    let header_end;
                    loop {
                        let n = match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let mut lines = header_str.split("\r\n");
                    let req_line = lines.next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let target = parts.next().unwrap_or("/");
                    let (path, query_str) = target.split_once('?').unwrap_or((target, ""));
                    let mut query = HashMap::new();
                    if !query_str.is_empty() {
                        for pair in query_str.split('&') {
                            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                            query.insert(k.to_string(), v.to_string());
                        }
                    }
                    let mut headers = HashMap::new();
                    let mut content_length = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let kl = k.trim().to_ascii_lowercase();
                            let vv = v.trim().to_string();
                            if kl == "content-length" {
                                content_length = vv.parse().unwrap_or(0);
                            }
                            headers.insert(kl, vv);
                        }
                    }
                    let mut body = buf[header_end..].to_vec();
                    while body.len() < content_length {
                        let n = match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        body.extend_from_slice(&tmp[..n]);
                    }
                    body.truncate(content_length);

                    let resp = handler(TestReq {
                        method: method.clone(),
                        path: path.to_string(),
                        query,
                        headers,
                        body,
                    });
                    let mut raw = format!("HTTP/1.1 {} OK\r\n", resp.status);
                    let mut has_cl = false;
                    for (k, v) in &resp.headers {
                        if k.eq_ignore_ascii_case("content-length") {
                            has_cl = true;
                        }
                        raw.push_str(&format!("{k}: {v}\r\n"));
                    }
                    if !has_cl && method != "HEAD" {
                        raw.push_str(&format!("Content-Length: {}\r\n", resp.body.len()));
                    }
                    raw.push_str("Connection: close\r\n\r\n");
                    let _ = stream.write_all(raw.as_bytes()).await;
                    if method != "HEAD" {
                        let to_send = match resp.truncate_after {
                            Some(n) => &resp.body[..n.min(resp.body.len())],
                            None => &resp.body[..],
                        };
                        let _ = stream.write_all(to_send).await;
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });
        (format!("http://{addr}"), handle)
    }

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    fn clear_archive_env() {
        for key in [
            "ARTEX_ARCHIVE_STORAGE",
            "ARTEX_ARCHIVE_S3_ENDPOINT",
            "ARTEX_ARCHIVE_S3_REGION",
            "ARTEX_ARCHIVE_S3_BUCKET",
            "ARTEX_ARCHIVE_S3_PREFIX",
            "ARTEX_ARCHIVE_S3_ACCESS_KEY_ID",
            "ARTEX_ARCHIVE_S3_SECRET_ACCESS_KEY",
            "ARTEX_ARCHIVE_S3_PATH_STYLE",
            "ARTEX_ARCHIVE_S3_SESSION_TOKEN",
            "ARTEX_ARCHIVE_S3_SSE",
            "ARTEX_ARCHIVE_S3_KMS_KEY_ID",
        ] {
            std::env::remove_var(key);
        }
    }

    fn isolate_aws_credentials(dir: &Path) {
        for key in [
            "AWS_ACCESS_KEY_ID",
            "AWS_ACCESS_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SECRET_KEY",
            "AWS_SESSION_TOKEN",
            "AWS_PROFILE",
            "AWS_DEFAULT_PROFILE",
            "AWS_ROLE_ARN",
            "AWS_ROLE_SESSION_NAME",
            "AWS_WEB_IDENTITY_TOKEN_FILE",
            "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
            "AWS_CONTAINER_CREDENTIALS_FULL_URI",
            "AWS_CONTAINER_AUTHORIZATION_TOKEN",
            "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
            "AWS_EC2_METADATA_SERVICE_ENDPOINT",
            "AWS_EC2_METADATA_SERVICE_ENDPOINT_MODE",
            "AWS_ENDPOINT_URL_STS",
            "AWS_CA_BUNDLE",
        ] {
            std::env::remove_var(key);
        }
        std::env::set_var("AWS_SHARED_CREDENTIALS_FILE", dir.join("credentials"));
        std::env::set_var("AWS_CONFIG_FILE", dir.join("config"));
        std::env::set_var("AWS_EC2_METADATA_DISABLED", "true");
    }

    fn serve_archive_range(req: &TestReq, data: &[u8]) -> TestResp {
        let range = req.headers.get("range").map(String::as_str).unwrap_or("");
        let parsed = range.strip_prefix("bytes=").and_then(|r| {
            let (s, e) = r.split_once('-')?;
            Some((s.parse::<usize>().ok()?, e.parse::<usize>().ok()?))
        });
        let Some((start, end)) = parsed else {
            return TestResp::status(416);
        };
        if end < start || end >= data.len() {
            return TestResp::status(416);
        }
        if req.headers.get("if-match").map(String::as_str) != Some("\"test-etag\"") {
            return TestResp::status(412);
        }
        TestResp {
            status: 206,
            headers: vec![
                ("ETag".into(), "\"test-etag\"".into()),
                ("Content-Length".into(), (end - start + 1).to_string()),
                (
                    "Content-Range".into(),
                    format!("bytes {start}-{end}/{}", data.len()),
                ),
            ],
            body: data[start..=end].to_vec(),
            truncate_after: None,
        }
    }

    #[test]
    fn test_archive_storage_environment() {
        let _g = ENV_LOCK.lock().unwrap();
        clear_archive_env();
        for backend in ["", "local"] {
            std::env::set_var("ARTEX_ARCHIVE_STORAGE", backend);
            let store = Store::from_env().unwrap();
            assert!(store.is_none());
        }
        for backend in ["unknown", "s3"] {
            std::env::set_var("ARTEX_ARCHIVE_STORAGE", backend);
            assert!(Store::from_env().is_err());
        }
        std::env::set_var("ARTEX_ARCHIVE_STORAGE", "s3");
        std::env::set_var("ARTEX_ARCHIVE_S3_ENDPOINT", "http://127.0.0.1:9000");
        std::env::set_var("ARTEX_ARCHIVE_S3_BUCKET", "test-bucket");
        std::env::set_var("ARTEX_ARCHIVE_S3_ACCESS_KEY_ID", "test-key");
        std::env::set_var("ARTEX_ARCHIVE_S3_SECRET_ACCESS_KEY", "test-secret");
        std::env::set_var("ARTEX_ARCHIVE_S3_PATH_STYLE", "true");
        let store = Store::from_env().unwrap().unwrap();
        assert_eq!(
            store.uri(1, 2, "checksum"),
            "s3://test-bucket/artex/tasks/task-1-2-checksum.tar.zst"
        );
        std::env::remove_var("ARTEX_ARCHIVE_S3_SECRET_ACCESS_KEY");
        assert!(Store::from_env().is_err());
        clear_archive_env();
    }

    #[test]
    fn test_archive_endpoint_validation() {
        let mut config = Config {
            bucket: "test".into(),
            access_key: "test-key".into(),
            secret_key: "test-secret".into(),
            ..Default::default()
        };
        for endpoint in [
            "https://objects.example.test",
            "http://127.0.0.1:9000",
            "http://127.0.0.2:9000",
            "http://[::1]:9000",
            "http://localhost:9000",
        ] {
            config.endpoint = endpoint.into();
            assert!(Store::new(config.clone()).is_ok(), "rejected {endpoint}");
        }
        for endpoint in [
            "http://objects.example.test",
            "https://user:test-secret@objects.example.test",
            "https://objects.example.test/bucket",
            "https://objects.example.test?token=test-secret",
            "https://objects.example.test#fragment",
        ] {
            config.endpoint = endpoint.into();
            let err = Store::new(config.clone()).unwrap_err();
            assert!(!err.to_string().contains("test-secret"));
        }
    }

    #[test]
    fn test_archive_encryption_configuration() {
        let mut c = Config {
            endpoint: "https://objects.example.test".into(),
            bucket: "test".into(),
            access_key: "test".into(),
            secret_key: "test".into(),
            ..Default::default()
        };
        for mode in ["none", "invalid"] {
            c.sse = mode.into();
            assert!(Store::new(c.clone()).is_err());
        }
        c.sse = "AES256".into();
        c.kms_key_id = "alias/archive".into();
        assert!(Store::new(c.clone()).is_err());

        c.sse = "aws:kms".into();
        for key in [
            "alias/archive",
            "bare-key-id",
            "arn:aws:kms:us-east-1:123456789012:alias/archive",
        ] {
            c.kms_key_id = key.into();
            assert!(Store::new(c.clone()).is_err(), "accepted {key}");
        }
        c.kms_key_id = "arn:aws:kms:us-east-1:123456789012:key/test-key".into();
        assert!(Store::new(c).is_ok());
    }

    #[test]
    fn test_archive_credential_chain() { block_on(async {
        let _g = ENV_LOCK.lock().unwrap();
        let tmp = TempDir::new().unwrap();
        for mode in ["explicit-session", "environment", "shared-profile", "ecs", "imds"] {
            isolate_aws_credentials(tmp.path());
            let mut c = Config {
                endpoint: "https://objects.example.test".into(),
                bucket: "test".into(),
                ..Default::default()
            };
            let mut _srv_handle = None;
            match mode {
                "explicit-session" => {
                    std::env::set_var("AWS_ACCESS_KEY_ID", "other-key");
                    std::env::set_var("AWS_SECRET_ACCESS_KEY", "other-secret");
                    c.access_key = "fixture-key".into();
                    c.secret_key = "fixture-secret".into();
                    c.session_token = "fixture-session".into();
                }
                "environment" => {
                    std::env::set_var("AWS_ACCESS_KEY_ID", "fixture-key");
                    std::env::set_var("AWS_SECRET_ACCESS_KEY", "fixture-secret");
                    std::env::set_var("AWS_SESSION_TOKEN", "fixture-session");
                }
                "shared-profile" => {
                    std::env::set_var("AWS_PROFILE", "archive");
                    let data = "[archive]\naws_access_key_id=fixture-key\naws_secret_access_key=fixture-secret\naws_session_token=fixture-session\n";
                    fs::write(std::env::var("AWS_SHARED_CREDENTIALS_FILE").unwrap(), data).unwrap();
                }
                "ecs" | "imds" => {
                    let is_imds = mode == "imds";
                    let (url, h) = spawn_mock_server(move |req| {
                        if is_imds {
                            match req.path.as_str() {
                                "/latest/api/token" => {
                                    assert_eq!(req.method, "PUT");
                                    return TestResp::ok("fixture-imds-token");
                                }
                                "/latest/meta-data/iam/security-credentials/" => {
                                    assert_eq!(
                                        req.headers.get("x-aws-ec2-metadata-token").map(String::as_str),
                                        Some("fixture-imds-token")
                                    );
                                    return TestResp::ok("archive-role");
                                }
                                "/latest/meta-data/iam/security-credentials/archive-role" => {
                                    assert_eq!(
                                        req.headers.get("x-aws-ec2-metadata-token").map(String::as_str),
                                        Some("fixture-imds-token")
                                    );
                                }
                                _ => return TestResp::status(404),
                            }
                        } else {
                            assert_eq!(
                                req.headers.get("authorization").map(String::as_str),
                                Some("fixture-container-token")
                            );
                        }
                        TestResp::ok(
                            r#"{"Code":"Success","AccessKeyId":"fixture-key","SecretAccessKey":"fixture-secret","Token":"fixture-session"}"#,
                        )
                    })
                    .await;
                    _srv_handle = Some(h);
                    if is_imds {
                        std::env::set_var("AWS_EC2_METADATA_DISABLED", "false");
                        std::env::set_var("AWS_EC2_METADATA_SERVICE_ENDPOINT", url);
                    } else {
                        std::env::set_var(
                            "AWS_CONTAINER_CREDENTIALS_FULL_URI",
                            format!("{url}/credentials"),
                        );
                        std::env::set_var(
                            "AWS_CONTAINER_AUTHORIZATION_TOKEN",
                            "fixture-container-token",
                        );
                    }
                }
                _ => unreachable!(),
            }
            let store = Store::new(c).unwrap();
            let creds = store.credentials().await.unwrap();
            assert_eq!(creds.access_key_id, "fixture-key");
            assert_eq!(creds.secret_access_key, "fixture-secret");
            assert_eq!(creds.session_token, "fixture-session");
            if mode == "imds" || mode == "ecs" {
                assert!(creds.can_expire);
            }
            if let Some(h) = _srv_handle {
                h.abort();
            }
        }
        isolate_aws_credentials(tmp.path());
    }) }

    #[test]
    fn test_archive_incomplete_credential_override() {
        let _g = ENV_LOCK.lock().unwrap();
        let tmp = TempDir::new().unwrap();
        isolate_aws_credentials(tmp.path());
        std::env::set_var("AWS_ACCESS_KEY_ID", "valid-ambient-key");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "valid-ambient-secret");
        for c in [
            Config {
                access_key: "private-value".into(),
                endpoint: "https://objects.example.test".into(),
                bucket: "test".into(),
                ..Default::default()
            },
            Config {
                secret_key: "private-value".into(),
                endpoint: "https://objects.example.test".into(),
                bucket: "test".into(),
                ..Default::default()
            },
            Config {
                session_token: "private-value".into(),
                endpoint: "https://objects.example.test".into(),
                bucket: "test".into(),
                ..Default::default()
            },
        ] {
            let err = Store::new(c).unwrap_err();
            assert!(!err.to_string().contains("private-value"));
        }
    }

    #[test]
    fn test_review318_credentials_survive_env_scrub() { block_on(async {
        let _g = ENV_LOCK.lock().unwrap();
        let tmp = TempDir::new().unwrap();
        let scrubbed = [
            "AWS_ACCESS_KEY_ID",
            "AWS_ACCESS_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SECRET_KEY",
            "AWS_SESSION_TOKEN",
            "AWS_CONTAINER_CREDENTIALS_FULL_URI",
            "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
            "AWS_CONTAINER_AUTHORIZATION_TOKEN",
            "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
            "AWS_WEB_IDENTITY_TOKEN_FILE",
            "AWS_ROLE_ARN",
        ];
        for mode in [
            "environment",
            "environment-alternate-names",
            "container",
            "web-identity",
        ] {
            clear_archive_env();
            isolate_aws_credentials(tmp.path());
            let env_scrubbed = Arc::new(AtomicBool::new(false));
            let fetched_after_scrub = Arc::new(AtomicI32::new(0));
            let env_scrubbed_c = env_scrubbed.clone();
            let fetched_c = fetched_after_scrub.clone();
            let is_container = mode == "container";
            let (provider_url, ph) = spawn_mock_server(move |req| {
                if env_scrubbed_c.load(Ordering::SeqCst) {
                    fetched_c.fetch_add(1, Ordering::SeqCst);
                }
                if is_container {
                    assert_eq!(
                        req.headers.get("authorization").map(String::as_str),
                        Some("fixture-container-token")
                    );
                    return TestResp::ok(
                        r#"{"AccessKeyId":"fixture-key","SecretAccessKey":"fixture-secret","Token":"fixture-session"}"#,
                    );
                }
                TestResp::ok(
                    r#"<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>fixture-key</AccessKeyId><SecretAccessKey>fixture-secret</SecretAccessKey><SessionToken>fixture-session</SessionToken></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>"#,
                )
                .with_header("Content-Type", "text/xml")
            })
            .await;

            match mode {
                "environment" => {
                    std::env::set_var("AWS_ACCESS_KEY_ID", "fixture-key");
                    std::env::set_var("AWS_SECRET_ACCESS_KEY", "fixture-secret");
                    std::env::set_var("AWS_SESSION_TOKEN", "fixture-session");
                }
                "environment-alternate-names" => {
                    std::env::set_var("AWS_ACCESS_KEY", "fixture-key");
                    std::env::set_var("AWS_SECRET_KEY", "fixture-secret");
                    std::env::set_var("AWS_SESSION_TOKEN", "fixture-session");
                }
                "container" => {
                    std::env::set_var(
                        "AWS_CONTAINER_CREDENTIALS_FULL_URI",
                        format!("{provider_url}/credentials"),
                    );
                    std::env::set_var(
                        "AWS_CONTAINER_AUTHORIZATION_TOKEN",
                        "fixture-container-token",
                    );
                }
                "web-identity" => {
                    let token_file = tmp.path().join("token");
                    fs::write(&token_file, "fixture-web-identity-token").unwrap();
                    std::env::set_var("AWS_WEB_IDENTITY_TOKEN_FILE", &token_file);
                    std::env::set_var("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/archive");
                    std::env::set_var("AWS_ENDPOINT_URL_STS", &provider_url);
                }
                _ => unreachable!(),
            }

            let auth_seen = Arc::new(StdMutex::new(String::new()));
            let token_seen = Arc::new(StdMutex::new(String::new()));
            let auth_c = auth_seen.clone();
            let token_c = token_seen.clone();
            let (objects_url, oh) = spawn_mock_server(move |req| {
                assert_eq!(req.method, "HEAD");
                *auth_c.lock().unwrap() = req
                    .headers
                    .get("authorization")
                    .cloned()
                    .unwrap_or_default();
                *token_c.lock().unwrap() = req
                    .headers
                    .get("x-amz-security-token")
                    .cloned()
                    .unwrap_or_default();
                TestResp::status(404)
            })
            .await;

            std::env::set_var("ARTEX_ARCHIVE_STORAGE", "s3");
            std::env::set_var("ARTEX_ARCHIVE_S3_ENDPOINT", &objects_url);
            std::env::set_var("ARTEX_ARCHIVE_S3_REGION", "us-east-1");
            std::env::set_var("ARTEX_ARCHIVE_S3_BUCKET", "fixture");
            std::env::set_var("ARTEX_ARCHIVE_S3_PATH_STYLE", "true");
            let store = Store::from_env().unwrap().unwrap();

            for k in scrubbed {
                std::env::remove_var(k);
            }
            env_scrubbed.store(true, Ordering::SeqCst);

            let checksum = "a".repeat(64);
            let cancel = CancellationToken::new();
            let res = store
                .download(
                    &cancel,
                    &store.uri(1, 2, &checksum),
                    &tmp.path().join(format!("probe-{mode}")),
                    &checksum,
                    1,
                )
                .await;
            assert!(res.is_err());

            let got = auth_seen.lock().unwrap().clone();
            assert!(got.contains("Credential=fixture-key/") && got.contains("Signature="));
            assert_eq!(*token_seen.lock().unwrap(), "fixture-session");
            if mode == "container" || mode == "web-identity" {
                assert!(fetched_after_scrub.load(Ordering::SeqCst) > 0);
            }
            ph.abort();
            oh.abort();
        }
        clear_archive_env();
    }) }

    #[test]
    fn test_s3_round_trip_and_integrity() { block_on(async {
        for sse in ["AES256", "aws:kms"] {
            let kms = if sse == "aws:kms" {
                "arn:aws:kms:us-east-1:123456789012:key/test-key"
            } else {
                ""
            };
            for size in [1024usize, 10 << 20] {
                let object = Arc::new(StdMutex::new(Vec::<u8>::new()));
                let parts = Arc::new(StdMutex::new(BTreeMap::<usize, Vec<u8>>::new()));
                let corrupt = Arc::new(AtomicBool::new(false));
                let multipart = Arc::new(AtomicBool::new(false));

                let obj_c = object.clone();
                let parts_c = parts.clone();
                let corrupt_c = corrupt.clone();
                let multipart_c = multipart.clone();
                let sse_s = sse.to_string();
                let kms_s = kms.to_string();

                let (url, h) = spawn_mock_server(move |req| {
                    if (req.method == "PUT" && !req.query.contains_key("partNumber"))
                        || (req.method == "POST" && req.query.contains_key("uploads"))
                    {
                        assert_eq!(
                            req.headers.get("x-amz-server-side-encryption").map(String::as_str),
                            Some(sse_s.as_str())
                        );
                        let got_kms = req
                            .headers
                            .get("x-amz-server-side-encryption-aws-kms-key-id")
                            .map(String::as_str)
                            .unwrap_or("");
                        assert_eq!(got_kms, kms_s);
                    }
                    if req.method == "HEAD" {
                        assert!(!req.headers.contains_key("x-amz-server-side-encryption"));
                    }
                    if req.method == "POST" && req.query.contains_key("uploads") {
                        multipart_c.store(true, Ordering::SeqCst);
                        return TestResp::ok(
                            "<InitiateMultipartUploadResult><UploadId>test-upload</UploadId></InitiateMultipartUploadResult>",
                        )
                        .with_header("ETag", "\"test-etag\"");
                    }
                    if req.method == "PUT" && req.query.contains_key("partNumber") {
                        let n: usize = req.query["partNumber"].parse().unwrap();
                        parts_c.lock().unwrap().insert(n, req.body);
                        return TestResp::status(200).with_header("ETag", "\"test-etag\"");
                    }
                    if req.method == "POST" && req.query.contains_key("uploadId") {
                        let mut obj = obj_c.lock().unwrap();
                        let p = parts_c.lock().unwrap();
                        for v in p.values() {
                            obj.extend_from_slice(v);
                        }
                        return TestResp::ok("<CompleteMultipartUploadResult><ETag>test-etag</ETag></CompleteMultipartUploadResult>")
                            .with_header("ETag", "\"test-etag\"");
                    }
                    if req.method == "PUT" {
                        *obj_c.lock().unwrap() = req.body;
                        return TestResp::status(200).with_header("ETag", "\"test-etag\"");
                    }
                    if req.method == "HEAD" {
                        let len = obj_c.lock().unwrap().len();
                        let mut r = TestResp::status(200)
                            .with_header("ETag", "\"test-etag\"")
                            .with_header("Content-Length", &len.to_string())
                            .with_header("X-Amz-Server-Side-Encryption", &sse_s);
                        if !kms_s.is_empty() {
                            r = r.with_header("X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id", &kms_s);
                        }
                        return r;
                    }
                    if req.method == "GET" {
                        let mut data = obj_c.lock().unwrap().clone();
                        if corrupt_c.load(Ordering::SeqCst) {
                            data[0] ^= 0xff;
                        }
                        return serve_archive_range(&req, &data);
                    }
                    if req.method == "DELETE" {
                        obj_c.lock().unwrap().clear();
                        return TestResp::status(204);
                    }
                    TestResp::status(400)
                })
                .await;

                let store = Store::new(Config {
                    endpoint: url,
                    bucket: "test-bucket".into(),
                    prefix: "test/tasks".into(),
                    access_key: "test".into(),
                    secret_key: "test".into(),
                    path_style: true,
                    sse: sse.into(),
                    kms_key_id: kms.into(),
                    ..Default::default()
                })
                .unwrap();

                let data = vec![0x42u8; size];
                let checksum = hex::encode(Sha256::digest(&data));
                let tmp = TempDir::new().unwrap();
                let source = tmp.path().join("source");
                fs::write(&source, &data).unwrap();
                let uri = store.uri(1, 2, &checksum);
                let cancel = CancellationToken::new();

                store.upload(&cancel, &uri, &source, &checksum).await.unwrap();
                assert_eq!(multipart.load(Ordering::SeqCst), size > 8 << 20);

                let dest = tmp.path().join("download");
                store
                    .download(&cancel, &uri, &dest, &checksum, size)
                    .await
                    .unwrap();
                assert_eq!(fs::read(&dest).unwrap(), data);

                corrupt.store(true, Ordering::SeqCst);
                let bad = tmp.path().join("bad");
                assert!(store
                    .download(&cancel, &uri, &bad, &checksum, size)
                    .await
                    .is_err());
                assert!(!bad.exists());
                assert!(store.upload(&cancel, &uri, &source, &checksum).await.is_err());
                store.delete(&uri).await.unwrap();
                h.abort();
            }
        }
    }) }

    #[test]
    fn test_s3_readback_retries_interrupted_range() { block_on(async {
        let mut data = vec![0x42u8; ARCHIVE_READ_CHUNK_SIZE];
        data.extend(vec![0x73u8; 1024]);
        let data_c = data.clone();
        let ranges = Arc::new(StdMutex::new(Vec::<String>::new()));
        let ranges_c = ranges.clone();

        let (url, h) = spawn_mock_server(move |req| {
            if req.method == "HEAD" {
                return TestResp::status(200)
                    .with_header("ETag", "\"test-etag\"")
                    .with_header("Content-Length", &data_c.len().to_string());
            }
            let mut r = ranges_c.lock().unwrap();
            let range = req.headers.get("range").cloned().unwrap_or_default();
            r.push(range);
            if r.len() == 2 {
                return TestResp {
                    status: 206,
                    headers: vec![
                        ("ETag".into(), "\"test-etag\"".into()),
                        (
                            "Content-Length".into(),
                            (data_c.len() - ARCHIVE_READ_CHUNK_SIZE).to_string(),
                        ),
                        (
                            "Content-Range".into(),
                            format!(
                                "bytes {ARCHIVE_READ_CHUNK_SIZE}-{}/{}",
                                data_c.len() - 1,
                                data_c.len()
                            ),
                        ),
                    ],
                    body: data_c[ARCHIVE_READ_CHUNK_SIZE..ARCHIVE_READ_CHUNK_SIZE + 128].to_vec(),
                    truncate_after: Some(64),
                };
            }
            serve_archive_range(&req, &data_c)
        })
        .await;

        let store = Store::new(Config {
            endpoint: url,
            bucket: "test-bucket".into(),
            prefix: "test/tasks".into(),
            access_key: "test".into(),
            secret_key: "test".into(),
            path_style: true,
            ..Default::default()
        })
        .unwrap();
        let checksum = hex::encode(Sha256::digest(&data));
        let tmp = TempDir::new().unwrap();
        let dest = tmp.path().join("archive");
        let cancel = CancellationToken::new();
        store
            .download(&cancel, &store.uri(1, 2, &checksum), &dest, &checksum, data.len())
            .await
            .unwrap();
        assert_eq!(fs::read(&dest).unwrap(), data);
        let r = ranges.lock().unwrap();
        assert_eq!(r.len(), 3);
        assert_eq!(r[1], r[2]);
        h.abort();
    }) }

    #[test]
    fn test_s3_rejects_foreign_locations() { block_on(async {
        let s = Store::new(Config {
            endpoint: "https://sfo3.digitaloceanspaces.com".into(),
            bucket: "allowed".into(),
            prefix: "archives/tasks".into(),
            access_key: "test".into(),
            secret_key: "test".into(),
            ..Default::default()
        })
        .unwrap();
        for uri in [
            "s3://other/archives/tasks/a",
            "s3://allowed/archives/other/a",
            "s3://allowed/archives/tasks/../a",
            "s3://allowed/archives/tasks/%2e%2e/a",
            "s3://allowed/archives/tasks/a?secret=x",
            "s3://user@allowed/archives/tasks/a",
            "file:///etc/passwd",
        ] {
            assert!(Store::validate(Some(&s), uri).is_err(), "accepted {uri}");
        }
        assert!(Store::validate(None, "s3://allowed/archives/tasks/a").is_err());
    }) }

    #[test]
    fn test_s3_verification_failure_cleans_uploaded_version() { block_on(async {
        for failure in ["wrong-kms", "checksum", "cancelled", "delete-denied"] {
            let data = b"private archive".to_vec();
            let checksum = hex::encode(Sha256::digest(&data));
            let tmp = TempDir::new().unwrap();
            let source = tmp.path().join("source");
            fs::write(&source, &data).unwrap();

            let cancel = CancellationToken::new();
            let cancel_c = cancel.clone();
            let present = Arc::new(AtomicBool::new(false));
            let deleted = Arc::new(AtomicBool::new(false));
            let present_c = present.clone();
            let deleted_c = deleted.clone();
            let data_c = data.clone();
            let failure_s = failure.to_string();

            let (url, h) = spawn_mock_server(move |req| match req.method.as_str() {
                "PUT" => {
                    present_c.store(true, Ordering::SeqCst);
                    TestResp::status(200).with_header("X-Amz-Version-Id", "uploaded-version")
                }
                "HEAD" => {
                    let kms = if failure_s == "wrong-kms" {
                        "arn:aws:kms:us-east-1:123456789012:key/different"
                    } else {
                        "arn:aws:kms:us-east-1:123456789012:key/expected"
                    };
                    if failure_s == "cancelled" {
                        cancel_c.cancel();
                    }
                    TestResp::status(200)
                        .with_header("ETag", "\"test-etag\"")
                        .with_header("Content-Length", &data_c.len().to_string())
                        .with_header("X-Amz-Server-Side-Encryption", "aws:kms")
                        .with_header("X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id", kms)
                }
                "GET" => {
                    let mut corrupt = data_c.clone();
                    corrupt[0] ^= 0xff;
                    serve_archive_range(&req, &corrupt)
                }
                "DELETE" => {
                    assert_eq!(
                        req.query.get("versionId").map(String::as_str),
                        Some("uploaded-version")
                    );
                    deleted_c.store(true, Ordering::SeqCst);
                    if failure_s == "delete-denied" {
                        return TestResp::status(403);
                    }
                    present_c.store(false, Ordering::SeqCst);
                    TestResp::status(204)
                }
                _ => TestResp::status(400),
            })
            .await;

            let store = Store::new(Config {
                endpoint: url,
                bucket: "test".into(),
                access_key: "test".into(),
                secret_key: "test".into(),
                path_style: true,
                sse: "aws:kms".into(),
                kms_key_id: "arn:aws:kms:us-east-1:123456789012:key/expected".into(),
                ..Default::default()
            })
            .unwrap();

            let err = store
                .upload(&cancel, &store.uri(1, 2, &checksum), &source, &checksum)
                .await
                .unwrap_err();
            if failure == "wrong-kms" {
                assert!(err.to_string().contains("encryption"));
            } else if failure == "cancelled" {
                assert!(matches!(err, ArchiveError::Cancelled));
            } else if failure == "delete-denied" {
                assert!(
                    err.to_string().contains("SHA-256")
                        && err.to_string().contains("delete unverified archive")
                );
            }
            assert!(deleted.load(Ordering::SeqCst));
            assert_eq!(present.load(Ordering::SeqCst), failure == "delete-denied");
            assert_eq!(fs::read(&source).unwrap(), data);
            h.abort();
        }
    }) }

    #[test]
    fn test_s3_signed_requests_never_follow_redirects() { block_on(async {
        let reached = Arc::new(AtomicI32::new(0));
        let reached_c = reached.clone();
        let (target_url, th) = spawn_mock_server(move |_| {
            reached_c.fetch_add(1, Ordering::SeqCst);
            TestResp::status(204)
        })
        .await;
        for status in [301u16, 302, 303, 307, 308] {
            let loc = format!("{target_url}/redirected");
            let (origin_url, oh) = spawn_mock_server(move |req| {
                assert!(req.headers.contains_key("authorization"));
                assert_eq!(
                    req.headers.get("x-amz-security-token").map(String::as_str),
                    Some("fixture-session")
                );
                TestResp::status(status).with_header("Location", &loc)
            })
            .await;
            let store = Store::new(Config {
                endpoint: origin_url,
                bucket: "test".into(),
                access_key: "test".into(),
                secret_key: "test".into(),
                session_token: "fixture-session".into(),
                path_style: true,
                ..Default::default()
            })
            .unwrap();
            assert!(store.delete(&store.uri(1, 2, "test")).await.is_err());
            assert_eq!(reached.load(Ordering::SeqCst), 0);
            oh.abort();
        }
        th.abort();
    }) }

    #[test]
    fn test_s3_range_retries_have_one_wire_attempt_each() { block_on(async {
        for status in [403u16, 429, 503] {
            let gets = Arc::new(AtomicUsize::new(0));
            let gets_c = gets.clone();
            let (url, h) = spawn_mock_server(move |_| {
                gets_c.fetch_add(1, Ordering::SeqCst);
                TestResp::status(status)
            })
            .await;
            let store = Store::new(Config {
                endpoint: url,
                bucket: "test-bucket".into(),
                prefix: "test/tasks".into(),
                access_key: "test".into(),
                secret_key: "test".into(),
                path_style: true,
                ..Default::default()
            })
            .unwrap();
            let cancel = CancellationToken::new();
            assert!(store
                .read_archive_chunk(&cancel, "key", "\"etag\"", 0, 9, 10)
                .await
                .is_err());
            let want = if status == 403 {
                1
            } else {
                ARCHIVE_READ_ATTEMPTS
            };
            assert_eq!(gets.load(Ordering::SeqCst), want);
            h.abort();
        }
    }) }
}
