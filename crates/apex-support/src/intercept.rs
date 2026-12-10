use crate::llm::Context;
use std::net::IpAddr;

pub fn gate_on(_ctx: &Context) -> bool {
    false
}

pub fn lookup_allowed(_ctx: &Context, host: &str) -> Result<(), String> {
    if host.trim().is_empty() {
        return Err("empty host".to_string());
    }
    Ok(())
}

pub fn apply_assessment_user_agent(headers: &mut reqwest::header::HeaderMap) {
    headers.insert(
        reqwest::header::USER_AGENT,
        reqwest::header::HeaderValue::from_static("Apex-Enrich/1.0"),
    );
}

pub fn with_sandbox_identity(ctx: Context, _host: &str, _ip: IpAddr) -> Context {
    ctx
}
