use std::collections::HashMap;
use std::net::IpAddr;

use crate::error::{DbError, Result};

pub type HttpHeaders = HashMap<String, Vec<String>>;

pub fn validate_browser_origin(raw: &str) -> Result<()> {
    if raw.is_empty() {
        return Err(DbError::InvalidArgument("origin is empty".to_string()));
    }
    if raw == "null" {
        return Ok(());
    }
    for b in raw.bytes() {
        if !(0x21..=0x7e).contains(&b) {
            return Err(DbError::InvalidArgument(
                "origin contains a non-ASCII or whitespace byte".to_string(),
            ));
        }
    }

    let Some(sep) = raw.find("://") else {
        return Err(DbError::InvalidArgument(
            "origin must be a serialized origin".to_string(),
        ));
    };
    if sep == 0 {
        return Err(DbError::InvalidArgument(
            "origin must be a serialized origin".to_string(),
        ));
    }
    let scheme = &raw[..sep];
    if !valid_serialized_scheme(scheme) {
        return Err(DbError::InvalidArgument(
            "origin scheme is not a lowercase serialized scheme".to_string(),
        ));
    }
    let authority = &raw[sep + 3..];
    if authority.is_empty() {
        return Err(DbError::InvalidArgument("origin host is empty".to_string()));
    }

    let (host, port) = split_serialized_authority(authority)?;
    validate_serialized_host(host)?;
    if let Some(port) = port {
        validate_serialized_port(port)?;
        if port == default_origin_port(scheme) {
            return Err(DbError::InvalidArgument(
                "origin must omit the default port".to_string(),
            ));
        }
    }
    Ok(())
}

fn valid_serialized_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    bytes.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'+' | b'-' | b'.'))
}

fn split_serialized_authority(authority: &str) -> Result<(&str, Option<&str>)> {
    if let Some(rest_after_open) = authority.strip_prefix('[') {
        let Some(close) = rest_after_open.find(']') else {
            return Err(DbError::InvalidArgument(
                "origin IPv6 host is not bracketed".to_string(),
            ));
        };
        let host = &rest_after_open[..close];
        let rest = &rest_after_open[close + 1..];
        if rest.is_empty() {
            return Ok((host, None));
        }
        if let Some(port) = rest.strip_prefix(':') {
            return Ok((host, Some(port)));
        }
        return Err(DbError::InvalidArgument(
            "origin has an invalid authority".to_string(),
        ));
    }
    if authority
        .chars()
        .any(|c| matches!(c, '[' | ']' | '/' | '@' | '\\' | '?' | '#'))
    {
        return Err(DbError::InvalidArgument(
            "origin authority contains an invalid character".to_string(),
        ));
    }
    if let Some(colon) = authority.find(':') {
        return Ok((&authority[..colon], Some(&authority[colon + 1..])));
    }
    Ok((authority, None))
}

fn validate_serialized_host(host: &str) -> Result<()> {
    if host.is_empty() {
        return Err(DbError::InvalidArgument("origin host is empty".to_string()));
    }
    if host.contains(':') {
        let Ok(IpAddr::V6(addr)) = host.parse::<IpAddr>() else {
            return Err(DbError::InvalidArgument(
                "origin IPv6 host is not canonical".to_string(),
            ));
        };
        if addr.to_string() != host {
            return Err(DbError::InvalidArgument(
                "origin IPv6 host is not canonical".to_string(),
            ));
        }
        return Ok(());
    }
    let labels: Vec<&str> = host.split('.').collect();
    if let Some(last) = labels.last()
        && is_numeric_label(last)
    {
        let Ok(IpAddr::V4(addr)) = host.parse::<IpAddr>() else {
            return Err(DbError::InvalidArgument(
                "origin IPv4 host is not canonical".to_string(),
            ));
        };
        if addr.to_string() != host {
            return Err(DbError::InvalidArgument(
                "origin IPv4 host is not canonical".to_string(),
            ));
        }
        return Ok(());
    }
    for label in labels {
        if label.is_empty() || !is_serialized_domain_label(label) {
            return Err(DbError::InvalidArgument(
                "origin host is not a serialized domain".to_string(),
            ));
        }
    }
    Ok(())
}

fn is_numeric_label(label: &str) -> bool {
    !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit())
}

fn is_serialized_domain_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty()
        || !is_lower_alphanum(bytes[0])
        || !is_lower_alphanum(bytes[bytes.len() - 1])
    {
        return false;
    }
    bytes[1..bytes.len() - 1]
        .iter()
        .all(|&b| is_lower_alphanum(b) || b == b'-')
}

fn is_lower_alphanum(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

fn validate_serialized_port(port: &str) -> Result<()> {
    if port.is_empty()
        || port.len() > 5
        || (port.len() > 1 && port.starts_with('0'))
        || !port.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(DbError::InvalidArgument(
            "origin port is not a serialized port".to_string(),
        ));
    }
    port.parse::<u16>()
        .map_err(|_| DbError::InvalidArgument("origin port is out of range".to_string()))?;
    Ok(())
}

fn default_origin_port(scheme: &str) -> &'static str {
    match scheme {
        "http" | "ws" => "80",
        "https" | "wss" => "443",
        "ftp" => "21",
        _ => "",
    }
}

pub fn validate_cors_proof(req_headers: &HttpHeaders, resp_headers: &HttpHeaders) -> Result<()> {
    let origin = single_header_value(req_headers, "Origin")
        .map_err(|e| DbError::InvalidArgument(format!("invalid Origin header: {e}")))?;
    validate_browser_origin(&origin)
        .map_err(|e| DbError::InvalidArgument(format!("invalid Origin header: {e}")))?;

    let acao = single_header_value(resp_headers, "Access-Control-Allow-Origin").map_err(|e| {
        DbError::InvalidArgument(format!("invalid Access-Control-Allow-Origin header: {e}"))
    })?;
    let acao = acao.trim();
    if acao.is_empty() {
        return Err(DbError::InvalidArgument(
            "Access-Control-Allow-Origin is empty".to_string(),
        ));
    }

    let acac = single_header_value_optional(resp_headers, "Access-Control-Allow-Credentials")
        .map_err(|e| {
            DbError::InvalidArgument(format!(
                "invalid Access-Control-Allow-Credentials header: {e}"
            ))
        })?;
    if acao == "*" && acac.trim().eq_ignore_ascii_case("true") {
        return Err(DbError::InvalidArgument(
            "wildcard Access-Control-Allow-Origin is invalid with credentials".to_string(),
        ));
    }
    if acao != "*" && acao != origin {
        return Err(DbError::InvalidArgument(format!(
            "Access-Control-Allow-Origin {acao:?} does not match Origin {origin:?}"
        )));
    }
    Ok(())
}

pub fn validate_cors_proof_heads(req_head: &str, resp_head: &str) -> Result<()> {
    let req_headers = parse_stored_headers(req_head)
        .map_err(|e| DbError::InvalidArgument(format!("invalid request head: {e}")))?;
    let resp_headers = parse_stored_headers(resp_head)
        .map_err(|e| DbError::InvalidArgument(format!("invalid response head: {e}")))?;
    validate_cors_proof(&req_headers, &resp_headers)
}

pub fn is_cors_finding(vuln_class: &str) -> bool {
    let lower = vuln_class.trim().to_ascii_lowercase();
    lower
        .split(|c: char| !c.is_ascii_lowercase())
        .any(|token| token == "cors")
}

fn single_header_value(headers: &HttpHeaders, name: &str) -> Result<String> {
    let values = header_values(headers, name);
    if values.is_empty() {
        return Err(DbError::InvalidArgument("header is missing".to_string()));
    }
    if values.len() != 1 {
        return Err(DbError::InvalidArgument(
            "header has multiple values".to_string(),
        ));
    }
    Ok(values.into_iter().next().unwrap_or_default())
}

fn single_header_value_optional(headers: &HttpHeaders, name: &str) -> Result<String> {
    let values = header_values(headers, name);
    if values.is_empty() {
        return Ok(String::new());
    }
    if values.len() != 1 {
        return Err(DbError::InvalidArgument(
            "header has multiple values".to_string(),
        ));
    }
    Ok(values.into_iter().next().unwrap_or_default())
}

fn header_values(headers: &HttpHeaders, name: &str) -> Vec<String> {
    let mut values = Vec::new();
    for (k, current) in headers {
        if k.eq_ignore_ascii_case(name) {
            values.extend(current.iter().cloned());
        }
    }
    values
}

pub fn parse_stored_headers(raw: &str) -> Result<HttpHeaders> {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let Some(line_end) = normalized.find('\n') else {
        return Err(DbError::InvalidArgument(
            "missing HTTP start line".to_string(),
        ));
    };
    let rest = &normalized[line_end + 1..];
    let mut headers: HttpHeaders = HashMap::new();
    let mut last_key: Option<String> = None;

    for line in rest.lines() {
        if line.is_empty() {
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            let Some(ref key) = last_key else {
                return Err(DbError::InvalidArgument(
                    "malformed MIME header initial line".to_string(),
                ));
            };
            if let Some(vals) = headers.get_mut(key)
                && let Some(last) = vals.last_mut()
            {
                last.push(' ');
                last.push_str(line.trim());
            }
            continue;
        }
        let Some(colon) = line.find(':') else {
            return Err(DbError::InvalidArgument(
                "malformed MIME header line".to_string(),
            ));
        };
        let key = line[..colon].trim();
        if key.is_empty() {
            return Err(DbError::InvalidArgument(
                "empty MIME header key".to_string(),
            ));
        }
        let val = line[colon + 1..].trim().to_string();
        let canonical = key.to_string();
        headers.entry(canonical.clone()).or_default().push(val);
        last_key = Some(canonical);
    }
    Ok(headers)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_browser_origin() {
        assert!(validate_browser_origin("null").is_ok());
        assert!(validate_browser_origin("https://example.com").is_ok());
        assert!(validate_browser_origin("http://localhost:8080").is_ok());
        assert!(validate_browser_origin("https://[::1]:8443").is_ok());

        assert!(validate_browser_origin("").is_err());
        assert!(validate_browser_origin("https://example.com:443").is_err());
        assert!(validate_browser_origin("http://example.com:80").is_err());
        assert!(validate_browser_origin("HTTPS://example.com").is_err());
        assert!(validate_browser_origin("https://example.com/path").is_err());
    }

    #[test]
    fn test_is_cors_finding() {
        assert!(is_cors_finding("cors"));
        assert!(is_cors_finding("CORS_MISCONFIGURATION"));
        assert!(!is_cors_finding("Cross-Origin Resource Sharing"));
        assert!(is_cors_finding("web/cors"));
        assert!(!is_cors_finding("sqli"));
    }

    #[test]
    fn test_validate_cors_proof_heads() {
        let req =
            "GET /api/me HTTP/1.1\r\nHost: api.example.com\r\nOrigin: https://evil.example\r\n\r\n";
        let resp = "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://evil.example\r\nAccess-Control-Allow-Credentials: true\r\nVary: Origin\r\n\r\n";
        assert!(validate_cors_proof_heads(req, resp).is_ok());

        let bad_resp =
            "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://other.example\r\n\r\n";
        assert!(validate_cors_proof_heads(req, bad_resp).is_err());
    }
}
