use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::asset_intercept::AssetInterceptRule;
use crate::assets::{Asset, AssetStore};
use crate::error::{DbError, Result};

/// CanonicalInterceptDomain canonicalizes one side of a domain comparison: trim,
/// lower-case, drop one trailing dot, and map to IDNA ASCII (a name IDNA cannot
/// map, such as a fuzzy pattern with a leading dot, is compared as written).
pub fn canonical_intercept_domain(s: &str) -> String {
    canonical_intercept_domain_inner(s).0
}

fn canonical_intercept_domain_inner(s: &str) -> (String, bool) {
    let d = s
        .trim()
        .to_lowercase()
        .strip_suffix('.')
        .unwrap_or_else(|| s.trim())
        .to_lowercase();
    if d.is_empty() {
        return (String::new(), false);
    }
    if let Ok(ascii) = idna::domain_to_ascii_strict(&d) {
        if !ascii.is_empty() {
            return (ascii, true);
        }
    }
    (d, false)
}

/// ValidInterceptDomain checks an exact_domain pattern (and the domain of a
/// domain_suffix pattern) before it is stored, and returns the canonical form.
pub fn valid_intercept_domain(s: &str) -> Result<String> {
    for r in s.trim().chars() {
        if r.is_whitespace() || r.is_control() {
            return Err(DbError::InvalidArgument(
                "contains whitespace or a control character".into(),
            ));
        }
    }
    let (d, mapped) = canonical_intercept_domain_inner(s);
    if d.is_empty() {
        return Err(DbError::InvalidArgument("empty domain".into()));
    }
    if d.parse::<IpAddr>().is_ok() {
        return Err(DbError::InvalidArgument(
            "is an IP address (use exact_ip or cidr)".into(),
        ));
    }
    let labels: Vec<&str> = d.split('.').collect();
    for l in &labels {
        if l.is_empty() {
            return Err(DbError::InvalidArgument(
                "has an empty label (leading, doubled or extra trailing dot)".into(),
            ));
        }
    }
    if labels.len() < 2 {
        return Err(DbError::InvalidArgument(
            "is a single label, not a domain (e.g. example.com)".into(),
        ));
    }
    if labels
        .last()
        .map(|last| last.chars().all(|c| c.is_ascii_digit()))
        .unwrap_or(false)
    {
        return Err(DbError::InvalidArgument(
            "looks like an IP address (use exact_ip or cidr)".into(),
        ));
    }
    if d.contains('*') || d.contains('/') || d.contains(':') {
        return Err(DbError::InvalidArgument(
            "contains a URL or wildcard character (*, / or :)".into(),
        ));
    }
    if !mapped {
        if !d.is_ascii() {
            return Err(DbError::InvalidArgument(
                "is not a valid internationalized domain name".into(),
            ));
        }
        if d.len() > 253 {
            return Err(DbError::InvalidArgument(
                "domain exceeds 253 characters".into(),
            ));
        }
        for l in &labels {
            if l.len() > 63
                || l.starts_with('-')
                || l.ends_with('-')
                || !l
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            {
                return Err(DbError::InvalidArgument(format!(
                    "has an invalid DNS label: {l}"
                )));
            }
            if l.starts_with("xn--") {
                return Err(DbError::InvalidArgument(format!(
                    "has an invalid punycode label: {l}"
                )));
            }
        }
    }
    Ok(d)
}

/// ValidFuzzyDomainPattern checks a fuzzy_domain pattern before it is stored and
/// returns its canonical form.
pub fn valid_fuzzy_domain_pattern(s: &str) -> Result<String> {
    let t = s.trim();
    for r in t.chars() {
        if r.is_whitespace() || r.is_control() {
            return Err(DbError::InvalidArgument(
                "contains whitespace or a control character".into(),
            ));
        }
    }
    if t.contains("..") {
        return Err(DbError::InvalidArgument(
            "has an empty label (doubled dot)".into(),
        ));
    }
    let d = canonical_intercept_domain(t);
    if d.is_empty() {
        return Err(DbError::InvalidArgument("empty domain".into()));
    }
    if d.contains("..") {
        return Err(DbError::InvalidArgument(
            "has an empty label (doubled dot)".into(),
        ));
    }
    Ok(d)
}

fn domain_suffix_domain(s: &str) -> &str {
    let d = s.trim();
    if let Some(rest) = d.strip_prefix("*.") {
        return rest;
    }
    d.strip_prefix('.').unwrap_or(d)
}

/// DomainSuffixPattern canonicalizes a domain_suffix pattern.
pub fn domain_suffix_pattern(s: &str) -> String {
    canonical_intercept_domain(domain_suffix_domain(s))
}

/// ValidDomainSuffixPattern validates and canonicalizes a domain_suffix pattern.
pub fn valid_domain_suffix_pattern(s: &str) -> Result<String> {
    valid_intercept_domain(domain_suffix_domain(s))
}

/// CanonicalInterceptIP canonicalizes one side of an IP comparison: IPv4-mapped
/// IPv6 addresses are unmapped and any zone is dropped.
pub fn canonical_intercept_ip(s: &str) -> Option<String> {
    let trimmed = s.trim();
    let without_zone = trimmed.split('%').next().unwrap_or(trimmed);
    let addr: IpAddr = without_zone.parse().ok()?;
    let unmapped = match addr {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    };
    Some(unmapped.to_string())
}

/// AssetInterceptKindLabel returns the human-readable label for kind.
pub fn asset_intercept_kind_label(kind: &str) -> &str {
    match kind {
        "exact_domain" => "Domain (exact)",
        "exact_ip" => "IP (exact)",
        "exact_url" => "URL (exact)",
        "domain_suffix" => "Domain (suffix)",
        "fuzzy_domain" => "Domain (fuzzy)",
        "fuzzy_ip" => "IP (fuzzy)",
        "fuzzy_url" => "URL (fuzzy)",
        "cidr" => "CIDR range",
        _ => kind,
    }
}

impl AssetInterceptRule {
    /// Reason returns a readable hit reason.
    pub fn reason(&self) -> String {
        let mut s = format!(
            "Matched asset interception rule [{}: {}]",
            asset_intercept_kind_label(&self.kind),
            self.pattern
        );
        let note = self.note.trim();
        if !note.is_empty() {
            s.push_str(&format!(" ({note})"));
        }
        s
    }
}

fn match_one<'a>(
    r: &AssetInterceptRule,
    domains: &'a [String],
    ips: &'a [String],
    urls: &'a [String],
) -> Option<&'a str> {
    let p = r.pattern.trim();
    if p.is_empty() {
        return None;
    }
    match r.kind.as_str() {
        "exact_domain" => {
            let want = canonical_intercept_domain(p);
            if want.is_empty() {
                return None;
            }
            for d in domains {
                if canonical_intercept_domain(d) == want {
                    return Some(d.as_str());
                }
            }
        }
        "exact_ip" => {
            let want = canonical_intercept_ip(p)?;
            for ip in ips {
                if let Some(got) = canonical_intercept_ip(ip) {
                    if got == want {
                        return Some(ip.as_str());
                    }
                }
            }
        }
        "exact_url" => {
            for u in urls {
                if u.trim() == p {
                    return Some(u.as_str());
                }
            }
        }
        "domain_suffix" => {
            let want = domain_suffix_pattern(p);
            if want.is_empty() {
                return None;
            }
            let suffix = format!(".{want}");
            for d in domains {
                let cd = canonical_intercept_domain(d);
                if cd == want || cd.ends_with(&suffix) {
                    return Some(d.as_str());
                }
            }
        }
        "fuzzy_domain" => {
            let lp = canonical_intercept_domain(p);
            if lp.is_empty() {
                return None;
            }
            for d in domains {
                let cd = canonical_intercept_domain(d);
                if !cd.is_empty() && cd.contains(&lp) {
                    return Some(d.as_str());
                }
            }
        }
        "fuzzy_ip" => {
            let lp = canonical_intercept_ip(p).unwrap_or_else(|| p.to_lowercase());
            for ip in ips {
                let raw = ip.trim().to_lowercase();
                if raw.is_empty() {
                    continue;
                }
                if raw.contains(&lp) {
                    return Some(ip.as_str());
                }
                if let Some(c) = canonical_intercept_ip(&raw) {
                    if c.contains(&lp) {
                        return Some(ip.as_str());
                    }
                }
            }
        }
        "fuzzy_url" => {
            let lp = p.to_lowercase();
            for u in urls {
                if !u.is_empty() && u.to_lowercase().contains(&lp) {
                    return Some(u.as_str());
                }
            }
        }
        "cidr" => {
            let ipnet: IpNet = p.parse().ok()?;
            for ip in ips {
                if let Some(c) = canonical_intercept_ip(ip) {
                    if let Ok(addr) = c.parse::<IpAddr>() {
                        if ipnet.contains(&addr) {
                            return Some(ip.as_str());
                        }
                    }
                }
            }
        }
        _ => {}
    }
    None
}

/// MatchAssetInterceptRules returns the first enabled rule matching the given
/// domain/IP/URL candidates, plus the concrete matched value.
pub fn match_asset_intercept_rules(
    rules: &[AssetInterceptRule],
    domains: &[String],
    ips: &[String],
    urls: &[String],
) -> Option<(AssetInterceptRule, String)> {
    let now = chrono::Utc::now();
    for r in rules {
        if !r.enabled || r.expires_at.is_some_and(|exp| now >= exp) {
            continue;
        }
        if let Some(v) = match_one(r, domains, ips, urls) {
            return Some((r.clone(), v.to_string()));
        }
    }
    None
}

impl Asset {
    pub(crate) fn intercept_candidates(&self) -> (Vec<String>, Vec<String>, Vec<String>) {
        let mut domains = Vec::new();
        let mut ips = Vec::new();
        let mut urls = Vec::new();
        let add = |dst: &mut Vec<String>, s: &str| {
            let t = s.trim();
            if !t.is_empty() {
                dst.push(t.to_string());
            }
        };
        add(&mut domains, &self.domain);
        add(&mut domains, &self.root_domain);
        for d in &self.bound_domains {
            add(&mut domains, d);
        }
        add(&mut ips, &self.ip);
        add(&mut urls, &self.url);
        if !self.url.is_empty() {
            if let Ok(u) = Url::parse(&self.url) {
                if let Some(h) = u.host_str() {
                    let h = h.trim_start_matches('[').trim_end_matches(']');
                    if !h.is_empty() {
                        if canonical_intercept_ip(h).is_some() {
                            add(&mut ips, h);
                        } else {
                            add(&mut domains, h);
                        }
                    }
                }
            }
        }
        (domains, ips, urls)
    }

    pub fn intercept_label(&self) -> String {
        let target = if !self.domain.is_empty() {
            self.domain.clone()
        } else if !self.url.is_empty() {
            self.url.clone()
        } else if !self.ip.is_empty() {
            self.ip.clone()
        } else {
            format!("#{}", self.id)
        };
        format!("Asset #{}[{}] {}", self.id, self.r#type, target)
    }
}

fn has_enabled_rule(rules: &[AssetInterceptRule]) -> bool {
    let now = chrono::Utc::now();
    rules
        .iter()
        .any(|r| r.enabled && !r.expires_at.is_some_and(|exp| now >= exp))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AssetGateDecision {
    pub allowed: bool,
    pub reason: String,
}

/// EvaluateAssetGate performs the task-level gate decision:
///  1. Any enabled blockRules hit -> reject (interception reason).
///  2. Otherwise, if allowRules has enabled entries and none match -> reject.
///  3. Otherwise allow.
pub fn evaluate_asset_gate(
    block_rules: &[AssetInterceptRule],
    allow_rules: &[AssetInterceptRule],
    domains: &[String],
    ips: &[String],
    urls: &[String],
) -> AssetGateDecision {
    if let Some((rule, _)) = match_asset_intercept_rules(block_rules, domains, ips, urls) {
        return AssetGateDecision {
            allowed: false,
            reason: rule.reason(),
        };
    }
    if has_enabled_rule(allow_rules)
        && match_asset_intercept_rules(allow_rules, domains, ips, urls).is_none()
    {
        return AssetGateDecision {
            allowed: false,
            reason: "Not in the task's allowed (whitelist) scope; testing is not permitted"
                .to_string(),
        };
    }
    AssetGateDecision {
        allowed: true,
        reason: String::new(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetInterceptHit {
    pub asset: Asset,
    pub reason: String,
}

impl AssetInterceptHit {
    pub fn describe(&self) -> String {
        format!("{} → {}", self.asset.intercept_label(), self.reason)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow_rule(pattern: &str, expires_at: Option<chrono::DateTime<chrono::Utc>>) -> AssetInterceptRule {
        AssetInterceptRule {
            id: 1,
            kind: "domain_suffix".into(),
            pattern: pattern.into(),
            action: "allow".into(),
            enabled: true,
            expires_at,
            created_at: chrono::Utc::now(),
            ..Default::default()
        }
    }

    #[test]
    fn valid_domain_rejects_punctuation_fallback() {
        assert_eq!(valid_intercept_domain("Example.COM").unwrap(), "example.com");
        assert_eq!(
            valid_intercept_domain("bücher.example").unwrap(),
            "xn--bcher-kva.example"
        );
        for bad in [
            "foo_bar.example",
            "foo\\bar.example",
            "exam?ple.com",
            "a..example.com",
            "a-.example.com",
            "a_b",
        ] {
            assert!(valid_intercept_domain(bad).is_err(), "must reject {bad:?}");
        }
    }

    #[test]
    fn expired_allow_rule_is_not_active() {
        let expired = allow_rule(
            "allowed.example",
            Some(chrono::Utc::now() - chrono::Duration::seconds(1)),
        );
        let domains = vec!["other.example.com".to_string()];
        let d = evaluate_asset_gate(&[], &[expired], &domains, &[], &[]);
        assert!(d.allowed, "expired allow rule must not deny everything");
        let active = allow_rule("allowed.example", None);
        let d = evaluate_asset_gate(&[], &[active], &domains, &[], &[]);
        assert!(!d.allowed);
    }
}

impl<'a> AssetStore<'a> {
    pub async fn list_asset_intercept_rules(&self) -> Result<Vec<AssetInterceptRule>> {
        self.db.list_asset_intercept_rules().await
    }

    pub async fn check_assets_intercept(
        &self,
        task_id: i64,
        ids: &[i64],
    ) -> Result<Vec<AssetInterceptHit>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut block_rules = self.db.list_asset_intercept_rules().await?;
        let mut allow_rules = Vec::new();
        if task_id > 0 {
            let (tb, ta) = self.task_intercept_rules_split(task_id).await?;
            block_rules.extend(tb);
            allow_rules = ta;
        }
        if block_rules.is_empty() && !has_enabled_rule(&allow_rules) {
            return Ok(Vec::new());
        }
        let assets = self.get_by_ids(ids).await?;
        let mut hits = Vec::new();
        for a in assets {
            let (domains, ips, urls) = a.intercept_candidates();
            let d = evaluate_asset_gate(&block_rules, &allow_rules, &domains, &ips, &urls);
            if !d.allowed {
                hits.push(AssetInterceptHit {
                    asset: a,
                    reason: d.reason,
                });
            }
        }
        Ok(hits)
    }
}
