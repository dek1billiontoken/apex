//! Port of artex/server/egress_guard_export.go.
//!
//! The Go version derives the scope through `taskSandboxRunInfoChecked` and
//! `sandbox.NewEgressPolicy`. The Rust port reads the same operator-approved
//! grants via `DB::task_egress_grants`; the line protocol, validation and
//! fail-closed semantics follow the Go code.

use apex_db::DB;
use ipnet::IpNet;
use regex::Regex;
use std::collections::BTreeSet;
use std::io::Write;
use std::sync::LazyLock;

/// Operator-approved scope of a set of tasks in the form the egress-guard
/// overlay reads. The overlay has one allowlist for the whole network, so this
/// is the union over the tasks.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct EgressGuardScope {
    pub task_ids: Vec<i64>,
    /// domain suffixes, sorted
    pub domains: Vec<String>,
    /// IPv4 prefixes, sorted
    pub cidrs: Vec<String>,
    /// entries the overlay cannot express, with the reason
    pub skipped: Vec<String>,
}

/// What may be written as a dnsmasq `ipset=/<suffix>/...` line.
static EGRESS_GUARD_DOMAIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$").unwrap()
});

pub fn is_egress_guard_domain(d: &str) -> bool {
    EGRESS_GUARD_DOMAIN_RE.is_match(d)
}

#[derive(Default)]
struct Builder {
    out: EgressGuardScope,
    dom: BTreeSet<String>,
    cidr: BTreeSet<String>,
    skip: BTreeSet<String>,
}

impl Builder {
    fn skip(&mut self, entry: &str, reason: &str) {
        let s = format!("{entry:?}: {reason}");
        if self.skip.insert(s.clone()) {
            self.out.skipped.push(s);
        }
    }

    /// Adds one grant. A CIDR/IP that does not parse fails the whole export
    /// (mirrors `sandbox.NewEgressPolicy` rejecting it).
    fn add(&mut self, kind: &str, value: &str) -> Result<(), String> {
        let val = value.trim();
        if val.is_empty() {
            return Ok(());
        }
        if kind == "cidr" || kind == "ip" {
            let net: IpNet = match val.parse::<IpNet>() {
                Ok(n) => n.trunc(),
                Err(_) => match val.parse::<std::net::IpAddr>() {
                    Ok(ip) => IpNet::from(ip),
                    Err(_) => return Err(format!("invalid CIDR {val:?}")),
                },
            };
            let c = net.to_string();
            if !matches!(net, IpNet::V4(_)) {
                self.skip(&c, "IPv6, egress-guard is IPv4-only");
                return Ok(());
            }
            if self.cidr.insert(c.clone()) {
                self.out.cidrs.push(c);
            }
        } else {
            let d = val.trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase();
            if !is_egress_guard_domain(&d) {
                self.skip(&d, "not a hostname suffix");
                return Ok(());
            }
            if self.dom.insert(d.clone()) {
                self.out.domains.push(d);
            }
        }
        Ok(())
    }

    fn finish(mut self) -> EgressGuardScope {
        self.out.task_ids.sort_unstable();
        self.out.domains.sort();
        self.out.cidrs.sort();
        self.out.skipped.sort();
        self.out
    }
}

/// With no task_ids, every task that is not in a terminal state is exported.
/// Any read or parse error fails the whole export: a partial list must not
/// replace the one the overlay already has.
pub async fn export_egress_guard_scope(
    db: &DB,
    task_ids: &[i64],
) -> anyhow::Result<EgressGuardScope> {
    let ids: Vec<i64> = if task_ids.is_empty() {
        db.list_tasks()
            .await
            .map_err(|e| anyhow::anyhow!("list tasks: {e}"))?
            .into_iter()
            .filter(|t| !apex_db::tasks::is_terminal(&t.status))
            .map(|t| t.id)
            .collect()
    } else {
        for &id in task_ids {
            match db.get_task(id).await {
                Ok(Some(_)) => {}
                Ok(None) => anyhow::bail!("task {id} does not exist"),
                Err(e) => anyhow::bail!("task {id}: {e}"),
            }
        }
        task_ids.to_vec()
    };

    let mut b = Builder::default();
    let mut seen = BTreeSet::new();
    for tid in ids {
        if !seen.insert(tid) {
            continue;
        }
        b.out.task_ids.push(tid);
        let grants = db
            .task_egress_grants(tid)
            .await
            .map_err(|e| anyhow::anyhow!("task {tid}: read scope: {e}"))?;
        for g in grants {
            b.add(&g.kind, &g.value).map_err(|e| anyhow::anyhow!("task {tid}: {e}"))?;
        }
    }
    Ok(b.finish())
}

impl EgressGuardScope {
    /// Writes the line protocol egress-guard/export-scope.sh reads:
    /// `domain <suffix>` and `cidr <prefix>` lines, then a trailer carrying
    /// both counts so a truncated stream is detectable.
    pub fn render<W: Write>(&self, mut out: W) -> std::io::Result<()> {
        let mut b = String::new();
        let ids: Vec<String> = self.task_ids.iter().map(|i| i.to_string()).collect();
        b.push_str("# artex egress-guard scope export v1\n");
        b.push_str(&format!("# tasks: {}\n", ids.join(",")));
        for d in &self.domains {
            b.push_str(&format!("domain {d}\n"));
        }
        for c in &self.cidrs {
            b.push_str(&format!("cidr {c}\n"));
        }
        for s in &self.skipped {
            b.push_str(&format!("# skipped {s}\n"));
        }
        b.push_str(&format!(
            "# end domains={} cidrs={}\n",
            self.domains.len(),
            self.cidrs.len()
        ));
        out.write_all(b.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_line_protocol() {
        let s = EgressGuardScope {
            task_ids: vec![3, 7],
            domains: vec!["a.test".into()],
            cidrs: vec!["10.0.0.0/8".into()],
            skipped: vec!["\"::1/128\": IPv6, egress-guard is IPv4-only".into()],
        };
        let mut buf = Vec::new();
        s.render(&mut buf).unwrap();
        let out = String::from_utf8(buf).unwrap();
        for want in ["# tasks: 3,7\n", "domain a.test\n", "cidr 10.0.0.0/8\n", "# skipped ", "# end domains=1 cidrs=1\n"] {
            assert!(out.contains(want), "missing {want:?} in {out}");
        }
    }

    #[test]
    fn non_hostname_pattern_skipped() {
        let mut b = Builder::default();
        b.add("exact_domain", "x.test/artex_allow\nipset=/").unwrap();
        b.add("subdomain", "ok.test").unwrap();
        b.add("cidr", "::1/128").unwrap();
        b.add("cidr", "10.1.2.3/8").unwrap();
        let s = b.finish();
        assert_eq!(s.domains, vec!["ok.test"]);
        assert_eq!(s.cidrs, vec!["10.0.0.0/8"]);
        assert_eq!(s.skipped.len(), 2);
    }

    #[test]
    fn unparsable_cidr_fails_closed() {
        let mut b = Builder::default();
        assert!(b.add("cidr", "not-a-cidr").is_err());
    }
}
