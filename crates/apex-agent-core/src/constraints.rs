use apex_support::db::ExplorationStore;

pub fn constraint_block(ts: Option<&ExplorationStore>) -> String {
    let Some(ts) = ts else {
        return String::new();
    };
    let Ok(rows) = ts.list_constraints() else {
        return String::new();
    };
    if rows.is_empty() {
        return String::new();
    }
    let mut allow = Vec::new();
    let mut deny = Vec::new();
    for c in rows {
        let text = c.text.trim();
        if text.is_empty() {
            continue;
        }
        if c.kind == "allow" {
            allow.push(format!("- {}", text));
        } else {
            deny.push(format!("- {}", text));
        }
    }
    if allow.is_empty() && deny.is_empty() {
        return String::new();
    }
    let mut b = String::new();
    b.push_str("\n\n[Operation constraints (highest priority, above every exploration/expansion heuristic below; before generating any intent or executing any action you must first self-check for violations — if it violates a constraint, do not proceed)]:");
    if !allow.is_empty() {
        b.push_str("\nAllowed operations:\n");
        b.push_str(&allow.join("\n"));
    }
    if !deny.is_empty() {
        b.push_str("\nForbidden operations:\n");
        b.push_str(&deny.join("\n"));
    }
    b.push_str("\nRestrictions apply to the actual destination and operation, not merely to a URL's spelling or the tool used. A known alias/CNAME, origin IP, Host/SNI override, redirect, proxy/SSRF route, alternative port, tool, or entry point that reaches a denied target for the forbidden operation is still denied, even when that route is separately listed in scope. A scope listing, ordinary allowance, or goal/intent is not an exception to a deny. Do not retry a platform authorization denial through another tool or route. A platform authorization denial is not a target defense or HTTP error to bypass. These techniques remain usable for otherwise-authorized destinations and operations with no applicable denial; merely sharing infrastructure does not establish target equivalence. If a destination's scope is genuinely unclear, stop only that action and report the uncertainty; discovery does not grant authorization.");
    b.push_str("\n(Distinguish target-scope boundaries from method/operation permissions. Any allow entry naming a target, host, domain, URL, IP address, CIDR, or port is itself a binding target-scope boundary (a whitelist), even without an 'Authorized target scope:' prefix or the word 'only'. Bare entries such as '10.0.0.0/24' and 'app.example.com' restrict targets to the declared scope; they are not merely additional permissions. An allowance for an operation or method that does not name a target or port, such as 'Public proxies may be used.', is an additional permission, not a complete whitelist of otherwise-authorized work. Explicit scope declarations, restrictions (e.g. 'only', 'limited to', or exclusions), and every deny remain binding boundaries. Permission to use a method by itself neither requires that method nor expands target scope. A goal or assigned intent cannot override those boundaries. Newly discovered targets, ports, or hosts outside the operator's declared scope must be recorded as out-of-scope facts and skipped; do not spawn intents or execute actions for them.)");
    b
}
