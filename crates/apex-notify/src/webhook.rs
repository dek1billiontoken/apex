use std::collections::BTreeMap;

use chrono::SecondsFormat;
use serde_json::Value;

use crate::channel::{cfg_map, cfg_string, CallContext, Channel, ConfigMap, NotifyError};
use crate::event::Message;
use crate::http::{do_json, validate_http_url};
use crate::markdown::markdown_title;
use crate::{severity_label, status_label, KIND_WEBHOOK};

#[derive(Debug, Clone, Copy, Default)]
pub struct WebhookChannel;

pub const WEBHOOK_DEFAULT_TEMPLATE: &str = r#"{
  "title": {{json .Title}},
  "batch": {{.Batch}},
  "count": {{.Count}},
  "items": [
{{- range $i, $it := .Items}}
{{- if $i}},{{end}}
    {
      "finding_id": {{$it.FindingID}},
      "name": {{json $it.Name}},
      "vulnclass": {{json $it.VulnClass}},
      "severity": {{json $it.Severity}},
      "summary": {{json $it.Summary}},
      "assets": {{json $it.Assets}},
      "detail_url": {{json $it.DetailURL}}
    }
{{- end}}
  ]
}"#;

pub const WEBHOOK_TEMPLATE_FUNCS: &[&str] = &["json", "jsons"];

#[derive(Debug, Clone)]
pub struct WebhookTemplateData {
    pub title: String,
    pub batch: bool,
    pub count: usize,
    pub items: Vec<WebhookItem>,
    pub home_url: String,
    pub sent_at: String,
}

#[derive(Debug, Clone)]
pub struct WebhookItem {
    pub finding_id: i64,
    pub name: String,
    pub vulnclass: String,
    pub severity: String,
    pub severity_label: String,
    pub summary: String,
    pub assets: Vec<String>,
    pub detail_url: String,
    pub from_status: String,
    pub to_status: String,
    pub status_label: String,
}

impl Channel for WebhookChannel {
    fn kind(&self) -> &'static str {
        KIND_WEBHOOK
    }

    fn default_rate_per_min(&self) -> i32 {
        0
    }

    fn secret_keys(&self) -> Vec<&'static str> {
        vec!["url", "headers"]
    }

    fn destination_keys(&self) -> Vec<&'static str> {
        vec!["url"]
    }

    fn validate(&self, cfg: &ConfigMap) -> Result<(), String> {
        let raw = cfg_string(cfg, "url");
        if raw.is_empty() {
            return Err("missing target URL".to_string());
        }
        validate_http_url(&raw).map_err(|e| format!("invalid target URL: {}", e))?;
        let m = cfg_string(cfg, "method").to_ascii_uppercase();
        if !m.is_empty() && !matches!(m.as_str(), "GET" | "POST" | "PUT" | "PATCH") {
            return Err(format!(
                "unsupported method {} (allowed: GET/POST/PUT/PATCH)",
                m
            ));
        }
        let tpl = cfg_string(cfg, "body_template");
        if !tpl.is_empty() {
            parse_webhook_template(&tpl)
                .map_err(|e| format!("body template syntax error: {}", e))?;
        }
        Ok(())
    }

    fn send(&self, ctx: &CallContext, cfg: &ConfigMap, m: &Message) -> Result<usize, NotifyError> {
        if let Err(e) = self.validate(cfg) {
            return Err(NotifyError::permanent(e));
        }
        let mut method = cfg_string(cfg, "method").to_ascii_uppercase();
        if method.is_empty() {
            method = "POST".to_string();
        }

        let payload = if method != "GET" {
            let body = render_webhook_body(&cfg_string(cfg, "body_template"), m)
                .map_err(NotifyError::permanent)?;
            let parsed: Value = serde_json::from_str(&body)
                .map_err(|_| NotifyError::permanent("body template did not render valid JSON"))?;
            Some(parsed)
        } else {
            None
        };

        let mut headers = cfg_map(cfg, "headers").unwrap_or_default();
        let ct = cfg_string(cfg, "content_type");
        if !ct.is_empty() {
            headers.insert("Content-Type".to_string(), ct);
        }
        let hdr_ref = if headers.is_empty() {
            None
        } else {
            Some(&headers)
        };
        do_json(ctx, &method, &cfg_string(cfg, "url"), hdr_ref, payload.as_ref())?;
        Ok(m.items.len())
    }
}

pub fn new_webhook_template_data(m: &Message) -> WebhookTemplateData {
    let items = m
        .items
        .iter()
        .map(|it| WebhookItem {
            finding_id: it.finding_id,
            name: it.name.clone(),
            vulnclass: it.vulnclass.clone(),
            severity: it.severity.clone(),
            severity_label: severity_label(&it.severity),
            summary: it.summary.clone(),
            assets: it.assets.clone(),
            detail_url: it.detail_url.clone(),
            from_status: it.from_status.clone(),
            to_status: it.to_status.clone(),
            status_label: if it.is_status_change() {
                format!(
                    "{} → {}",
                    status_label(&it.from_status),
                    status_label(&it.to_status)
                )
            } else {
                String::new()
            },
        })
        .collect();
    WebhookTemplateData {
        title: markdown_title(m),
        batch: m.batch,
        count: m.items.len(),
        items,
        home_url: m.home_url.clone(),
        sent_at: chrono::Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
    }
}

pub fn render_webhook_body(tpl: &str, m: &Message) -> Result<String, String> {
    let effective = if tpl.trim().is_empty() {
        WEBHOOK_DEFAULT_TEMPLATE
    } else {
        tpl
    };
    let nodes = parse_webhook_template(effective)
        .map_err(|e| format!("body template syntax error: {}", e))?;
    let data = new_webhook_template_data(m);
    let root = data_to_tpl_val(&data);
    let mut env = BTreeMap::new();
    eval_nodes(&nodes, &root, &root, &mut env)
        .map_err(|e| format!("failed to render body template: {}", e))
}

#[derive(Debug, Clone)]
enum TplNode {
    Text(String),
    Expr(String),
    If {
        cond: String,
        body: Vec<TplNode>,
    },
    Range {
        idx_var: Option<String>,
        item_var: String,
        collection: String,
        body: Vec<TplNode>,
    },
}

#[derive(Debug, Clone)]
enum TplVal {
    Str(String),
    Bool(bool),
    Int(i64),
    List(Vec<TplVal>),
    Obj(BTreeMap<String, TplVal>),
}

impl TplVal {
    fn to_json_value(&self) -> Value {
        match self {
            TplVal::Str(s) => Value::String(s.clone()),
            TplVal::Bool(b) => Value::Bool(*b),
            TplVal::Int(i) => Value::Number((*i).into()),
            TplVal::List(l) => Value::Array(l.iter().map(|x| x.to_json_value()).collect()),
            TplVal::Obj(m) => Value::Object(
                m.iter()
                    .map(|(k, v)| (k.clone(), v.to_json_value()))
                    .collect(),
            ),
        }
    }

    fn is_truthy(&self) -> bool {
        match self {
            TplVal::Bool(b) => *b,
            TplVal::Int(i) => *i != 0,
            TplVal::Str(s) => !s.is_empty(),
            TplVal::List(l) => !l.is_empty(),
            TplVal::Obj(m) => !m.is_empty(),
        }
    }

    fn render_plain(&self) -> String {
        match self {
            TplVal::Str(s) => s.clone(),
            TplVal::Bool(b) => b.to_string(),
            TplVal::Int(i) => i.to_string(),
            _ => serde_json::to_string(&self.to_json_value()).unwrap_or_default(),
        }
    }
}

fn data_to_tpl_val(d: &WebhookTemplateData) -> TplVal {
    let mut root = BTreeMap::new();
    root.insert("Title".to_string(), TplVal::Str(d.title.clone()));
    root.insert("Batch".to_string(), TplVal::Bool(d.batch));
    root.insert("Count".to_string(), TplVal::Int(d.count as i64));
    root.insert("HomeURL".to_string(), TplVal::Str(d.home_url.clone()));
    root.insert("SentAt".to_string(), TplVal::Str(d.sent_at.clone()));
    let items = d
        .items
        .iter()
        .map(|it| {
            let mut m = BTreeMap::new();
            m.insert("FindingID".to_string(), TplVal::Int(it.finding_id));
            m.insert("Name".to_string(), TplVal::Str(it.name.clone()));
            m.insert("VulnClass".to_string(), TplVal::Str(it.vulnclass.clone()));
            m.insert("Severity".to_string(), TplVal::Str(it.severity.clone()));
            m.insert(
                "SeverityLabel".to_string(),
                TplVal::Str(it.severity_label.clone()),
            );
            m.insert("Summary".to_string(), TplVal::Str(it.summary.clone()));
            m.insert(
                "Assets".to_string(),
                TplVal::List(it.assets.iter().cloned().map(TplVal::Str).collect()),
            );
            m.insert("DetailURL".to_string(), TplVal::Str(it.detail_url.clone()));
            m.insert("FromStatus".to_string(), TplVal::Str(it.from_status.clone()));
            m.insert("ToStatus".to_string(), TplVal::Str(it.to_status.clone()));
            m.insert(
                "StatusLabel".to_string(),
                TplVal::Str(it.status_label.clone()),
            );
            TplVal::Obj(m)
        })
        .collect();
    root.insert("Items".to_string(), TplVal::List(items));
    TplVal::Obj(root)
}

fn parse_webhook_template(tpl: &str) -> Result<Vec<TplNode>, String> {
    let tokens = tokenize_template(tpl)?;
    let (nodes, rest) = parse_block(&tokens, false)?;
    if !rest.is_empty() {
        return Err("unexpected {{end}}".to_string());
    }
    Ok(nodes)
}

#[derive(Debug, Clone)]
enum Tok {
    Text(String),
    Tag(String),
}

fn tokenize_template(mut s: &str) -> Result<Vec<Tok>, String> {
    let mut toks = Vec::new();
    while let Some(start) = s.find("{{") {
        let mut text_part = &s[..start];
        let after_open = &s[start + 2..];
        let trim_left = after_open.starts_with('-');
        let tag_start = if trim_left { &after_open[1..] } else { after_open };
        if trim_left {
            text_part = text_part.trim_end();
        }
        if !text_part.is_empty() {
            toks.push(Tok::Text(text_part.to_string()));
        }
        let Some(end) = tag_start.find("}}") else {
            return Err("unclosed action".to_string());
        };
        let mut inner = &tag_start[..end];
        let trim_right = inner.ends_with('-');
        if trim_right {
            inner = &inner[..inner.len() - 1];
        }
        let tag = inner.trim();
        validate_tag_syntax(tag)?;
        toks.push(Tok::Tag(tag.to_string()));
        s = &tag_start[end + 2..];
        if trim_right {
            s = s.trim_start();
        }
    }
    if !s.is_empty() {
        toks.push(Tok::Text(s.to_string()));
    }
    Ok(toks)
}

fn validate_tag_syntax(tag: &str) -> Result<(), String> {
    if tag.is_empty() {
        return Err("empty action".to_string());
    }
    if tag.ends_with('.') && !tag.ends_with("..") {
        return Err(format!("unexpected trailing '.' in {:?}", tag));
    }
    Ok(())
}

fn parse_block<'a>(mut toks: &'a [Tok], in_block: bool) -> Result<(Vec<TplNode>, &'a [Tok]), String> {
    let mut nodes = Vec::new();
    while !toks.is_empty() {
        match &toks[0] {
            Tok::Text(t) => {
                nodes.push(TplNode::Text(t.clone()));
                toks = &toks[1..];
            }
            Tok::Tag(tag) => {
                if tag == "end" {
                    if !in_block {
                        return Err("unexpected {{end}}".to_string());
                    }
                    return Ok((nodes, &toks[1..]));
                }
                if let Some(cond) = tag.strip_prefix("if ") {
                    let (body, rest) = parse_block(&toks[1..], true)?;
                    nodes.push(TplNode::If {
                        cond: cond.trim().to_string(),
                        body,
                    });
                    toks = rest;
                } else if let Some(range_expr) = tag.strip_prefix("range ") {
                    let (idx_var, item_var, collection) = parse_range_header(range_expr.trim())?;
                    let (body, rest) = parse_block(&toks[1..], true)?;
                    nodes.push(TplNode::Range {
                        idx_var,
                        item_var,
                        collection,
                        body,
                    });
                    toks = rest;
                } else {
                    nodes.push(TplNode::Expr(tag.clone()));
                    toks = &toks[1..];
                }
            }
        }
    }
    if in_block {
        return Err("missing {{end}}".to_string());
    }
    Ok((nodes, toks))
}

fn parse_range_header(s: &str) -> Result<(Option<String>, String, String), String> {
    if let Some((lhs, rhs)) = s.split_once(":=") {
        let vars: Vec<&str> = lhs.split(',').map(|v| v.trim()).collect();
        if vars.len() == 2 {
            return Ok((
                Some(vars[0].to_string()),
                vars[1].to_string(),
                rhs.trim().to_string(),
            ));
        }
        if vars.len() == 1 {
            return Ok((None, vars[0].to_string(), rhs.trim().to_string()));
        }
    }
    Ok((None, ".".to_string(), s.to_string()))
}

fn eval_nodes(
    nodes: &[TplNode],
    root: &TplVal,
    dot: &TplVal,
    env: &mut BTreeMap<String, TplVal>,
) -> Result<String, String> {
    let mut out = String::new();
    for node in nodes {
        match node {
            TplNode::Text(t) => out.push_str(t),
            TplNode::Expr(expr) => {
                let val = eval_expr(expr, root, dot, env)?;
                out.push_str(&val.render_plain());
            }
            TplNode::If { cond, body } => {
                let val = eval_expr(cond, root, dot, env)?;
                if val.is_truthy() {
                    out.push_str(&eval_nodes(body, root, dot, env)?);
                }
            }
            TplNode::Range {
                idx_var,
                item_var,
                collection,
                body,
            } => {
                let coll = eval_expr(collection, root, dot, env)?;
                if let TplVal::List(items) = coll {
                    for (idx, item) in items.iter().enumerate() {
                        if let Some(iv) = idx_var {
                            env.insert(iv.clone(), TplVal::Int(idx as i64));
                        }
                        if item_var != "." {
                            env.insert(item_var.clone(), item.clone());
                        }
                        out.push_str(&eval_nodes(body, root, item, env)?);
                    }
                }
            }
        }
    }
    Ok(out)
}

fn eval_expr(
    expr: &str,
    root: &TplVal,
    dot: &TplVal,
    env: &BTreeMap<String, TplVal>,
) -> Result<TplVal, String> {
    let expr = expr.trim();
    if expr.starts_with('(') && expr.ends_with(')') && matching_outer_parens(expr) {
        return eval_expr(&expr[1..expr.len() - 1], root, dot, env);
    }

    let parts = split_template_args(expr)?;
    if parts.is_empty() {
        return Err("empty expression".to_string());
    }
    if parts.len() == 1 {
        return eval_atom(&parts[0], root, dot, env);
    }

    let func = parts[0].as_str();
    match func {
        "json" => {
            if parts.len() != 2 {
                return Err("json expects 1 argument".to_string());
            }
            let val = eval_expr(&parts[1], root, dot, env)?;
            let raw = serde_json::to_string(&val.to_json_value()).map_err(|e| e.to_string())?;
            Ok(TplVal::Str(raw))
        }
        "jsons" => {
            if parts.len() != 2 {
                return Err("jsons expects 1 argument".to_string());
            }
            let val = eval_expr(&parts[1], root, dot, env)?;
            let raw = serde_json::to_string(&val.to_json_value()).map_err(|e| e.to_string())?;
            let quoted = serde_json::to_string(&raw).map_err(|e| e.to_string())?;
            Ok(TplVal::Str(quoted[1..quoted.len() - 1].to_string()))
        }
        "printf" => {
            if parts.len() < 2 {
                return Err("printf expects format string".to_string());
            }
            let fmt_val = eval_expr(&parts[1], root, dot, env)?;
            let fmt_str = fmt_val.render_plain();
            let mut args = Vec::new();
            for p in &parts[2..] {
                args.push(eval_expr(p, root, dot, env)?);
            }
            Ok(TplVal::Str(apply_printf(&fmt_str, &args)))
        }
        "index" => {
            if parts.len() != 3 {
                return Err("index expects 2 arguments".to_string());
            }
            let coll = eval_expr(&parts[1], root, dot, env)?;
            let idx_val = eval_expr(&parts[2], root, dot, env)?;
            let idx = match idx_val {
                TplVal::Int(i) if i >= 0 => i as usize,
                _ => return Err("index expects non-negative integer".to_string()),
            };
            match coll {
                TplVal::List(l) => l
                    .get(idx)
                    .cloned()
                    .ok_or_else(|| format!("index {} out of range", idx)),
                _ => Err("cannot index non-list".to_string()),
            }
        }
        _ => Err(format!("unknown function {:?}", func)),
    }
}

fn eval_atom(
    atom: &str,
    root: &TplVal,
    dot: &TplVal,
    env: &BTreeMap<String, TplVal>,
) -> Result<TplVal, String> {
    if atom.starts_with('"') && atom.ends_with('"') && atom.len() >= 2 {
        let s: String = serde_json::from_str(atom).map_err(|e| e.to_string())?;
        return Ok(TplVal::Str(s));
    }
    if let Ok(i) = atom.parse::<i64>() {
        return Ok(TplVal::Int(i));
    }
    if atom == "." {
        return Ok(dot.clone());
    }
    if let Some((base_end, field_rest)) = split_parenthesized_field(atom) {
        let base = eval_expr(&atom[..base_end], root, dot, env)?;
        return resolve_field_chain(&base, field_rest);
    }
    if let Some(rest) = atom.strip_prefix('$') {
        let (var_name, chain) = match rest.find('.') {
            Some(idx) => (&rest[..idx], Some(&rest[idx + 1..])),
            None => (rest, None),
        };
        let key = format!("${}", var_name);
        let val = env
            .get(&key)
            .cloned()
            .ok_or_else(|| format!("undefined variable {}", key))?;
        return match chain {
            Some(c) => resolve_field_chain(&val, c),
            None => Ok(val),
        };
    }
    if let Some(chain) = atom.strip_prefix('.') {
        return resolve_field_chain(dot, chain);
    }
    Err(format!("invalid expression {:?}", atom))
}

fn resolve_field_chain(base: &TplVal, chain: &str) -> Result<TplVal, String> {
    let mut cur = base.clone();
    for field in chain.split('.') {
        if field.is_empty() {
            return Err("empty field name".to_string());
        }
        match cur {
            TplVal::Obj(ref map) => {
                cur = map
                    .get(field)
                    .cloned()
                    .ok_or_else(|| format!("can't evaluate field {}", field))?;
            }
            _ => return Err(format!("can't evaluate field {}", field)),
        }
    }
    Ok(cur)
}

fn split_parenthesized_field(s: &str) -> Option<(usize, &str)> {
    if !s.starts_with('(') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for (i, ch) in s.char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    let rest = &s[i + 1..];
                    if let Some(field_chain) = rest.strip_prefix('.') {
                        return Some((i + 1, field_chain));
                    }
                    return None;
                }
            }
            _ => {}
        }
    }
    None
}

fn matching_outer_parens(s: &str) -> bool {
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for (i, ch) in s.char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 && i + 1 < s.len() {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

fn split_template_args(s: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for ch in s.chars() {
        if in_str {
            cur.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                cur.push(ch);
            }
            '(' => {
                depth += 1;
                cur.push(ch);
            }
            ')' => {
                if depth == 0 {
                    return Err("unmatched ')'".to_string());
                }
                depth -= 1;
                cur.push(ch);
            }
            c if c.is_whitespace() && depth == 0 => {
                if !cur.is_empty() {
                    args.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if in_str || depth != 0 {
        return Err("unclosed quote or parenthesis".to_string());
    }
    if !cur.is_empty() {
        args.push(cur);
    }
    Ok(args)
}

fn apply_printf(fmt: &str, args: &[TplVal]) -> String {
    let mut out = String::new();
    let mut idx = 0usize;
    let mut chars = fmt.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '%' {
            if let Some(&next) = chars.peek() {
                if next == '%' {
                    out.push('%');
                    chars.next();
                    continue;
                }
                if matches!(next, 'd' | 's' | 'v') {
                    chars.next();
                    if let Some(arg) = args.get(idx) {
                        out.push_str(&arg.render_plain());
                        idx += 1;
                    }
                    continue;
                }
            }
        }
        out.push(ch);
    }
    out
}
