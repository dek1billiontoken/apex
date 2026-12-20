use crate::assets::{ASSET_SELECT_COLS, Asset, AssetStore, scan_assets};
use crate::error::{DbError, Result};
use crate::task_assets_context::SCOPE_TARGET_CTE;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expr {
    pub field: String,
    pub op: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AstNode {
    And(Vec<AstNode>),
    Or(Vec<AstNode>),
    Leaf(Expr),
}

fn known_string_field(f: &str) -> Option<&'static str> {
    match f {
        "domain" => Some("domain"),
        "root_domain" => Some("root_domain"),
        "ip" => Some("ip"),
        "url" => Some("url"),
        "page_title" | "title" => Some("page_title"),
        "icp" => Some("icp"),
        "service_name" => Some("service_name"),
        "app_name" => Some("app_name"),
        "bundle_id" => Some("bundle_id"),
        "category" => Some("category"),
        "app_icp" => Some("app_icp"),
        "method" => Some("method"),
        "service_type" => Some("service_type"),
        "record_type" => Some("record_type"),
        _ => None,
    }
}

fn known_array_field(f: &str) -> Option<&'static str> {
    match f {
        "technology" | "technologies" | "tech" => Some("technologies"),
        _ => None,
    }
}

fn known_numeric_field(f: &str) -> Option<&'static str> {
    match f {
        "port" => Some("port"),
        "status_code" | "status" => Some("status_code"),
        _ => None,
    }
}

fn is_known_field(f: &str) -> bool {
    let f = f.to_lowercase();
    known_string_field(&f).is_some()
        || known_array_field(&f).is_some()
        || known_numeric_field(&f).is_some()
        || f == "company_id"
        || f == "task_id"
}

#[derive(Debug, Clone)]
enum Tok {
    Field(Expr),
    Bare(Expr),
    And,
    Or,
    LParen,
    RParen,
    Eof,
}

impl Tok {
    fn kind_name(&self) -> &'static str {
        match self {
            Tok::Field(_) => "FIELD",
            Tok::Bare(_) => "BARE",
            Tok::And => "AND",
            Tok::Or => "OR",
            Tok::LParen => "LPAREN",
            Tok::RParen => "RPAREN",
            Tok::Eof => "EOF",
        }
    }
}

fn tokenize(s: &str) -> Vec<Tok> {
    let bytes = s.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() {
            let ch = s[i..].chars().next().unwrap();
            if ch.is_whitespace() {
                i += ch.len_utf8();
            } else {
                break;
            }
        }
        if i >= bytes.len() {
            break;
        }
        match bytes[i] {
            b'(' => {
                tokens.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(Tok::RParen);
                i += 1;
            }
            _ => {
                if let Some((expr, end)) = try_parse_field_expr(s, i) {
                    tokens.push(Tok::Field(expr));
                    i = end;
                    continue;
                }
                let (word, end) = read_token(s, i);
                if word.is_empty() {
                    i += 1;
                    continue;
                }
                match word.to_uppercase().as_str() {
                    "AND" => tokens.push(Tok::And),
                    "OR" => tokens.push(Tok::Or),
                    _ => tokens.push(Tok::Bare(Expr {
                        field: String::new(),
                        op: "=".to_string(),
                        value: word,
                    })),
                }
                i = end;
            }
        }
    }
    tokens.push(Tok::Eof);
    tokens
}

const DSL_MAX_LEN: usize = 4096;
const DSL_MAX_DEPTH: usize = 32;

struct DslParser {
    tokens: Vec<Tok>,
    pos: usize,
    depth: usize,
}

impl DslParser {
    fn peek(&self) -> &Tok {
        self.tokens.get(self.pos).unwrap_or(&Tok::Eof)
    }

    fn consume(&mut self) -> Tok {
        let t = self.peek().clone();
        self.pos += 1;
        t
    }

    fn parse_or(&mut self) -> Result<AstNode> {
        let left = self.parse_and()?;
        let mut children = vec![left];
        while matches!(self.peek(), Tok::Or) {
            self.consume();
            children.push(self.parse_and()?);
        }
        if children.len() == 1 {
            Ok(children.into_iter().next().unwrap())
        } else {
            Ok(AstNode::Or(children))
        }
    }

    fn parse_and(&mut self) -> Result<AstNode> {
        let left = self.parse_atom()?;
        let mut children = vec![left];
        while matches!(self.peek(), Tok::And) {
            self.consume();
            children.push(self.parse_atom()?);
        }
        if children.len() == 1 {
            Ok(children.into_iter().next().unwrap())
        } else {
            Ok(AstNode::And(children))
        }
    }

    fn parse_atom(&mut self) -> Result<AstNode> {
        match self.peek().clone() {
            Tok::Field(e) | Tok::Bare(e) => {
                self.consume();
                Ok(AstNode::Leaf(e))
            }
            Tok::LParen => {
                if self.depth >= DSL_MAX_DEPTH {
                    return Err(DbError::InvalidArgument(
                        "DSL syntax error: nested parentheses too deep".into(),
                    ));
                }
                self.depth += 1;
                self.consume();
                let node = self.parse_or();
                self.depth -= 1;
                let node = node?;
                if !matches!(self.peek(), Tok::RParen) {
                    return Err(DbError::InvalidArgument(
                        "DSL syntax error: missing closing parenthesis ')'".into(),
                    ));
                }
                self.consume();
                Ok(node)
            }
            Tok::Eof => Err(DbError::InvalidArgument(
                "DSL syntax error: incomplete expression".into(),
            )),
            other => Err(DbError::InvalidArgument(format!(
                "DSL syntax error: unexpected token '{}'",
                other.kind_name()
            ))),
        }
    }
}

pub fn parse_dsl(s: &str) -> Result<Option<AstNode>> {
    if s.trim().is_empty() {
        return Ok(None);
    }
    if s.len() > DSL_MAX_LEN {
        return Err(DbError::InvalidArgument("DSL query is too long".into()));
    }
    let tokens = tokenize(s);
    let mut p = DslParser {
        tokens,
        pos: 0,
        depth: 0,
    };
    let node = p.parse_or()?;
    if !matches!(p.peek(), Tok::Eof) {
        return Err(DbError::InvalidArgument(format!(
            "DSL syntax error: unexpected content '{}'",
            p.peek().kind_name()
        )));
    }
    Ok(Some(node))
}

const FULL_TEXT_COLS: &[&str] = &[
    "domain",
    "root_domain",
    "ip",
    "url",
    "page_title",
    "icp",
    "service_name",
    "app_name",
    "app_description",
];

#[derive(Debug, Clone)]
pub(crate) enum DslArg {
    Str(String),
    I64(i64),
    I32(i32),
}

struct WhereBuilder {
    args: Vec<DslArg>,
    base: usize,
}

impl WhereBuilder {
    fn next(&mut self, v: DslArg) -> String {
        self.args.push(v);
        format!("${}", self.base + self.args.len())
    }

    fn build(&mut self, node: &AstNode) -> Result<String> {
        match node {
            AstNode::And(children) => {
                let mut parts = Vec::with_capacity(children.len());
                for c in children {
                    parts.push(format!("({})", self.build(c)?));
                }
                Ok(parts.join(" AND "))
            }
            AstNode::Or(children) => {
                let mut parts = Vec::with_capacity(children.len());
                for c in children {
                    parts.push(format!("({})", self.build(c)?));
                }
                Ok(format!("({})", parts.join(" OR ")))
            }
            AstNode::Leaf(e) => self.build_leaf(e),
        }
    }

    fn build_leaf(&mut self, e: &Expr) -> Result<String> {
        let f = e.field.to_lowercase();
        if f.is_empty() {
            let p = self.next(DslArg::Str(format!("%{}%", e.value)));
            let mut parts: Vec<String> = FULL_TEXT_COLS
                .iter()
                .map(|col| format!("{col} ILIKE {p}"))
                .collect();
            parts.push(format!(
                "EXISTS (SELECT 1 FROM unnest(technologies) t(v) WHERE v ILIKE {p})"
            ));
            parts.push(format!(
                "EXISTS (SELECT 1 FROM unnest(bound_domains) t(v) WHERE v ILIKE {p})"
            ));
            return Ok(format!("({})", parts.join(" OR ")));
        }
        if f == "task_id" {
            let n: i64 = e.value.parse().map_err(|_| {
                DbError::InvalidArgument(format!("task_id requires an integer value: {}", e.value))
            })?;
            return match e.op.as_str() {
                "=" | "==" => Ok(format!("{} = ANY(task_ids)", self.next(DslArg::I64(n)))),
                "!=" => Ok(format!(
                    "NOT ({} = ANY(task_ids))",
                    self.next(DslArg::I64(n))
                )),
                _ => Err(DbError::InvalidArgument(format!(
                    "field {f} does not support operator {}",
                    e.op
                ))),
            };
        }
        if f == "company_id" {
            let n: i64 = e.value.parse().map_err(|_| {
                DbError::InvalidArgument(format!(
                    "company_id requires an integer value: {}",
                    e.value
                ))
            })?;
            return match e.op.as_str() {
                "=" | "==" => Ok(format!("company_id = {}", self.next(DslArg::I64(n)))),
                "!=" => Ok(format!(
                    "company_id IS DISTINCT FROM {}",
                    self.next(DslArg::I64(n))
                )),
                _ => Err(DbError::InvalidArgument(format!(
                    "field {f} does not support operator {}",
                    e.op
                ))),
            };
        }
        if let Some(col) = known_numeric_field(&f) {
            let n: i32 = e.value.parse().map_err(|_| {
                DbError::InvalidArgument(format!(
                    "field {f} requires an integer value: {}",
                    e.value
                ))
            })?;
            let mut op = if e.op == "==" { "=" } else { e.op.as_str() };
            if !matches!(op, "=" | "!=" | ">" | ">=" | "<" | "<=") {
                return Err(DbError::InvalidArgument(format!(
                    "field {f} does not support operator {}",
                    e.op
                )));
            }
            if op == "!=" {
                op = "IS DISTINCT FROM";
            }
            return Ok(format!("{col} {op} {}", self.next(DslArg::I32(n))));
        }
        if let Some(col) = known_array_field(&f) {
            return match e.op.as_str() {
                "==" => Ok(format!(
                    "{} = ANY({col})",
                    self.next(DslArg::Str(e.value.clone()))
                )),
                "!=" => Ok(format!(
                    "NOT ({} = ANY({col}))",
                    self.next(DslArg::Str(e.value.clone()))
                )),
                "=" => {
                    let p = self.next(DslArg::Str(format!("%{}%", e.value)));
                    Ok(format!(
                        "EXISTS (SELECT 1 FROM unnest({col}) t(v) WHERE v ILIKE {p})"
                    ))
                }
                _ => Err(DbError::InvalidArgument(format!(
                    "array field {f} does not support operator {}",
                    e.op
                ))),
            };
        }
        if let Some(col) = known_string_field(&f) {
            return match e.op.as_str() {
                "=" => Ok(format!(
                    "{col} ILIKE {}",
                    self.next(DslArg::Str(format!("%{}%", e.value)))
                )),
                "==" => Ok(format!(
                    "{col} = {}",
                    self.next(DslArg::Str(e.value.clone()))
                )),
                "!=" => Ok(format!(
                    "({col} IS NULL OR {col} NOT ILIKE {})",
                    self.next(DslArg::Str(format!("%{}%", e.value)))
                )),
                _ => Err(DbError::InvalidArgument(format!(
                    "string field {f} does not support operator {}",
                    e.op
                ))),
            };
        }
        Err(DbError::InvalidArgument(format!("unknown field: {f}")))
    }
}

pub(crate) fn build_dsl_where(node: Option<&AstNode>) -> Result<(String, Vec<DslArg>)> {
    build_dsl_where_base(node, 0)
}

pub(crate) fn build_dsl_where_base(
    node: Option<&AstNode>,
    base: usize,
) -> Result<(String, Vec<DslArg>)> {
    let Some(node) = node else {
        return Ok(("1=1".to_string(), Vec::new()));
    };
    let mut b = WhereBuilder {
        args: Vec::new(),
        base,
    };
    let clause = b.build(node)?;
    Ok((clause, b.args))
}

fn try_parse_field_expr(s: &str, pos: usize) -> Option<(Expr, usize)> {
    let bytes = s.as_bytes();
    let mut i = pos;
    if i >= bytes.len() || !is_ident_start(bytes[i]) {
        return None;
    }
    while i < bytes.len() && is_ident_char(bytes[i]) {
        i += 1;
    }
    let field = s[pos..i].to_lowercase();
    if !is_known_field(&field) || i >= bytes.len() {
        return None;
    }
    let op = if i + 1 < bytes.len()
        && matches!(bytes[i], b'=' | b'!' | b'>' | b'<')
        && bytes[i + 1] == b'='
    {
        let op = &s[i..i + 2];
        i += 2;
        op.to_string()
    } else if matches!(bytes[i], b'>' | b'<' | b'=') {
        let op = &s[i..i + 1];
        i += 1;
        op.to_string()
    } else {
        return None;
    };
    let (value, end) = read_token(s, i);
    if end == i {
        return None;
    }
    Some((
        Expr {
            field,
            op,
            value,
        },
        end,
    ))
}

fn read_token(s: &str, pos: usize) -> (String, usize) {
    let bytes = s.as_bytes();
    if pos >= bytes.len() {
        return (String::new(), pos);
    }
    if bytes[pos] == b'"' {
        let mut i = pos + 1;
        while i < bytes.len() && bytes[i] != b'"' {
            i += 1;
        }
        let val = s[pos + 1..i].to_string();
        if i < bytes.len() {
            i += 1;
        }
        return (val, i);
    }
    let mut i = pos;
    while i < bytes.len() {
        let ch = s[i..].chars().next().unwrap();
        if ch.is_whitespace() || ch == '(' || ch == ')' {
            break;
        }
        i += ch.len_utf8();
    }
    (s[pos..i].to_string(), i)
}

fn is_ident_start(c: u8) -> bool {
    c == b'_' || c.is_ascii_alphabetic()
}

fn is_ident_char(c: u8) -> bool {
    is_ident_start(c) || c.is_ascii_digit()
}

pub fn validate_dsl(dsl: &str) -> Result<()> {
    let node = parse_dsl(dsl)?;
    let _ = build_dsl_where(node.as_ref())?;
    Ok(())
}

fn bind_dsl_args<'q>(
    mut q: sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>,
    args: &'q [DslArg],
) -> sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments> {
    for a in args {
        q = match a {
            DslArg::Str(s) => q.bind(s.as_str()),
            DslArg::I64(n) => q.bind(*n),
            DslArg::I32(n) => q.bind(*n),
        };
    }
    q
}

impl<'a> AssetStore<'a> {
    pub async fn count_dsl(&self, dsl: &str, typ: &str, task_id: i64) -> Result<i64> {
        self.count_dsl_for_company(dsl, typ, task_id, 0).await
    }

    pub async fn count_dsl_for_company(
        &self,
        dsl: &str,
        typ: &str,
        task_id: i64,
        company_id: i64,
    ) -> Result<i64> {
        let node = parse_dsl(dsl)?;
        let (mut where_clause, mut args) = build_dsl_where(node.as_ref())?;
        if !typ.is_empty() {
            args.push(DslArg::Str(typ.to_string()));
            where_clause.push_str(&format!(" AND type = ${}", args.len()));
        }
        if task_id > 0 {
            args.push(DslArg::I64(task_id));
            where_clause.push_str(&format!(" AND ${} = ANY(task_ids)", args.len()));
        }
        if company_id > 0 {
            args.push(DslArg::I64(company_id));
            where_clause.push_str(&format!(" AND company_id = ${}", args.len()));
        }
        let q = format!("SELECT count(*) FROM assets WHERE {where_clause}");
        let row = bind_dsl_args(sqlx::query(sqlx::AssertSqlSafe(q.as_str())), &args)
            .fetch_one(&self.db.pool)
            .await?;
        let n: i64 = sqlx::Row::try_get(&row, 0)?;
        Ok(n)
    }

    pub async fn query_dsl(
        &self,
        dsl: &str,
        typ: &str,
        task_id: i64,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<Asset>> {
        self.query_dsl_for_company(dsl, typ, task_id, 0, limit, offset)
            .await
    }

    pub async fn query_dsl_for_company(
        &self,
        dsl: &str,
        typ: &str,
        task_id: i64,
        company_id: i64,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<Asset>> {
        let limit = if limit <= 0 { 50 } else { limit };
        let offset = if offset < 0 { 0 } else { offset };
        let node = parse_dsl(dsl)?;
        let (mut where_clause, mut args) = build_dsl_where(node.as_ref())?;
        if !typ.is_empty() {
            args.push(DslArg::Str(typ.to_string()));
            where_clause.push_str(&format!(" AND type = ${}", args.len()));
        }
        if task_id > 0 {
            args.push(DslArg::I64(task_id));
            where_clause.push_str(&format!(" AND ${} = ANY(task_ids)", args.len()));
        }
        if company_id > 0 {
            args.push(DslArg::I64(company_id));
            where_clause.push_str(&format!(" AND company_id = ${}", args.len()));
        }
        args.push(DslArg::I64(limit));
        args.push(DslArg::I64(offset));
        let q = format!(
            "{ASSET_SELECT_COLS} WHERE {where_clause} ORDER BY last_seen DESC, id DESC LIMIT ${} OFFSET ${}",
            args.len() - 1,
            args.len()
        );
        let rows = bind_dsl_args(sqlx::query(sqlx::AssertSqlSafe(q.as_str())), &args)
            .fetch_all(&self.db.pool)
            .await?;
        let mut assets = scan_assets(&rows)?;
        if task_id > 0 {
            self.hydrate_task_asset_sources(task_id, &mut assets)
                .await?;
        }
        Ok(assets)
    }

    pub async fn query_dsl_in_scope(
        &self,
        dsl: &str,
        typ: &str,
        task_id: i64,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<Asset>> {
        if task_id <= 0 {
            return self.query_dsl(dsl, typ, 0, limit, offset).await;
        }
        let limit = if limit <= 0 { 50 } else { limit };
        let offset = if offset < 0 { 0 } else { offset };
        let node = parse_dsl(dsl)?;
        let (mut where_clause, dsl_args) = build_dsl_where_base(node.as_ref(), 1)?;
        let mut args = vec![DslArg::I64(task_id)];
        args.extend(dsl_args);
        if !typ.is_empty() {
            args.push(DslArg::Str(typ.to_string()));
            where_clause.push_str(&format!(" AND type = ${}", args.len()));
        }
        where_clause.push_str(" AND id IN (SELECT id FROM target)");
        args.push(DslArg::I64(limit));
        args.push(DslArg::I64(offset));
        let q = format!(
            "WITH {SCOPE_TARGET_CTE} {ASSET_SELECT_COLS} WHERE {where_clause} ORDER BY last_seen DESC, id DESC LIMIT ${} OFFSET ${}",
            args.len() - 1,
            args.len()
        );
        let rows = bind_dsl_args(sqlx::query(sqlx::AssertSqlSafe(q.as_str())), &args)
            .fetch_all(&self.db.pool)
            .await?;
        let mut assets = scan_assets(&rows)?;
        self.hydrate_task_asset_sources(task_id, &mut assets)
            .await?;
        Ok(assets)
    }

    pub async fn get_by_ids_in_scope(&self, task_id: i64, ids: &[i64]) -> Result<Vec<Asset>> {
        if task_id <= 0 {
            return self.get_by_ids(ids).await;
        }
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let q = format!(
            "WITH {SCOPE_TARGET_CTE} {ASSET_SELECT_COLS}
             WHERE id = ANY($2::bigint[])
               AND id IN (SELECT id FROM target)
             ORDER BY last_seen DESC, id DESC"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(q.as_str()))
            .bind(task_id)
            .bind(ids)
            .fetch_all(&self.db.pool)
            .await?;
        let mut assets = scan_assets(&rows)?;
        self.hydrate_task_asset_sources(task_id, &mut assets)
            .await?;
        Ok(assets)
    }
}
