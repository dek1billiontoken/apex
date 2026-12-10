use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use super::ast::*;

pub const MAX_SOURCE_BYTES: usize = 64 * 1024;

pub static ALLOWED_IMPORTS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        "strings",
        "bytes",
        "encoding/json",
        "encoding/base64",
        "encoding/hex",
        "net/url",
        "regexp",
        "crypto/sha256",
        "crypto/hmac",
        "strconv",
        "errors",
    ]
    .into_iter()
    .collect()
});

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Int(i64),
    Float(f64),
    Str(String),
    Char(i64),
    Package,
    Import,
    Const,
    Var,
    Type,
    Func,
    Return,
    If,
    Else,
    For,
    Range,
    Break,
    Continue,
    Go,
    Defer,
    Select,
    Switch,
    Chan,
    Goto,
    Map,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Semi,
    Colon,
    Dot,
    Define,
    Assign,
    AddAssign,
    SubAssign,
    Inc,
    Dec,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Bang,
    Amp,
    LAnd,
    LOr,
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    SendOp,
    Eof,
}

fn tokenize(src: &str) -> Result<Vec<Tok>, String> {
    let b = src.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    let mut need_semi = false;

    let push_tok = |tok: Tok, semi: bool, out: &mut Vec<Tok>, need_semi: &mut bool| {
        out.push(tok);
        *need_semi = semi;
    };

    while i < b.len() {
        let c = b[i];
        if c == b' ' || c == b'\t' || c == b'\r' {
            i += 1;
            continue;
        }
        if c == b'\n' {
            if need_semi {
                out.push(Tok::Semi);
                need_semi = false;
            }
            i += 1;
            continue;
        }
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            i += 2;
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
            i += 2;
            let mut has_nl = false;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                if b[i] == b'\n' {
                    has_nl = true;
                }
                i += 1;
            }
            if i + 1 >= b.len() {
                return Err("unterminated block comment".to_string());
            }
            i += 2;
            if has_nl && need_semi {
                out.push(Tok::Semi);
                need_semi = false;
            }
            continue;
        }

        // Raw string literal
        if c == b'`' {
            i += 1;
            let start = i;
            while i < b.len() && b[i] != b'`' {
                i += 1;
            }
            if i >= b.len() {
                return Err("unterminated raw string".to_string());
            }
            let s = src[start..i].to_string();
            i += 1;
            push_tok(Tok::Str(s), true, &mut out, &mut need_semi);
            continue;
        }

        // Interpreted string literal
        if c == b'"' {
            i += 1;
            let mut s = String::new();
            while i < b.len() && b[i] != b'"' {
                if b[i] == b'\\' {
                    i += 1;
                    if i >= b.len() {
                        return Err("unterminated string escape".to_string());
                    }
                    match b[i] {
                        b'n' => s.push('\n'),
                        b'r' => s.push('\r'),
                        b't' => s.push('\t'),
                        b'\\' => s.push('\\'),
                        b'"' => s.push('"'),
                        b'x' if i + 2 < b.len() => {
                            let h = &src[i + 1..i + 3];
                            let v = u8::from_str_radix(h, 16)
                                .map_err(|_| "invalid hex escape".to_string())?;
                            s.push(v as char);
                            i += 2;
                        }
                        other => s.push(other as char),
                    }
                } else {
                    let ch = src[i..].chars().next().unwrap();
                    s.push(ch);
                    i += ch.len_utf8();
                    continue;
                }
                i += 1;
            }
            if i >= b.len() {
                return Err("unterminated string".to_string());
            }
            i += 1;
            push_tok(Tok::Str(s), true, &mut out, &mut need_semi);
            continue;
        }

        // Char literal
        if c == b'\'' {
            i += 1;
            if i >= b.len() {
                return Err("unterminated char literal".to_string());
            }
            let ch = if b[i] == b'\\' {
                i += 1;
                if i >= b.len() {
                    return Err("unterminated char escape".to_string());
                }
                let escaped = match b[i] {
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'\\' => '\\',
                    b'\'' => '\'',
                    b'0' => '\0',
                    other => other as char,
                };
                i += 1;
                escaped
            } else {
                let ch = src[i..].chars().next().unwrap();
                i += ch.len_utf8();
                ch
            };
            if i >= b.len() || b[i] != b'\'' {
                return Err("unterminated char literal".to_string());
            }
            i += 1;
            push_tok(Tok::Char(ch as i64), true, &mut out, &mut need_semi);
            continue;
        }

        // Numbers
        if c.is_ascii_digit() {
            let start = i;
            let mut is_float = false;
            if c == b'0' && i + 1 < b.len() && (b[i + 1] == b'x' || b[i + 1] == b'X') {
                i += 2;
                while i < b.len() && (b[i].is_ascii_hexdigit() || b[i] == b'_') {
                    i += 1;
                }
                let raw = src[start + 2..i].replace('_', "");
                let val = i64::from_str_radix(&raw, 16)
                    .map_err(|e| format!("invalid hex int: {e}"))?;
                push_tok(Tok::Int(val), true, &mut out, &mut need_semi);
                continue;
            }
            while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'_') {
                i += 1;
            }
            if i < b.len() && b[i] == b'.' && (i + 1 >= b.len() || b[i + 1] != b'.') {
                is_float = true;
                i += 1;
                while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'_') {
                    i += 1;
                }
            }
            if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
                is_float = true;
                i += 1;
                if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
                    i += 1;
                }
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let raw = src[start..i].replace('_', "");
            if is_float {
                let f: f64 = raw.parse().map_err(|e| format!("invalid float: {e}"))?;
                push_tok(Tok::Float(f), true, &mut out, &mut need_semi);
            } else {
                let n: i64 = raw.parse().map_err(|e| format!("invalid int: {e}"))?;
                push_tok(Tok::Int(n), true, &mut out, &mut need_semi);
            }
            continue;
        }

        // Identifiers / keywords
        if c.is_ascii_alphabetic() || c == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let ident = &src[start..i];
            let (tok, semi) = match ident {
                "package" => (Tok::Package, false),
                "import" => (Tok::Import, false),
                "const" => (Tok::Const, false),
                "var" => (Tok::Var, false),
                "type" => (Tok::Type, false),
                "func" => (Tok::Func, false),
                "return" => (Tok::Return, true),
                "if" => (Tok::If, false),
                "else" => (Tok::Else, false),
                "for" => (Tok::For, false),
                "range" => (Tok::Range, false),
                "break" => (Tok::Break, true),
                "continue" => (Tok::Continue, true),
                "go" => (Tok::Go, false),
                "defer" => (Tok::Defer, false),
                "select" => (Tok::Select, false),
                "switch" => (Tok::Switch, false),
                "chan" => (Tok::Chan, false),
                "goto" => (Tok::Goto, false),
                "map" => (Tok::Map, false),
                _ => (Tok::Ident(ident.to_string()), true),
            };
            push_tok(tok, semi, &mut out, &mut need_semi);
            continue;
        }

        // Two-char operators
        let two = if i + 1 < b.len() { &src[i..i + 2] } else { "" };
        match two {
            ":=" => {
                push_tok(Tok::Define, false, &mut out, &mut need_semi);
                i += 2;
                continue;
            }
            "+=" => {
                push_tok(Tok::AddAssign, false, &mut out, &mut need_semi);
                i += 2;
                continue;
            }
            "-=" => {
                push_tok(Tok::SubAssign, false, &mut out, &mut need_semi);
                i += 2;
                continue;
            }
            "++" => {
                push_tok(Tok::Inc, true, &mut out, &mut need_semi);
                i += 2;
                continue;
            }
            "--" => {
                push_tok(Tok::Dec, true, &mut out, &mut need_semi);
                i += 2;
                continue;
            }
            "&&" => {
                push_tok(Tok::LAnd, false, &mut out, &mut need_semi);
                i += 2;
                continue;
            }
            "||" => {
                push_tok(Tok::LOr, false, &mut out, &mut need_semi);
                i += 2;
                continue;
            }
            "==" => {
                push_tok(Tok::Eq, false, &mut out, &mut need_semi);
                i += 2;
                continue;
            }
            "!=" => {
                push_tok(Tok::Neq, false, &mut out, &mut need_semi);
                i += 2;
                continue;
            }
            "<=" => {
                push_tok(Tok::Le, false, &mut out, &mut need_semi);
                i += 2;
                continue;
            }
            ">=" => {
                push_tok(Tok::Ge, false, &mut out, &mut need_semi);
                i += 2;
                continue;
            }
            "<-" => {
                push_tok(Tok::SendOp, false, &mut out, &mut need_semi);
                i += 2;
                continue;
            }
            _ => {}
        }

        // Single-char operators
        i += 1;
        match c {
            b'(' => push_tok(Tok::LParen, false, &mut out, &mut need_semi),
            b')' => push_tok(Tok::RParen, true, &mut out, &mut need_semi),
            b'{' => push_tok(Tok::LBrace, false, &mut out, &mut need_semi),
            b'}' => push_tok(Tok::RBrace, true, &mut out, &mut need_semi),
            b'[' => push_tok(Tok::LBracket, false, &mut out, &mut need_semi),
            b']' => push_tok(Tok::RBracket, true, &mut out, &mut need_semi),
            b',' => push_tok(Tok::Comma, false, &mut out, &mut need_semi),
            b';' => push_tok(Tok::Semi, false, &mut out, &mut need_semi),
            b':' => push_tok(Tok::Colon, false, &mut out, &mut need_semi),
            b'.' => push_tok(Tok::Dot, false, &mut out, &mut need_semi),
            b'=' => push_tok(Tok::Assign, false, &mut out, &mut need_semi),
            b'+' => push_tok(Tok::Plus, false, &mut out, &mut need_semi),
            b'-' => push_tok(Tok::Minus, false, &mut out, &mut need_semi),
            b'*' => push_tok(Tok::Star, false, &mut out, &mut need_semi),
            b'/' => push_tok(Tok::Slash, false, &mut out, &mut need_semi),
            b'%' => push_tok(Tok::Percent, false, &mut out, &mut need_semi),
            b'!' => push_tok(Tok::Bang, false, &mut out, &mut need_semi),
            b'&' => push_tok(Tok::Amp, false, &mut out, &mut need_semi),
            b'<' => push_tok(Tok::Lt, false, &mut out, &mut need_semi),
            b'>' => push_tok(Tok::Gt, false, &mut out, &mut need_semi),
            _ => return Err(format!("unexpected character '{}'", c as char)),
        }
    }
    if need_semi {
        out.push(Tok::Semi);
    }
    out.push(Tok::Eof);
    Ok(out)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> &Tok {
        self.toks.get(self.pos).unwrap_or(&Tok::Eof)
    }

    fn peek_n(&self, n: usize) -> &Tok {
        self.toks.get(self.pos + n).unwrap_or(&Tok::Eof)
    }

    fn bump(&mut self) -> Tok {
        let t = self.peek().clone();
        if self.pos < self.toks.len() {
            self.pos += 1;
        }
        t
    }

    fn eat_semi(&mut self) {
        while matches!(self.peek(), Tok::Semi) {
            self.bump();
        }
    }

    fn expect(&mut self, expected: &Tok) -> Result<(), String> {
        if self.peek() == expected {
            self.bump();
            Ok(())
        } else {
            Err(format!("expected {:?}, got {:?}", expected, self.peek()))
        }
    }

    fn expect_ident(&mut self) -> Result<String, String> {
        match self.bump() {
            Tok::Ident(s) => Ok(s),
            other => Err(format!("expected identifier, got {:?}", other)),
        }
    }

    fn parse_program(&mut self, phase: &str) -> Result<Program, String> {
        self.eat_semi();
        if !matches!(self.peek(), Tok::Package) {
            return Err("hook must declare 'package hook'".to_string());
        }
        self.bump();
        let pkg_name = self.expect_ident()?;
        if pkg_name != "hook" {
            return Err("hook must declare 'package hook'".to_string());
        }
        self.eat_semi();

        let mut imports = HashMap::new();
        let mut funcs = HashMap::new();
        let mut consts = HashMap::new();

        while !matches!(self.peek(), Tok::Eof) {
            match self.peek().clone() {
                Tok::Import => {
                    self.bump();
                    if matches!(self.peek(), Tok::LParen) {
                        self.bump();
                        self.eat_semi();
                        while !matches!(self.peek(), Tok::RParen | Tok::Eof) {
                            self.parse_import_spec(&mut imports)?;
                            self.eat_semi();
                        }
                        self.expect(&Tok::RParen)?;
                    } else {
                        self.parse_import_spec(&mut imports)?;
                    }
                    self.eat_semi();
                }
                Tok::Const => {
                    self.bump();
                    if matches!(self.peek(), Tok::LParen) {
                        self.bump();
                        self.eat_semi();
                        while !matches!(self.peek(), Tok::RParen | Tok::Eof) {
                            self.parse_const_spec(&mut consts)?;
                            self.eat_semi();
                        }
                        self.expect(&Tok::RParen)?;
                    } else {
                        self.parse_const_spec(&mut consts)?;
                    }
                    self.eat_semi();
                }
                Tok::Var => {
                    return Err("package-level variables are forbidden (hooks must be stateless)".to_string());
                }
                Tok::Type => {
                    return Err("custom package-level types are not supported in hooks".to_string());
                }
                Tok::Func => {
                    let decl = self.parse_func_decl()?;
                    if decl.name == "init" {
                        return Err("init() is forbidden in hooks".to_string());
                    }
                    if funcs.contains_key(&decl.name) {
                        return Err(format!("invalid or duplicate function {:?}", decl.name));
                    }
                    funcs.insert(decl.name.clone(), decl);
                    self.eat_semi();
                }
                other => return Err(format!("unsupported top-level token {:?}", other)),
            }
        }

        let (entry_name, want_params) = if phase == "response" {
            ("OnResponse", 2)
        } else {
            ("OnRequest", 1)
        };
        let entry = funcs
            .get(entry_name)
            .cloned()
            .ok_or_else(|| format!("phase {:?} requires function {}", phase, entry_name))?;
        if entry.params.len() != want_params || entry.num_results != 1 {
            return Err(format!(
                "{entry_name} must accept {want_params} parameter(s) and return error"
            ));
        }

        Ok(Program {
            phase: phase.to_string(),
            imports,
            funcs,
            consts,
            entry,
        })
    }

    fn parse_import_spec(&mut self, imports: &mut HashMap<String, String>) -> Result<(), String> {
        let alias = match self.peek().clone() {
            Tok::Ident(s) => {
                self.bump();
                if s == "_" {
                    return Err("blank import is not allowed".to_string());
                }
                Some(s)
            }
            Tok::Dot => {
                return Err("dot import is not allowed".to_string());
            }
            _ => None,
        };
        let path = match self.bump() {
            Tok::Str(s) => s,
            other => return Err(format!("expected import path string, got {:?}", other)),
        };
        if !ALLOWED_IMPORTS.contains(path.as_str()) {
            return Err(format!("forbidden import {:?}", path));
        }
        let default_alias = path.rsplit('/').next().unwrap_or(&path).to_string();
        imports.insert(alias.unwrap_or(default_alias), path);
        Ok(())
    }

    fn parse_const_spec(&mut self, consts: &mut HashMap<String, ConstVal>) -> Result<(), String> {
        let mut names = vec![self.expect_ident()?];
        while matches!(self.peek(), Tok::Comma) {
            self.bump();
            names.push(self.expect_ident()?);
        }
        if !matches!(self.peek(), Tok::Assign) {
            return Err("const declarations must have explicit values".to_string());
        }
        self.bump();
        let mut vals = vec![self.parse_const_expr()?];
        while matches!(self.peek(), Tok::Comma) {
            self.bump();
            vals.push(self.parse_const_expr()?);
        }
        if names.len() != vals.len() {
            return Err("const declarations must have explicit values".to_string());
        }
        for (n, v) in names.into_iter().zip(vals.into_iter()) {
            consts.insert(n, v);
        }
        Ok(())
    }

    fn parse_const_expr(&mut self) -> Result<ConstVal, String> {
        match self.bump() {
            Tok::Int(n) => Ok(ConstVal::Int(n)),
            Tok::Float(f) => Ok(ConstVal::Float(f)),
            Tok::Str(s) => Ok(ConstVal::Str(s)),
            Tok::Char(c) => Ok(ConstVal::Int(c)),
            Tok::Ident(id) if id == "true" => Ok(ConstVal::Bool(true)),
            Tok::Ident(id) if id == "false" => Ok(ConstVal::Bool(false)),
            Tok::Minus => match self.parse_const_expr()? {
                ConstVal::Int(n) => Ok(ConstVal::Int(-n)),
                ConstVal::Float(f) => Ok(ConstVal::Float(-f)),
                _ => Err("unsupported unary minus in const".to_string()),
            },
            other => Err(format!("unsupported const expression {:?}", other)),
        }
    }

    fn parse_func_decl(&mut self) -> Result<FuncDecl, String> {
        self.expect(&Tok::Func)?;
        if matches!(self.peek(), Tok::LParen) {
            return Err("custom receiver methods are not supported in hooks".to_string());
        }
        let name = self.expect_ident()?;
        let params = self.parse_param_list()?;
        let num_results = self.parse_result_count()?;
        let body = self.parse_block()?;
        Ok(FuncDecl {
            name,
            params,
            num_results,
            body,
        })
    }

    fn parse_param_list(&mut self) -> Result<Vec<String>, String> {
        self.expect(&Tok::LParen)?;
        let mut params = Vec::new();
        while !matches!(self.peek(), Tok::RParen | Tok::Eof) {
            let mut group_names = Vec::new();
            let first = self.expect_ident()?;
            group_names.push(first);
            while matches!(self.peek(), Tok::Comma) {
                self.bump();
                if matches!(self.peek(), Tok::Ident(_))
                    && !matches!(self.peek_n(1), Tok::Comma | Tok::RParen)
                {
                    group_names.push(self.expect_ident()?);
                } else {
                    break;
                }
            }
            let _ty = self.parse_type()?;
            params.extend(group_names);
            if matches!(self.peek(), Tok::Comma) {
                self.bump();
            } else {
                break;
            }
        }
        self.expect(&Tok::RParen)?;
        Ok(params)
    }

    fn parse_result_count(&mut self) -> Result<usize, String> {
        if matches!(self.peek(), Tok::LBrace) {
            return Ok(0);
        }
        if matches!(self.peek(), Tok::LParen) {
            self.bump();
            let mut count = 0usize;
            while !matches!(self.peek(), Tok::RParen | Tok::Eof) {
                if matches!(self.peek(), Tok::Ident(_))
                    && !matches!(self.peek_n(1), Tok::Comma | Tok::RParen | Tok::LBracket)
                {
                    self.bump();
                }
                let _ty = self.parse_type()?;
                count += 1;
                if matches!(self.peek(), Tok::Comma) {
                    self.bump();
                } else {
                    break;
                }
            }
            self.expect(&Tok::RParen)?;
            return Ok(count);
        }
        let _ty = self.parse_type()?;
        Ok(1)
    }

    fn parse_type(&mut self) -> Result<TypeExpr, String> {
        match self.peek().clone() {
            Tok::Star => {
                self.bump();
                let inner = self.parse_type()?;
                Ok(TypeExpr::Pointer(Box::new(inner)))
            }
            Tok::LBracket => {
                self.bump();
                self.expect(&Tok::RBracket)?;
                let elem = self.parse_type()?;
                Ok(TypeExpr::Slice(Box::new(elem)))
            }
            Tok::Map => {
                self.bump();
                self.expect(&Tok::LBracket)?;
                let k = self.parse_type()?;
                self.expect(&Tok::RBracket)?;
                let v = self.parse_type()?;
                Ok(TypeExpr::Map(Box::new(k), Box::new(v)))
            }
            Tok::Chan => Err("channels and select are forbidden in hooks".to_string()),
            Tok::Ident(mut name) => {
                self.bump();
                if matches!(self.peek(), Tok::Dot) {
                    self.bump();
                    let sub = self.expect_ident()?;
                    name = format!("{name}.{sub}");
                }
                if name == "any" {
                    return Ok(TypeExpr::Ident("any".to_string()));
                }
                Ok(TypeExpr::Ident(name))
            }
            _ if matches!(self.peek(), Tok::LBrace) => {
                // interface{}
                Err("unexpected '{' in type".to_string())
            }
            other => Err(format!("expected type, got {:?}", other)),
        }
    }

    fn parse_block(&mut self) -> Result<Vec<Stmt>, String> {
        self.expect(&Tok::LBrace)?;
        self.eat_semi();
        let mut stmts = Vec::new();
        while !matches!(self.peek(), Tok::RBrace | Tok::Eof) {
            stmts.push(self.parse_stmt()?);
            self.eat_semi();
        }
        self.expect(&Tok::RBrace)?;
        Ok(stmts)
    }

    fn parse_stmt(&mut self) -> Result<Stmt, String> {
        match self.peek().clone() {
            Tok::Semi => {
                self.bump();
                Ok(Stmt::Empty)
            }
            Tok::LBrace => Ok(Stmt::Block(self.parse_block()?)),
            Tok::Go => Err("goroutines ('go') are forbidden in hooks".to_string()),
            Tok::Defer => Err("defer is forbidden in hooks".to_string()),
            Tok::Select | Tok::Chan => Err("channels and select are forbidden in hooks".to_string()),
            Tok::Switch => Err("switch is not supported in hooks; use if / else if".to_string()),
            Tok::Goto => Err("goto is forbidden in hooks".to_string()),
            Tok::Break => {
                self.bump();
                Ok(Stmt::Break)
            }
            Tok::Continue => {
                self.bump();
                Ok(Stmt::Continue)
            }
            Tok::Return => {
                self.bump();
                let mut res = Vec::new();
                if !matches!(self.peek(), Tok::Semi | Tok::RBrace | Tok::Eof) {
                    res.push(self.parse_expr(false)?);
                    while matches!(self.peek(), Tok::Comma) {
                        self.bump();
                        res.push(self.parse_expr(false)?);
                    }
                }
                Ok(Stmt::Return(res))
            }
            Tok::Var => {
                self.bump();
                let mut names = vec![self.expect_ident()?];
                while matches!(self.peek(), Tok::Comma) {
                    self.bump();
                    names.push(self.expect_ident()?);
                }
                let ty = if !matches!(self.peek(), Tok::Assign) {
                    self.parse_type()?
                } else {
                    TypeExpr::Other
                };
                let mut values = Vec::new();
                if matches!(self.peek(), Tok::Assign) {
                    self.bump();
                    values.push(self.parse_expr(false)?);
                    while matches!(self.peek(), Tok::Comma) {
                        self.bump();
                        values.push(self.parse_expr(false)?);
                    }
                }
                Ok(Stmt::VarDecl { names, ty, values })
            }
            Tok::If => self.parse_if(),
            Tok::For => self.parse_for(),
            _ => self.parse_simple_stmt(false),
        }
    }

    fn parse_if(&mut self) -> Result<Stmt, String> {
        self.expect(&Tok::If)?;
        let first = self.parse_simple_stmt(true)?;
        let (init, cond) = if matches!(self.peek(), Tok::Semi) {
            self.bump();
            let c = self.parse_expr(true)?;
            (Some(Box::new(first)), c)
        } else {
            match first {
                Stmt::Expr(c) => (None, c),
                _ => return Err("if condition must be expression".to_string()),
            }
        };
        let body = self.parse_block()?;
        let else_stmt = if matches!(self.peek(), Tok::Else) {
            self.bump();
            if matches!(self.peek(), Tok::If) {
                Some(Box::new(self.parse_if()?))
            } else {
                Some(Box::new(Stmt::Block(self.parse_block()?)))
            }
        } else {
            None
        };
        Ok(Stmt::If {
            init,
            cond,
            body,
            else_stmt,
        })
    }

    fn parse_for(&mut self) -> Result<Stmt, String> {
        self.expect(&Tok::For)?;
        if matches!(self.peek(), Tok::LBrace) {
            let body = self.parse_block()?;
            return Ok(Stmt::For {
                init: None,
                cond: None,
                post: None,
                body,
            });
        }
        if matches!(self.peek(), Tok::Range) {
            self.bump();
            let expr = self.parse_expr(true)?;
            let body = self.parse_block()?;
            return Ok(Stmt::Range {
                key: None,
                val: None,
                define: false,
                expr,
                body,
            });
        }
        let first = self.parse_simple_stmt(true)?;
        if let Stmt::Range {
            key,
            val,
            define,
            expr,
            ..
        } = first
        {
            let body = self.parse_block()?;
            return Ok(Stmt::Range {
                key,
                val,
                define,
                expr,
                body,
            });
        }
        if matches!(self.peek(), Tok::LBrace) {
            let cond = match first {
                Stmt::Expr(e) => e,
                _ => return Err("for condition must be expression".to_string()),
            };
            let body = self.parse_block()?;
            return Ok(Stmt::For {
                init: None,
                cond: Some(cond),
                post: None,
                body,
            });
        }
        self.expect(&Tok::Semi)?;
        let cond = if !matches!(self.peek(), Tok::Semi) {
            Some(self.parse_expr(true)?)
        } else {
            None
        };
        self.expect(&Tok::Semi)?;
        let post = if !matches!(self.peek(), Tok::LBrace) {
            Some(Box::new(self.parse_simple_stmt(true)?))
        } else {
            None
        };
        let body = self.parse_block()?;
        Ok(Stmt::For {
            init: Some(Box::new(first)),
            cond,
            post,
            body,
        })
    }

    fn parse_simple_stmt(&mut self, no_brace: bool) -> Result<Stmt, String> {
        let mut lhs = vec![self.parse_expr(no_brace)?];
        while matches!(self.peek(), Tok::Comma) {
            self.bump();
            lhs.push(self.parse_expr(no_brace)?);
        }
        match self.peek().clone() {
            Tok::Inc => {
                self.bump();
                if lhs.len() != 1 {
                    return Err("inc expects single target".to_string());
                }
                Ok(Stmt::IncDec {
                    target: lhs.pop().unwrap(),
                    inc: true,
                })
            }
            Tok::Dec => {
                self.bump();
                if lhs.len() != 1 {
                    return Err("dec expects single target".to_string());
                }
                Ok(Stmt::IncDec {
                    target: lhs.pop().unwrap(),
                    inc: false,
                })
            }
            Tok::Define | Tok::Assign | Tok::AddAssign | Tok::SubAssign => {
                let op = match self.bump() {
                    Tok::Define => AssignOp::Define,
                    Tok::Assign => AssignOp::Assign,
                    Tok::AddAssign => AssignOp::AddAssign,
                    Tok::SubAssign => AssignOp::SubAssign,
                    _ => unreachable!(),
                };
                if matches!(self.peek(), Tok::Range) {
                    self.bump();
                    let expr = self.parse_expr(no_brace)?;
                    let ident_name = |e: &Expr| -> Result<String, String> {
                        match e {
                            Expr::Ident(s) => Ok(s.clone()),
                            _ => Err("range target must be identifier".to_string()),
                        }
                    };
                    let key = if !lhs.is_empty() {
                        Some(ident_name(&lhs[0])?)
                    } else {
                        None
                    };
                    let val = if lhs.len() > 1 {
                        Some(ident_name(&lhs[1])?)
                    } else {
                        None
                    };
                    return Ok(Stmt::Range {
                        key,
                        val,
                        define: op == AssignOp::Define,
                        expr,
                        body: Vec::new(),
                    });
                }
                let mut rhs = vec![self.parse_expr(no_brace)?];
                while matches!(self.peek(), Tok::Comma) {
                    self.bump();
                    rhs.push(self.parse_expr(no_brace)?);
                }
                Ok(Stmt::Assign { lhs, op, rhs })
            }
            _ => {
                if lhs.len() != 1 {
                    return Err("unexpected comma in expression statement".to_string());
                }
                Ok(Stmt::Expr(lhs.pop().unwrap()))
            }
        }
    }

    fn parse_expr(&mut self, no_brace: bool) -> Result<Expr, String> {
        self.parse_or(no_brace)
    }

    fn parse_or(&mut self, no_brace: bool) -> Result<Expr, String> {
        let mut left = self.parse_and(no_brace)?;
        while matches!(self.peek(), Tok::LOr) {
            self.bump();
            let right = self.parse_and(no_brace)?;
            left = Expr::Binary {
                op: BinaryOp::Or,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_and(&mut self, no_brace: bool) -> Result<Expr, String> {
        let mut left = self.parse_cmp(no_brace)?;
        while matches!(self.peek(), Tok::LAnd) {
            self.bump();
            let right = self.parse_cmp(no_brace)?;
            left = Expr::Binary {
                op: BinaryOp::And,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_cmp(&mut self, no_brace: bool) -> Result<Expr, String> {
        let mut left = self.parse_add(no_brace)?;
        loop {
            let op = match self.peek() {
                Tok::Eq => BinaryOp::Eq,
                Tok::Neq => BinaryOp::Neq,
                Tok::Lt => BinaryOp::Lt,
                Tok::Le => BinaryOp::Le,
                Tok::Gt => BinaryOp::Gt,
                Tok::Ge => BinaryOp::Ge,
                _ => break,
            };
            self.bump();
            let right = self.parse_add(no_brace)?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_add(&mut self, no_brace: bool) -> Result<Expr, String> {
        let mut left = self.parse_mul(no_brace)?;
        loop {
            let op = match self.peek() {
                Tok::Plus => BinaryOp::Add,
                Tok::Minus => BinaryOp::Sub,
                _ => break,
            };
            self.bump();
            let right = self.parse_mul(no_brace)?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_mul(&mut self, no_brace: bool) -> Result<Expr, String> {
        let mut left = self.parse_unary(no_brace)?;
        loop {
            let op = match self.peek() {
                Tok::Star => BinaryOp::Mul,
                Tok::Slash => BinaryOp::Div,
                Tok::Percent => BinaryOp::Rem,
                _ => break,
            };
            self.bump();
            let right = self.parse_unary(no_brace)?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self, no_brace: bool) -> Result<Expr, String> {
        match self.peek() {
            Tok::Bang => {
                self.bump();
                Ok(Expr::Unary {
                    op: UnaryOp::Not,
                    expr: Box::new(self.parse_unary(no_brace)?),
                })
            }
            Tok::Minus => {
                self.bump();
                Ok(Expr::Unary {
                    op: UnaryOp::Neg,
                    expr: Box::new(self.parse_unary(no_brace)?),
                })
            }
            Tok::Plus => {
                self.bump();
                Ok(Expr::Unary {
                    op: UnaryOp::Plus,
                    expr: Box::new(self.parse_unary(no_brace)?),
                })
            }
            Tok::Amp => Err("address-of (&) is not supported in hooks".to_string()),
            Tok::SendOp => Err("channels and select are forbidden in hooks".to_string()),
            _ => self.parse_postfix(no_brace),
        }
    }

    fn parse_postfix(&mut self, no_brace: bool) -> Result<Expr, String> {
        let mut expr = self.parse_primary(no_brace)?;
        loop {
            match self.peek() {
                Tok::Dot => {
                    self.bump();
                    if matches!(self.peek(), Tok::LParen) {
                        self.bump();
                        let ty = self.parse_type()?;
                        self.expect(&Tok::RParen)?;
                        expr = Expr::TypeAssert {
                            expr: Box::new(expr),
                            ty,
                        };
                    } else {
                        let field = self.expect_ident()?;
                        expr = Expr::Selector {
                            expr: Box::new(expr),
                            field,
                        };
                    }
                }
                Tok::LBracket => {
                    self.bump();
                    if matches!(self.peek(), Tok::Colon) {
                        self.bump();
                        let high = if !matches!(self.peek(), Tok::RBracket) {
                            Some(Box::new(self.parse_expr(false)?))
                        } else {
                            None
                        };
                        self.expect(&Tok::RBracket)?;
                        expr = Expr::Slice {
                            expr: Box::new(expr),
                            low: None,
                            high,
                        };
                    } else {
                        let first = self.parse_expr(false)?;
                        if matches!(self.peek(), Tok::Colon) {
                            self.bump();
                            let high = if !matches!(self.peek(), Tok::RBracket) {
                                Some(Box::new(self.parse_expr(false)?))
                            } else {
                                None
                            };
                            self.expect(&Tok::RBracket)?;
                            expr = Expr::Slice {
                                expr: Box::new(expr),
                                low: Some(Box::new(first)),
                                high,
                            };
                        } else {
                            self.expect(&Tok::RBracket)?;
                            expr = Expr::Index {
                                expr: Box::new(expr),
                                index: Box::new(first),
                            };
                        }
                    }
                }
                Tok::LParen => {
                    self.bump();
                    if let Expr::Ident(ref name) = expr {
                        if name == "make" {
                            let ty = self.parse_type()?;
                            let mut args = Vec::new();
                            while matches!(self.peek(), Tok::Comma) {
                                self.bump();
                                args.push(self.parse_expr(false)?);
                            }
                            self.expect(&Tok::RParen)?;
                            expr = Expr::Make { ty, args };
                            continue;
                        }
                        if matches!(
                            name.as_str(),
                            "recover" | "print" | "println" | "close" | "complex" | "real"
                                | "imag" | "new"
                        ) {
                            return Err(format!("builtin {:?} is forbidden in hooks", name));
                        }
                    }
                    let mut args = Vec::new();
                    while !matches!(self.peek(), Tok::RParen | Tok::Eof) {
                        args.push(self.parse_expr(false)?);
                        if matches!(self.peek(), Tok::Comma) {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    self.expect(&Tok::RParen)?;
                    expr = Expr::Call {
                        fun: Box::new(expr),
                        args,
                    };
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self, no_brace: bool) -> Result<Expr, String> {
        match self.peek().clone() {
            Tok::Int(n) => {
                self.bump();
                Ok(Expr::Int(n))
            }
            Tok::Float(f) => {
                self.bump();
                Ok(Expr::Float(f))
            }
            Tok::Str(s) => {
                self.bump();
                Ok(Expr::Str(s))
            }
            Tok::Char(c) => {
                self.bump();
                Ok(Expr::Char(c))
            }
            Tok::Ident(s) => {
                self.bump();
                Ok(Expr::Ident(s))
            }
            Tok::Func => Err("anonymous function literals are not supported in hooks".to_string()),
            Tok::LParen => {
                self.bump();
                let e = self.parse_expr(false)?;
                self.expect(&Tok::RParen)?;
                Ok(e)
            }
            Tok::LBracket | Tok::Map => {
                let ty = self.parse_type()?;
                if matches!(self.peek(), Tok::LParen) {
                    if let TypeExpr::Slice(ref elem) = ty {
                        if matches!(elem.as_ref(), TypeExpr::Ident(n) if n == "byte") {
                            self.bump();
                            let arg = self.parse_expr(false)?;
                            self.expect(&Tok::RParen)?;
                            return Ok(Expr::ByteCast(Box::new(arg)));
                        }
                    }
                    return Err("unsupported type conversion".to_string());
                }
                if no_brace || !matches!(self.peek(), Tok::LBrace) {
                    return Err("expected composite literal '{'".to_string());
                }
                let elts = self.parse_composite_elts()?;
                Ok(Expr::CompositeLit { ty, elts })
            }
            other => Err(format!("unexpected token in expression: {:?}", other)),
        }
    }

    fn parse_composite_elts(&mut self) -> Result<Vec<CompositeElt>, String> {
        self.expect(&Tok::LBrace)?;
        let mut elts = Vec::new();
        while !matches!(self.peek(), Tok::RBrace | Tok::Eof) {
            let first = self.parse_expr(false)?;
            if matches!(self.peek(), Tok::Colon) {
                self.bump();
                let val = self.parse_expr(false)?;
                elts.push(CompositeElt::KeyValue(first, val));
            } else {
                elts.push(CompositeElt::Expr(first));
            }
            if matches!(self.peek(), Tok::Comma) {
                self.bump();
            } else {
                break;
            }
        }
        self.expect(&Tok::RBrace)?;
        Ok(elts)
    }
}

pub fn compile(phase: &str, source: &str) -> Result<Program, String> {
    if phase != "request" && phase != "response" {
        return Err(format!("invalid hook phase {:?}", phase));
    }
    if source.is_empty() || source.len() > MAX_SOURCE_BYTES {
        return Err(format!(
            "hook source length must be 1..{MAX_SOURCE_BYTES} bytes"
        ));
    }
    let toks = tokenize(source)?;
    let mut p = Parser { toks, pos: 0 };
    p.parse_program(phase)
}
