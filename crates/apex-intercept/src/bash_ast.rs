#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinOp {
    Pipe,
    PipeAll,
    And,
    Or,
    Semi,
    Bg,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedirOp {
    WordHdoc, // <<<
    Hdoc,     // <<
    DashHdoc, // <<-
    RdrIn,    // <
    RdrInOut, // <>
    DplIn,    // <&
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcOp {
    CmdIn,  // <(
    CmdOut, // >(
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WordPart {
    Lit(String),
    SglQuoted { dollar: bool, value: String },
    DblQuoted { dollar: bool, parts: Vec<WordPart> },
    ProcSubst { op: ProcOp, stmts: Vec<Stmt> },
    ParamExp(String),
    CmdSubst(String),
    Other(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Word {
    pub parts: Vec<WordPart>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    pub n: Option<String>,
    pub op: RedirOp,
    pub word: Option<Word>,
    pub hdoc: Option<Word>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallExpr {
    pub args: Vec<Word>,
    pub has_assigns: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryCmd {
    pub op: BinOp,
    pub x: Box<Stmt>,
    pub y: Box<Stmt>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cmd {
    CallExpr(CallExpr),
    BinaryCmd(BinaryCmd),
    Compound(Vec<Stmt>),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stmt {
    pub cmd: Option<Cmd>,
    pub redirs: Vec<Redirect>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct File {
    pub stmts: Vec<Stmt>,
}

pub fn print_word(w: &Word) -> String {
    let mut out = String::new();
    for p in &w.parts {
        print_part(p, &mut out);
    }
    out
}

fn print_part(p: &WordPart, out: &mut String) {
    match p {
        WordPart::Lit(s) => out.push_str(s),
        WordPart::SglQuoted { dollar, value } => {
            if *dollar {
                out.push('$');
            }
            out.push('\'');
            out.push_str(value);
            out.push('\'');
        }
        WordPart::DblQuoted { dollar, parts } => {
            if *dollar {
                out.push('$');
            }
            out.push('"');
            for sub in parts {
                print_part(sub, out);
            }
            out.push('"');
        }
        WordPart::ProcSubst { op, .. } => {
            out.push_str(match op {
                ProcOp::CmdIn => "<(...)",
                ProcOp::CmdOut => ">(...)",
            });
        }
        WordPart::ParamExp(s) | WordPart::CmdSubst(s) | WordPart::Other(s) => out.push_str(s),
    }
}

pub fn parse_bash_file(src: &str) -> Result<File, String> {
    let mut p = Parser {
        src: src.as_bytes(),
        pos: 0,
    };
    let stmts = p.parse_stmts(&[])?;
    Ok(File { stmts })
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.src.get(self.pos + offset).copied()
    }

    fn starts_with(&self, s: &[u8]) -> bool {
        self.src[self.pos..].starts_with(s)
    }

    fn skip_hws(&mut self) {
        while let Some(c) = self.peek() {
            if c == b' ' || c == b'\t' {
                self.pos += 1;
            } else if c == b'\\' && self.peek_at(1) == Some(b'\n') {
                self.pos += 2;
            } else {
                break;
            }
        }
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while let Some(c) = self.peek() {
                if c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' {
                    self.pos += 1;
                } else if c == b'\\' && self.peek_at(1) == Some(b'\n') {
                    self.pos += 2;
                } else {
                    break;
                }
            }
            if self.peek() == Some(b'#') {
                while let Some(c) = self.peek() {
                    self.pos += 1;
                    if c == b'\n' {
                        break;
                    }
                }
                continue;
            }
            break;
        }
    }

    fn parse_stmts(&mut self, stop_tokens: &[u8]) -> Result<Vec<Stmt>, String> {
        let mut stmts = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.eof() {
                break;
            }
            if let Some(c) = self.peek() {
                if stop_tokens.contains(&c) {
                    break;
                }
            }
            if self.peek() == Some(b';') {
                self.pos += 1;
                continue;
            }
            if let Some(stmt) = self.parse_pipeline_or_list(stop_tokens)? {
                stmts.push(stmt);
            } else {
                break;
            }
        }
        Ok(stmts)
    }

    fn parse_pipeline_or_list(&mut self, stop_tokens: &[u8]) -> Result<Option<Stmt>, String> {
        let Some(mut left) = self.parse_pipeline(stop_tokens)? else {
            return Ok(None);
        };
        loop {
            self.skip_hws();
            if self.starts_with(b"&&") {
                self.pos += 2;
                self.skip_ws_and_comments();
                let right = self
                    .parse_pipeline(stop_tokens)?
                    .ok_or_else(|| "expected command after &&".to_string())?;
                left = Stmt {
                    cmd: Some(Cmd::BinaryCmd(BinaryCmd {
                        op: BinOp::And,
                        x: Box::new(left),
                        y: Box::new(right),
                    })),
                    redirs: Vec::new(),
                };
            } else if self.starts_with(b"||") {
                self.pos += 2;
                self.skip_ws_and_comments();
                let right = self
                    .parse_pipeline(stop_tokens)?
                    .ok_or_else(|| "expected command after ||".to_string())?;
                left = Stmt {
                    cmd: Some(Cmd::BinaryCmd(BinaryCmd {
                        op: BinOp::Or,
                        x: Box::new(left),
                        y: Box::new(right),
                    })),
                    redirs: Vec::new(),
                };
            } else if self.peek() == Some(b';') || self.peek() == Some(b'&') {
                let op = if self.peek() == Some(b'&') {
                    BinOp::Bg
                } else {
                    BinOp::Semi
                };
                self.pos += 1;
                let _ = op;
                break;
            } else {
                break;
            }
        }
        Ok(Some(left))
    }

    fn parse_pipeline(&mut self, stop_tokens: &[u8]) -> Result<Option<Stmt>, String> {
        let Some(mut left) = self.parse_simple_or_compound(stop_tokens)? else {
            return Ok(None);
        };
        loop {
            self.skip_hws();
            if self.starts_with(b"|&") {
                self.pos += 2;
                self.skip_ws_and_comments();
                let right = self
                    .parse_simple_or_compound(stop_tokens)?
                    .ok_or_else(|| "expected command after |&".to_string())?;
                left = Stmt {
                    cmd: Some(Cmd::BinaryCmd(BinaryCmd {
                        op: BinOp::PipeAll,
                        x: Box::new(left),
                        y: Box::new(right),
                    })),
                    redirs: Vec::new(),
                };
            } else if self.peek() == Some(b'|') && !self.starts_with(b"||") {
                self.pos += 1;
                self.skip_ws_and_comments();
                let right = self
                    .parse_simple_or_compound(stop_tokens)?
                    .ok_or_else(|| "expected command after |".to_string())?;
                left = Stmt {
                    cmd: Some(Cmd::BinaryCmd(BinaryCmd {
                        op: BinOp::Pipe,
                        x: Box::new(left),
                        y: Box::new(right),
                    })),
                    redirs: Vec::new(),
                };
            } else {
                break;
            }
        }
        Ok(Some(left))
    }

    fn parse_simple_or_compound(&mut self, stop_tokens: &[u8]) -> Result<Option<Stmt>, String> {
        self.skip_hws();
        if self.eof() {
            return Ok(None);
        }
        if let Some(c) = self.peek() {
            if stop_tokens.contains(&c) || matches!(c, b'\n' | b'\r' | b';' | b'&' | b'|') {
                return Ok(None);
            }
        }

        if self.peek() == Some(b'(') {
            self.pos += 1;
            let inner = self.parse_stmts(&[b')'])?;
            if self.peek() == Some(b')') {
                self.pos += 1;
            } else {
                return Err("unclosed subshell (".to_string());
            }
            let redirs = self.parse_trailing_redirs()?;
            return Ok(Some(Stmt {
                cmd: Some(Cmd::Compound(inner)),
                redirs,
            }));
        }

        if self.peek() == Some(b'{')
            && self
                .peek_at(1)
                .is_some_and(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\r'))
        {
            self.pos += 1;
            let inner = self.parse_stmts(&[b'}'])?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
            } else {
                return Err("unclosed block {".to_string());
            }
            let redirs = self.parse_trailing_redirs()?;
            return Ok(Some(Stmt {
                cmd: Some(Cmd::Compound(inner)),
                redirs,
            }));
        }

        let mut args = Vec::new();
        let mut redirs = Vec::new();
        let mut has_assigns = false;
        let mut heredoc_pending: Vec<(usize, bool, String)> = Vec::new();

        loop {
            self.skip_hws();
            if self.eof() {
                break;
            }
            let c = self.peek().unwrap();
            if stop_tokens.contains(&c) || matches!(c, b'\n' | b'\r' | b';' | b'&' | b'|' | b'#') {
                break;
            }

            if let Some((redir, hdoc_info)) = self.try_parse_redirect()? {
                let idx = redirs.len();
                redirs.push(redir);
                if let Some((strip_tabs, delim)) = hdoc_info {
                    heredoc_pending.push((idx, strip_tabs, delim));
                }
                continue;
            }

            let word = self.parse_word()?;
            if args.is_empty() && is_simple_assign(&word) {
                has_assigns = true;
                continue;
            }
            args.push(word);
        }

        // If there are pending heredocs, consume them after newline
        if !heredoc_pending.is_empty() && self.peek() == Some(b'\n') {
            self.pos += 1;
            for (idx, strip_tabs, delim) in heredoc_pending {
                let hdoc_word = self.parse_heredoc_body(&delim, strip_tabs);
                redirs[idx].hdoc = Some(hdoc_word);
            }
        }

        if args.is_empty() && redirs.is_empty() && !has_assigns {
            return Ok(None);
        }

        Ok(Some(Stmt {
            cmd: if args.is_empty() && !has_assigns {
                None
            } else {
                Some(Cmd::CallExpr(CallExpr { args, has_assigns }))
            },
            redirs,
        }))
    }

    fn parse_trailing_redirs(&mut self) -> Result<Vec<Redirect>, String> {
        let mut redirs = Vec::new();
        loop {
            self.skip_hws();
            if let Some((r, _)) = self.try_parse_redirect()? {
                redirs.push(r);
            } else {
                break;
            }
        }
        Ok(redirs)
    }

    #[allow(clippy::type_complexity)]
    fn try_parse_redirect(&mut self) -> Result<Option<(Redirect, Option<(bool, String)>)>, String> {
        let save = self.pos;
        let mut fd = None;
        let mut digit_end = self.pos;
        while let Some(c) = self.src.get(digit_end).copied() {
            if c.is_ascii_digit() {
                digit_end += 1;
            } else {
                break;
            }
        }
        if digit_end > self.pos
            && self
                .src
                .get(digit_end)
                .copied()
                .is_some_and(|c| c == b'<' || c == b'>')
        {
            fd = Some(String::from_utf8_lossy(&self.src[self.pos..digit_end]).into_owned());
            self.pos = digit_end;
        }

        let op = if self.starts_with(b"<<<") {
            self.pos += 3;
            RedirOp::WordHdoc
        } else if self.starts_with(b"<<-") {
            self.pos += 3;
            RedirOp::DashHdoc
        } else if self.starts_with(b"<<") {
            self.pos += 2;
            RedirOp::Hdoc
        } else if self.starts_with(b"<>") {
            self.pos += 2;
            RedirOp::RdrInOut
        } else if self.starts_with(b"<&") {
            self.pos += 2;
            RedirOp::DplIn
        } else if self.peek() == Some(b'<') {
            self.pos += 1;
            RedirOp::RdrIn
        } else if self.starts_with(b">&") || self.starts_with(b">>") || self.starts_with(b">|") {
            self.pos += 2;
            RedirOp::Other
        } else if self.peek() == Some(b'>') {
            self.pos += 1;
            RedirOp::Other
        } else {
            self.pos = save;
            return Ok(None);
        };

        self.skip_hws();
        let word = if !self.eof()
            && !matches!(
                self.peek().unwrap(),
                b'\n' | b'\r' | b';' | b'&' | b'|'
            ) {
            Some(self.parse_word()?)
        } else {
            None
        };

        let hdoc_info = if matches!(op, RedirOp::Hdoc | RedirOp::DashHdoc) {
            let delim = word
                .as_ref()
                .map(|w| unquote_delim(w))
                .unwrap_or_default();
            Some((op == RedirOp::DashHdoc, delim))
        } else {
            None
        };

        Ok(Some((
            Redirect {
                n: fd,
                op,
                word,
                hdoc: None,
            },
            hdoc_info,
        )))
    }

    fn parse_heredoc_body(&mut self, delim: &str, strip_tabs: bool) -> Word {
        let mut body = String::new();
        while !self.eof() {
            let line_start = self.pos;
            while !self.eof() && self.src[self.pos] != b'\n' {
                self.pos += 1;
            }
            let line = String::from_utf8_lossy(&self.src[line_start..self.pos]).into_owned();
            if self.peek() == Some(b'\n') {
                self.pos += 1;
            }
            let cmp = if strip_tabs {
                line.trim_start_matches('\t')
            } else {
                line.as_str()
            };
            if cmp == delim {
                break;
            }
            body.push_str(cmp);
            body.push('\n');
        }
        let has_exp = body.contains('$') || body.contains('`');
        if has_exp {
            Word {
                parts: vec![WordPart::ParamExp(body)],
            }
        } else {
            Word {
                parts: vec![WordPart::Lit(body)],
            }
        }
    }

    fn parse_word(&mut self) -> Result<Word, String> {
        let mut parts = Vec::new();
        let mut lit_buf = String::new();

        let flush_lit = |buf: &mut String, parts: &mut Vec<WordPart>| {
            if !buf.is_empty() {
                parts.push(WordPart::Lit(std::mem::take(buf)));
            }
        };

        while let Some(c) = self.peek() {
            if matches!(
                c,
                b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b')' | b'>'
            ) {
                break;
            }
            if c == b'<' && !self.starts_with(b"<(") {
                break;
            }
            if c == b'>' && !self.starts_with(b">(") {
                break;
            }

            if self.starts_with(b"<(") || self.starts_with(b">(") {
                flush_lit(&mut lit_buf, &mut parts);
                let op = if c == b'<' {
                    ProcOp::CmdIn
                } else {
                    ProcOp::CmdOut
                };
                self.pos += 2;
                let stmts = self.parse_stmts(&[b')'])?;
                if self.peek() != Some(b')') {
                    return Err("unclosed process substitution".to_string());
                }
                self.pos += 1;
                parts.push(WordPart::ProcSubst { op, stmts });
                continue;
            }

            if c == b'\\' {
                if self.peek_at(1) == Some(b'\n') {
                    self.pos += 2;
                    continue;
                }
                if let Some(next) = self.peek_at(1) {
                    lit_buf.push('\\');
                    lit_buf.push(next as char);
                    self.pos += 2;
                    continue;
                }
                lit_buf.push('\\');
                self.pos += 1;
                continue;
            }

            if c == b'\'' {
                flush_lit(&mut lit_buf, &mut parts);
                let val = self.parse_single_quoted()?;
                parts.push(WordPart::SglQuoted {
                    dollar: false,
                    value: val,
                });
                continue;
            }

            if c == b'$' && self.peek_at(1) == Some(b'\'') {
                flush_lit(&mut lit_buf, &mut parts);
                self.pos += 1;
                let val = self.parse_ansi_c_quoted()?;
                parts.push(WordPart::SglQuoted {
                    dollar: true,
                    value: val,
                });
                continue;
            }

            if c == b'"' || (c == b'$' && self.peek_at(1) == Some(b'"')) {
                flush_lit(&mut lit_buf, &mut parts);
                let dollar = c == b'$';
                if dollar {
                    self.pos += 1;
                }
                let sub_parts = self.parse_double_quoted()?;
                parts.push(WordPart::DblQuoted {
                    dollar,
                    parts: sub_parts,
                });
                continue;
            }

            if c == b'$' {
                flush_lit(&mut lit_buf, &mut parts);
                let part = self.parse_dollar_expansion()?;
                parts.push(part);
                continue;
            }

            if c == b'`' {
                flush_lit(&mut lit_buf, &mut parts);
                let part = self.parse_backtick()?;
                parts.push(part);
                continue;
            }

            lit_buf.push(c as char);
            self.pos += 1;
        }

        flush_lit(&mut lit_buf, &mut parts);
        Ok(Word { parts })
    }

    fn parse_single_quoted(&mut self) -> Result<String, String> {
        self.pos += 1; // skip '
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c == b'\'' {
                let s = String::from_utf8_lossy(&self.src[start..self.pos]).into_owned();
                self.pos += 1;
                return Ok(s);
            }
            self.pos += 1;
        }
        Err("unclosed single quote".to_string())
    }

    fn parse_ansi_c_quoted(&mut self) -> Result<String, String> {
        self.pos += 1; // skip '
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c == b'\\' && self.peek_at(1).is_some() {
                self.pos += 2;
                continue;
            }
            if c == b'\'' {
                let s = String::from_utf8_lossy(&self.src[start..self.pos]).into_owned();
                self.pos += 1;
                return Ok(s);
            }
            self.pos += 1;
        }
        Err("unclosed $'...' quote".to_string())
    }

    fn parse_double_quoted(&mut self) -> Result<Vec<WordPart>, String> {
        self.pos += 1; // skip "
        let mut parts = Vec::new();
        let mut buf = String::new();
        while let Some(c) = self.peek() {
            if c == b'"' {
                if !buf.is_empty() {
                    parts.push(WordPart::Lit(std::mem::take(&mut buf)));
                }
                self.pos += 1;
                return Ok(parts);
            }
            if c == b'\\' {
                if let Some(next) = self.peek_at(1) {
                    buf.push('\\');
                    buf.push(next as char);
                    self.pos += 2;
                    continue;
                }
            }
            if c == b'$' {
                if !buf.is_empty() {
                    parts.push(WordPart::Lit(std::mem::take(&mut buf)));
                }
                let p = self.parse_dollar_expansion()?;
                parts.push(p);
                continue;
            }
            if c == b'`' {
                if !buf.is_empty() {
                    parts.push(WordPart::Lit(std::mem::take(&mut buf)));
                }
                let p = self.parse_backtick()?;
                parts.push(p);
                continue;
            }
            buf.push(c as char);
            self.pos += 1;
        }
        Err("unclosed double quote".to_string())
    }

    fn parse_dollar_expansion(&mut self) -> Result<WordPart, String> {
        let start = self.pos;
        self.pos += 1; // skip $
        match self.peek() {
            Some(b'(') => {
                self.pos += 1;
                let mut depth = 1usize;
                while let Some(c) = self.peek() {
                    self.pos += 1;
                    if c == b'(' {
                        depth += 1;
                    } else if c == b')' {
                        depth -= 1;
                        if depth == 0 {
                            return Ok(WordPart::CmdSubst(
                                String::from_utf8_lossy(&self.src[start..self.pos]).into_owned(),
                            ));
                        }
                    }
                }
                Err("unclosed $(...)".to_string())
            }
            Some(b'{') => {
                self.pos += 1;
                let mut depth = 1usize;
                while let Some(c) = self.peek() {
                    self.pos += 1;
                    if c == b'{' {
                        depth += 1;
                    } else if c == b'}' {
                        depth -= 1;
                        if depth == 0 {
                            return Ok(WordPart::ParamExp(
                                String::from_utf8_lossy(&self.src[start..self.pos]).into_owned(),
                            ));
                        }
                    }
                }
                Err("unclosed ${...}".to_string())
            }
            Some(c) if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'?' | b'!' | b'@' | b'*' | b'#' | b'$' | b'-') => {
                self.pos += 1;
                if c.is_ascii_alphabetic() || c == b'_' {
                    while let Some(nc) = self.peek() {
                        if nc.is_ascii_alphanumeric() || nc == b'_' {
                            self.pos += 1;
                        } else {
                            break;
                        }
                    }
                }
                Ok(WordPart::ParamExp(
                    String::from_utf8_lossy(&self.src[start..self.pos]).into_owned(),
                ))
            }
            _ => Ok(WordPart::Lit("$".to_string())),
        }
    }

    fn parse_backtick(&mut self) -> Result<WordPart, String> {
        let start = self.pos;
        self.pos += 1;
        while let Some(c) = self.peek() {
            if c == b'\\' && self.peek_at(1).is_some() {
                self.pos += 2;
                continue;
            }
            self.pos += 1;
            if c == b'`' {
                return Ok(WordPart::CmdSubst(
                    String::from_utf8_lossy(&self.src[start..self.pos]).into_owned(),
                ));
            }
        }
        Err("unclosed backtick".to_string())
    }
}

fn is_simple_assign(w: &Word) -> bool {
    let Some(WordPart::Lit(s)) = w.parts.first() else {
        return false;
    };
    let Some(eq) = s.find('=') else {
        return false;
    };
    if eq == 0 {
        return false;
    }
    let name = &s[..eq];
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn unquote_delim(w: &Word) -> String {
    let mut out = String::new();
    for p in &w.parts {
        match p {
            WordPart::Lit(s) => out.push_str(&s.replace('\\', "")),
            WordPart::SglQuoted { value, .. } => out.push_str(value),
            WordPart::DblQuoted { parts, .. } => {
                for sub in parts {
                    if let WordPart::Lit(s) = sub {
                        out.push_str(s);
                    }
                }
            }
            _ => {}
        }
    }
    out
}
