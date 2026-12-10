use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use parking_lot::Mutex;
use regex::Regex;
use sha2::{Digest, Sha256};

use super::ast::*;
use crate::crypto_util::{
    base64_decode_raw_url, base64_decode_std, base64_encode_raw_url, base64_encode_std,
    canonical_header_key, hmac_sha256,
};

pub const DEFAULT_MAX_STEPS: usize = 100_000;
pub const DEFAULT_MAX_MEMORY: usize = 4 * 1024 * 1024;
pub const DEFAULT_MAX_REGEX_BYTES: usize = 1024;
pub const MAX_CALL_DEPTH: usize = 32;
const REGEXP_COMPILE_COST: usize = 32 << 10;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VmError {
    #[error("hook exceeded step limit")]
    StepLimit,
    #[error("hook timed out")]
    Timeout,
    #[error("hook exceeded memory limit")]
    MemoryLimit,
    #[error("hook attempted forbidden mutation: {0}")]
    ForbiddenMutation(String),
    #[error("hook exceeded call depth limit")]
    CallDepth,
    #[error("hook panic: {0}")]
    Panic(String),
    #[error("{0}")]
    Runtime(String),
}

#[derive(Debug, Clone, Default)]
pub struct Request {
    pub scheme: String,
    pub host: String,
    pub port: String,
    pub method: String,
    pub path: String,
    pub raw_query: String,
    pub headers: BTreeMap<String, Vec<String>>,
    pub body: Vec<u8>,
    pub(crate) read_only: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Response {
    pub status: i32,
    pub headers: BTreeMap<String, Vec<String>>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct RunOptions {
    pub max_steps: usize,
    pub max_memory: usize,
    pub cancel: Option<Arc<AtomicBool>>,
}

#[derive(Debug, Clone)]
pub enum Val {
    Nil,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Bytes(Arc<Mutex<Vec<u8>>>),
    Slice(Arc<Mutex<Vec<Val>>>),
    StrSlice(Vec<String>),
    Map(Arc<Mutex<BTreeMap<String, Val>>>),
    HeaderMap(Arc<Mutex<BTreeMap<String, Vec<String>>>>),
    Err(String),
    Req(Arc<Mutex<Request>>),
    Resp(Arc<Mutex<Response>>),
    Multi(Vec<Val>),
}

impl Val {
    fn from_const(c: &ConstVal) -> Self {
        match c {
            ConstVal::Int(n) => Val::Int(*n),
            ConstVal::Float(f) => Val::Float(*f),
            ConstVal::Str(s) => Val::Str(s.clone()),
            ConstVal::Bool(b) => Val::Bool(*b),
        }
    }

    fn to_json_val(&self) -> serde_json::Value {
        match self {
            Val::Nil => serde_json::Value::Null,
            Val::Bool(b) => serde_json::Value::Bool(*b),
            Val::Int(n) => serde_json::json!(*n),
            Val::Float(f) => serde_json::json!(*f),
            Val::Str(s) => serde_json::Value::String(s.clone()),
            Val::Bytes(b) => {
                let b = b.lock();
                serde_json::Value::String(base64_encode_std(&b))
            }
            Val::Slice(s) => {
                let s = s.lock();
                serde_json::Value::Array(s.iter().map(|v| v.to_json_val()).collect())
            }
            Val::StrSlice(ss) => {
                serde_json::Value::Array(ss.iter().map(|s| serde_json::Value::String(s.clone())).collect())
            }
            Val::Map(m) => {
                let m = m.lock();
                let mut obj = serde_json::Map::new();
                for (k, v) in m.iter() {
                    obj.insert(k.clone(), v.to_json_val());
                }
                serde_json::Value::Object(obj)
            }
            Val::HeaderMap(h) => {
                let h = h.lock();
                let mut obj = serde_json::Map::new();
                for (k, vs) in h.iter() {
                    obj.insert(
                        k.clone(),
                        serde_json::Value::Array(vs.iter().map(|s| serde_json::Value::String(s.clone())).collect()),
                    );
                }
                serde_json::Value::Object(obj)
            }
            _ => serde_json::Value::Null,
        }
    }

    fn from_json_val(v: serde_json::Value) -> Self {
        match v {
            serde_json::Value::Null => Val::Nil,
            serde_json::Value::Bool(b) => Val::Bool(b),
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Val::Float(i as f64) // Go encoding/json decodes numbers to float64 into `any`
                } else {
                    Val::Float(n.as_f64().unwrap_or(0.0))
                }
            }
            serde_json::Value::String(s) => Val::Str(s),
            serde_json::Value::Array(arr) => {
                let items = arr.into_iter().map(Val::from_json_val).collect();
                Val::Slice(Arc::new(Mutex::new(items)))
            }
            serde_json::Value::Object(obj) => {
                let mut map = BTreeMap::new();
                for (k, v) in obj {
                    map.insert(k, Val::from_json_val(v));
                }
                Val::Map(Arc::new(Mutex::new(map)))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    None,
    Return,
    Break,
    Continue,
}

struct Env {
    parent: Option<Box<Env>>,
    vars: BTreeMap<String, Val>,
}

impl Env {
    fn new(parent: Option<Box<Env>>) -> Box<Self> {
        Box::new(Self {
            parent,
            vars: BTreeMap::new(),
        })
    }

    fn define(&mut self, name: &str, v: Val) {
        if name != "_" {
            self.vars.insert(name.to_string(), v);
        }
    }

    fn get(&self, name: &str) -> Option<Val> {
        let mut cur = Some(self);
        while let Some(e) = cur {
            if let Some(v) = e.vars.get(name) {
                return Some(v.clone());
            }
            cur = e.parent.as_deref();
        }
        None
    }

    fn assign(&mut self, name: &str, v: Val) -> bool {
        if name == "_" {
            return true;
        }
        let mut cur = Some(self);
        while let Some(e) = cur {
            if e.vars.contains_key(name) {
                e.vars.insert(name.to_string(), v);
                return true;
            }
            cur = e.parent.as_deref_mut();
        }
        false
    }
}

struct Vm<'a> {
    prog: &'a Program,
    steps: usize,
    max_steps: usize,
    mem_used: usize,
    mem_limit: usize,
    depth: usize,
    cancel: Option<Arc<AtomicBool>>,
}

impl Program {
    pub fn run_request(&self, req: &mut Request, opts: RunOptions) -> Result<(), VmError> {
        if self.phase != "request" {
            return Err(VmError::Runtime(format!(
                "cannot run {:?} hook as request hook",
                self.phase
            )));
        }
        req.read_only = false;
        let req_arc = Arc::new(Mutex::new(req.clone()));
        let res = self.run(opts, vec![Val::Req(req_arc.clone())]);
        *req = req_arc.lock().clone();
        res
    }

    pub fn run_response(
        &self,
        req: &Request,
        resp: &mut Response,
        opts: RunOptions,
    ) -> Result<(), VmError> {
        if self.phase != "response" {
            return Err(VmError::Runtime(format!(
                "cannot run {:?} hook as response hook",
                self.phase
            )));
        }
        let mut ro_req = req.clone();
        ro_req.read_only = true;
        let req_arc = Arc::new(Mutex::new(ro_req));
        let resp_arc = Arc::new(Mutex::new(resp.clone()));
        let res = self.run(
            opts,
            vec![Val::Req(req_arc), Val::Resp(resp_arc.clone())],
        );
        *resp = resp_arc.lock().clone();
        res
    }

    fn run(&self, opts: RunOptions, args: Vec<Val>) -> Result<(), VmError> {
        let max_steps = if opts.max_steps == 0 {
            DEFAULT_MAX_STEPS
        } else {
            opts.max_steps
        };
        let mem_limit = if opts.max_memory == 0 {
            DEFAULT_MAX_MEMORY
        } else {
            opts.max_memory
        };
        let mut vm = Vm {
            prog: self,
            steps: 0,
            max_steps,
            mem_used: 0,
            mem_limit,
            depth: 0,
            cancel: opts.cancel,
        };
        let ret = vm.call_func(&self.entry, args)?;
        match ret {
            Val::Nil => Ok(()),
            Val::Err(msg) => Err(VmError::Runtime(msg)),
            _ => Err(VmError::Runtime("hook returned non-error value".to_string())),
        }
    }
}

impl<'a> Vm<'a> {
    fn step(&mut self) -> Result<(), VmError> {
        self.steps += 1;
        if self.steps > self.max_steps {
            return Err(VmError::StepLimit);
        }
        if (self.steps & 63) == 0 {
            if let Some(ref c) = self.cancel {
                if c.load(Ordering::Relaxed) {
                    return Err(VmError::Timeout);
                }
            }
        }
        Ok(())
    }

    fn alloc(&mut self, n: usize) -> Result<(), VmError> {
        if n > self.mem_limit || self.mem_used.saturating_add(n) > self.mem_limit {
            return Err(VmError::MemoryLimit);
        }
        self.mem_used += n;
        Ok(())
    }

    fn call_func(&mut self, fn_decl: &FuncDecl, args: Vec<Val>) -> Result<Val, VmError> {
        self.depth += 1;
        if self.depth > MAX_CALL_DEPTH {
            self.depth -= 1;
            return Err(VmError::CallDepth);
        }
        let mut sc = Env::new(None);
        for (k, v) in &self.prog.consts {
            sc.define(k, Val::from_const(v));
        }
        for (idx, name) in fn_decl.params.iter().enumerate() {
            if let Some(val) = args.get(idx) {
                sc.define(name, val.clone());
            }
        }
        let res = self.exec_block(&fn_decl.body, &mut sc);
        self.depth -= 1;
        match res? {
            (Flow::Return, val) => Ok(val),
            _ => Ok(Val::Nil),
        }
    }

    fn exec_block(&mut self, stmts: &[Stmt], sc: &mut Box<Env>) -> Result<(Flow, Val), VmError> {
        let mut child = Env::new(Some(std::mem::replace(sc, Env::new(None))));
        let mut res = Ok((Flow::None, Val::Nil));
        for st in stmts {
            match self.exec_stmt(st, &mut child) {
                Ok((Flow::None, _)) => {}
                other => {
                    res = other;
                    break;
                }
            }
        }
        *sc = child.parent.take().unwrap();
        res
    }

    fn exec_stmt(&mut self, stmt: &Stmt, sc: &mut Box<Env>) -> Result<(Flow, Val), VmError> {
        self.step()?;
        match stmt {
            Stmt::Empty => Ok((Flow::None, Val::Nil)),
            Stmt::Block(b) => self.exec_block(b, sc),
            Stmt::Expr(e) => {
                self.eval(e, sc)?;
                Ok((Flow::None, Val::Nil))
            }
            Stmt::VarDecl { names, ty, values } => {
                for (i, name) in names.iter().enumerate() {
                    let v = if i < values.len() {
                        self.eval(&values[i], sc)?
                    } else {
                        zero_value(ty)
                    };
                    sc.define(name, v);
                }
                Ok((Flow::None, Val::Nil))
            }
            Stmt::Assign { lhs, op, rhs } => {
                self.exec_assign(lhs, *op, rhs, sc)?;
                Ok((Flow::None, Val::Nil))
            }
            Stmt::IncDec { target, inc } => {
                let tv = self.eval(target, sc)?;
                let n = self.as_int(&tv)?;
                let next = if *inc { n + 1 } else { n - 1 };
                self.assign_target(target, Val::Int(next), sc)?;
                Ok((Flow::None, Val::Nil))
            }
            Stmt::Return(exprs) => {
                if exprs.is_empty() {
                    Ok((Flow::Return, Val::Nil))
                } else if exprs.len() == 1 {
                    Ok((Flow::Return, self.eval(&exprs[0], sc)?))
                } else {
                    let mut mv = Vec::with_capacity(exprs.len());
                    for e in exprs {
                        mv.push(self.eval(e, sc)?);
                    }
                    Ok((Flow::Return, Val::Multi(mv)))
                }
            }
            Stmt::If {
                init,
                cond,
                body,
                else_stmt,
            } => {
                let mut if_sc = Env::new(Some(std::mem::replace(sc, Env::new(None))));
                let res = (|| {
                    if let Some(ref init_s) = init {
                        self.exec_stmt(init_s, &mut if_sc)?;
                    }
                    let c = self.eval(cond, &mut if_sc)?;
                    if self.as_bool(&c)? {
                        self.exec_block(body, &mut if_sc)
                    } else if let Some(ref es) = else_stmt {
                        self.exec_stmt(es, &mut if_sc)
                    } else {
                        Ok((Flow::None, Val::Nil))
                    }
                })();
                *sc = if_sc.parent.take().unwrap();
                res
            }
            Stmt::For {
                init,
                cond,
                post,
                body,
            } => {
                let mut loop_sc = Env::new(Some(std::mem::replace(sc, Env::new(None))));
                let res = (|| {
                    if let Some(ref init_s) = init {
                        self.exec_stmt(init_s, &mut loop_sc)?;
                    }
                    loop {
                        self.step()?;
                        if let Some(ref c) = cond {
                            let cv = self.eval(c, &mut loop_sc)?;
                            if !self.as_bool(&cv)? {
                                break;
                            }
                        }
                        match self.exec_block(body, &mut loop_sc)? {
                            (Flow::Return, val) => return Ok((Flow::Return, val)),
                            (Flow::Break, _) => break,
                            _ => {}
                        }
                        if let Some(ref p) = post {
                            self.exec_stmt(p, &mut loop_sc)?;
                        }
                    }
                    Ok((Flow::None, Val::Nil))
                })();
                *sc = loop_sc.parent.take().unwrap();
                res
            }
            Stmt::Range {
                key,
                val,
                define,
                expr,
                body,
            } => self.exec_range(key.as_deref(), val.as_deref(), *define, expr, body, sc),
            Stmt::Break => Ok((Flow::Break, Val::Nil)),
            Stmt::Continue => Ok((Flow::Continue, Val::Nil)),
        }
    }

    fn exec_range(
        &mut self,
        key: Option<&str>,
        val: Option<&str>,
        define: bool,
        expr: &Expr,
        body: &[Stmt],
        sc: &mut Box<Env>,
    ) -> Result<(Flow, Val), VmError> {
        let target = self.eval(expr, sc)?;
        let items: Vec<(Val, Val)> = match target {
            Val::Nil => return Ok((Flow::None, Val::Nil)),
            Val::Bytes(b) => {
                let b = b.lock();
                self.alloc(b.len() * 32)?;
                b.iter().enumerate().map(|(i, v)| (Val::Int(i as i64), Val::Int(*v as i64))).collect()
            }
            Val::Slice(s) => {
                let s = s.lock();
                self.alloc(s.len() * 32)?;
                s.iter().enumerate().map(|(i, v)| (Val::Int(i as i64), v.clone())).collect()
            }
            Val::StrSlice(ss) => {
                self.alloc(ss.len() * 32)?;
                ss.iter().enumerate().map(|(i, v)| (Val::Int(i as i64), Val::Str(v.clone()))).collect()
            }
            Val::Str(s) => {
                self.alloc(s.len() * 32)?;
                s.char_indices().map(|(i, ch)| (Val::Int(i as i64), Val::Int(ch as i64))).collect()
            }
            Val::Map(m) => {
                let m = m.lock();
                self.alloc(m.len() * 32)?;
                m.iter().map(|(k, v)| (Val::Str(k.clone()), v.clone())).collect()
            }
            Val::HeaderMap(m) => {
                let m = m.lock();
                self.alloc(m.len() * 32)?;
                m.iter().map(|(k, v)| (Val::Str(k.clone()), Val::StrSlice(v.clone()))).collect()
            }
            _ => return Err(VmError::Runtime("cannot range over value".to_string())),
        };
        for (k, v) in items {
            self.step()?;
            let mut iter_sc = Env::new(Some(std::mem::replace(sc, Env::new(None))));
            let res = (|| {
                if let Some(kn) = key {
                    if define {
                        iter_sc.define(kn, k);
                    } else if !iter_sc.assign(kn, k) {
                        return Err(VmError::Runtime(format!("undefined variable {:?}", kn)));
                    }
                }
                if let Some(vn) = val {
                    if define {
                        iter_sc.define(vn, v);
                    } else if !iter_sc.assign(vn, v) {
                        return Err(VmError::Runtime(format!("undefined variable {:?}", vn)));
                    }
                }
                self.exec_block(body, &mut iter_sc)
            })();
            *sc = iter_sc.parent.take().unwrap();
            match res? {
                (Flow::Return, rv) => return Ok((Flow::Return, rv)),
                (Flow::Break, _) => break,
                _ => {}
            }
        }
        Ok((Flow::None, Val::Nil))
    }

    fn exec_assign(
        &mut self,
        lhs: &[Expr],
        op: AssignOp,
        rhs: &[Expr],
        sc: &mut Box<Env>,
    ) -> Result<(), VmError> {
        let mut vals = Vec::new();
        if rhs.len() == 1 && lhs.len() == 2 {
            match &rhs[0] {
                Expr::Index { expr, index } => {
                    let (v, ok) = self.eval_index(expr, index, sc)?;
                    vals.push(v);
                    vals.push(Val::Bool(ok));
                }
                Expr::TypeAssert { expr, ty } => {
                    let (v, ok) = self.eval_type_assert(expr, ty, sc)?;
                    vals.push(v);
                    vals.push(Val::Bool(ok));
                }
                other => {
                    let v = self.eval(other, sc)?;
                    if let Val::Multi(mv) = v {
                        vals = mv;
                    } else {
                        vals.push(v);
                    }
                }
            }
        } else {
            for r in rhs {
                let v = self.eval(r, sc)?;
                if let Val::Multi(mv) = v {
                    if rhs.len() == 1 {
                        vals.extend(mv);
                    } else {
                        vals.push(Val::Multi(mv));
                    }
                } else {
                    vals.push(v);
                }
            }
        }
        if vals.len() != lhs.len() {
            return Err(VmError::Runtime(format!(
                "assignment count mismatch: {} lhs vs {} rhs",
                lhs.len(),
                vals.len()
            )));
        }
        for (l, v) in lhs.iter().zip(vals.into_iter()) {
            match op {
                AssignOp::Define => match l {
                    Expr::Ident(name) => sc.define(name, v),
                    _ => return Err(VmError::Runtime("short declaration target must be identifier".to_string())),
                },
                AssignOp::Assign => self.assign_target(l, v, sc)?,
                AssignOp::AddAssign => {
                    let cur = self.eval(l, sc)?;
                    let sum = self.eval_binary(BinaryOp::Add, cur, v)?;
                    self.assign_target(l, sum, sc)?;
                }
                AssignOp::SubAssign => {
                    let cur = self.eval(l, sc)?;
                    let diff = self.eval_binary(BinaryOp::Sub, cur, v)?;
                    self.assign_target(l, diff, sc)?;
                }
            }
        }
        Ok(())
    }

    fn assign_target(&mut self, lhs: &Expr, v: Val, sc: &mut Box<Env>) -> Result<(), VmError> {
        match lhs {
            Expr::Ident(name) => {
                if !sc.assign(name, v) {
                    return Err(VmError::Runtime(format!("undefined variable {:?}", name)));
                }
                Ok(())
            }
            Expr::Selector { expr, field } => {
                let obj = self.eval(expr, sc)?;
                self.set_field(obj, field, v)
            }
            Expr::Index { expr, index } => {
                let col = self.eval(expr, sc)?;
                let key = self.eval(index, sc)?;
                self.set_index(col, key, v)
            }
            _ => Err(VmError::Runtime("unsupported assignment target".to_string())),
        }
    }

    fn set_field(&mut self, obj: Val, field: &str, v: Val) -> Result<(), VmError> {
        match obj {
            Val::Req(req_arc) => {
                let mut req = req_arc.lock();
                if req.read_only {
                    return Err(VmError::ForbiddenMutation(
                        "request is read-only in response phase".to_string(),
                    ));
                }
                match field {
                    "Scheme" | "Host" | "Port" => {
                        return Err(VmError::ForbiddenMutation(format!(
                            "cannot modify Request.{field}"
                        )));
                    }
                    "Method" => req.method = self.as_str(&v)?,
                    "Path" => req.path = self.as_str(&v)?,
                    "RawQuery" => req.raw_query = self.as_str(&v)?,
                    "Body" => req.body = self.as_bytes(&v)?,
                    "Headers" => match v {
                        Val::HeaderMap(h) => req.headers = h.lock().clone(),
                        _ => return Err(VmError::Runtime("Request.Headers must be map[string][]string".to_string())),
                    },
                    _ => return Err(VmError::Runtime(format!("unknown Request field {:?}", field))),
                }
                Ok(())
            }
            Val::Resp(resp_arc) => {
                let mut resp = resp_arc.lock();
                match field {
                    "Status" => resp.status = self.as_int(&v)? as i32,
                    "Body" => resp.body = self.as_bytes(&v)?,
                    "Headers" => match v {
                        Val::HeaderMap(h) => resp.headers = h.lock().clone(),
                        _ => return Err(VmError::Runtime("Response.Headers must be map[string][]string".to_string())),
                    },
                    _ => return Err(VmError::Runtime(format!("unknown Response field {:?}", field))),
                }
                Ok(())
            }
            _ => Err(VmError::Runtime(format!("cannot set field {:?}", field))),
        }
    }

    fn set_index(&mut self, col: Val, key: Val, val: Val) -> Result<(), VmError> {
        match col {
            Val::Map(m) => {
                let k = self.as_str(&key)?;
                self.alloc(k.len() + 32)?;
                m.lock().insert(k, val);
                Ok(())
            }
            Val::HeaderMap(h) => {
                let k = self.as_str(&key)?;
                let vs = self.as_str_slice(&val)?;
                self.alloc(k.len() + vs.len() * 16)?;
                h.lock().insert(k, vs);
                Ok(())
            }
            Val::Bytes(b) => {
                let idx = self.as_int(&key)?;
                let byte_val = self.as_int(&val)? as u8;
                let mut b = b.lock();
                let u = check_idx(idx, b.len())?;
                b[u] = byte_val;
                Ok(())
            }
            Val::Slice(s) => {
                let idx = self.as_int(&key)?;
                let mut s = s.lock();
                let u = check_idx(idx, s.len())?;
                s[u] = val;
                Ok(())
            }
            _ => Err(VmError::Runtime("cannot index-assign".to_string())),
        }
    }

    fn eval(&mut self, expr: &Expr, sc: &mut Box<Env>) -> Result<Val, VmError> {
        self.step()?;
        match expr {
            Expr::Int(n) => Ok(Val::Int(*n)),
            Expr::Float(f) => Ok(Val::Float(*f)),
            Expr::Str(s) => Ok(Val::Str(s.clone())),
            Expr::Char(c) => Ok(Val::Int(*c)),
            Expr::Ident(name) => {
                if name == "true" {
                    return Ok(Val::Bool(true));
                }
                if name == "false" {
                    return Ok(Val::Bool(false));
                }
                if name == "nil" {
                    return Ok(Val::Nil);
                }
                sc.get(name)
                    .ok_or_else(|| VmError::Runtime(format!("undefined identifier {:?}", name)))
            }
            Expr::Unary { op, expr } => {
                let v = self.eval(expr, sc)?;
                match op {
                    UnaryOp::Not => Ok(Val::Bool(!self.as_bool(&v)?)),
                    UnaryOp::Neg => match v {
                        Val::Float(f) => Ok(Val::Float(-f)),
                        _ => Ok(Val::Int(-self.as_int(&v)?)),
                    },
                    UnaryOp::Plus => Ok(v),
                }
            }
            Expr::Binary { op, left, right } => {
                if *op == BinaryOp::And {
                    let lv = self.eval(left, sc)?;
                    if !self.as_bool(&lv)? {
                        return Ok(Val::Bool(false));
                    }
                    let rv = self.eval(right, sc)?;
                    return Ok(Val::Bool(self.as_bool(&rv)?));
                }
                if *op == BinaryOp::Or {
                    let lv = self.eval(left, sc)?;
                    if self.as_bool(&lv)? {
                        return Ok(Val::Bool(true));
                    }
                    let rv = self.eval(right, sc)?;
                    return Ok(Val::Bool(self.as_bool(&rv)?));
                }
                let lv = self.eval(left, sc)?;
                let rv = self.eval(right, sc)?;
                self.eval_binary(*op, lv, rv)
            }
            Expr::Selector { expr, field } => {
                let obj = self.eval(expr, sc)?;
                self.get_field(obj, field)
            }
            Expr::Index { expr, index } => {
                let (v, _) = self.eval_index(expr, index, sc)?;
                Ok(v)
            }
            Expr::Slice { expr, low, high } => self.eval_slice(expr, low.as_deref(), high.as_deref(), sc),
            Expr::CompositeLit { ty, elts } => self.eval_composite_lit(ty, elts, sc),
            Expr::Make { ty, args } => self.eval_make(ty, args, sc),
            Expr::ByteCast(arg) => {
                let v = self.eval(arg, sc)?;
                let b = self.as_bytes(&v)?;
                self.alloc(b.len())?;
                Ok(Val::Bytes(Arc::new(Mutex::new(b))))
            }
            Expr::Call { fun, args } => self.eval_call(fun, args, sc),
            Expr::TypeAssert { expr, ty } => {
                let (v, ok) = self.eval_type_assert(expr, ty, sc)?;
                if !ok {
                    return Err(VmError::Runtime("type assertion failed".to_string()));
                }
                Ok(v)
            }
        }
    }

    fn eval_binary(&mut self, op: BinaryOp, lv: Val, rv: Val) -> Result<Val, VmError> {
        if op == BinaryOp::Eq || op == BinaryOp::Neq {
            let eq = values_equal(&lv, &rv);
            return Ok(Val::Bool(if op == BinaryOp::Neq { !eq } else { eq }));
        }
        if let Val::Str(ls) = lv {
            let rs = self.as_str(&rv)?;
            return match op {
                BinaryOp::Add => {
                    self.alloc(ls.len() + rs.len())?;
                    Ok(Val::Str(format!("{ls}{rs}")))
                }
                BinaryOp::Lt => Ok(Val::Bool(ls < rs)),
                BinaryOp::Le => Ok(Val::Bool(ls <= rs)),
                BinaryOp::Gt => Ok(Val::Bool(ls > rs)),
                BinaryOp::Ge => Ok(Val::Bool(ls >= rs)),
                _ => Err(VmError::Runtime("unsupported string binary op".to_string())),
            };
        }
        if matches!(lv, Val::Float(_)) || matches!(rv, Val::Float(_)) {
            let a = self.as_float(&lv)?;
            let b = self.as_float(&rv)?;
            return match op {
                BinaryOp::Lt => Ok(Val::Bool(a < b)),
                BinaryOp::Le => Ok(Val::Bool(a <= b)),
                BinaryOp::Gt => Ok(Val::Bool(a > b)),
                BinaryOp::Ge => Ok(Val::Bool(a >= b)),
                BinaryOp::Add => Ok(Val::Float(a + b)),
                BinaryOp::Sub => Ok(Val::Float(a - b)),
                BinaryOp::Mul => Ok(Val::Float(a * b)),
                BinaryOp::Div => {
                    if b == 0.0 {
                        Err(VmError::Panic("division by zero".to_string()))
                    } else {
                        Ok(Val::Float(a / b))
                    }
                }
                _ => Err(VmError::Runtime("unsupported float binary op".to_string())),
            };
        }
        let ln = self.as_int(&lv)?;
        let rn = self.as_int(&rv)?;
        match op {
            BinaryOp::Lt => Ok(Val::Bool(ln < rn)),
            BinaryOp::Le => Ok(Val::Bool(ln <= rn)),
            BinaryOp::Gt => Ok(Val::Bool(ln > rn)),
            BinaryOp::Ge => Ok(Val::Bool(ln >= rn)),
            BinaryOp::Add => Ok(Val::Int(ln.wrapping_add(rn))),
            BinaryOp::Sub => Ok(Val::Int(ln.wrapping_sub(rn))),
            BinaryOp::Mul => Ok(Val::Int(ln.wrapping_mul(rn))),
            BinaryOp::Div | BinaryOp::Rem => {
                if rn == 0 {
                    Err(VmError::Panic("integer divide by zero".to_string()))
                } else if op == BinaryOp::Div {
                    Ok(Val::Int(ln.wrapping_div(rn)))
                } else {
                    Ok(Val::Int(ln.wrapping_rem(rn)))
                }
            }
            _ => Err(VmError::Runtime("unsupported int binary op".to_string())),
        }
    }

    fn eval_index(&mut self, expr: &Expr, index: &Expr, sc: &mut Box<Env>) -> Result<(Val, bool), VmError> {
        let col = self.eval(expr, sc)?;
        let key = self.eval(index, sc)?;
        match col {
            Val::Map(m) => {
                let k = self.as_str(&key)?;
                let guard = m.lock();
                match guard.get(&k) {
                    Some(v) => Ok((v.clone(), true)),
                    None => Ok((Val::Nil, false)),
                }
            }
            Val::HeaderMap(h) => {
                let k = self.as_str(&key)?;
                let guard = h.lock();
                match guard.get(&k) {
                    Some(v) => Ok((Val::StrSlice(v.clone()), true)),
                    None => Ok((Val::Nil, false)),
                }
            }
            Val::Bytes(b) => {
                let i = check_idx(self.as_int(&key)?, b.lock().len())?;
                Ok((Val::Int(b.lock()[i] as i64), true))
            }
            Val::Slice(s) => {
                let i = check_idx(self.as_int(&key)?, s.lock().len())?;
                Ok((s.lock()[i].clone(), true))
            }
            Val::StrSlice(ss) => {
                let i = check_idx(self.as_int(&key)?, ss.len())?;
                Ok((Val::Str(ss[i].clone()), true))
            }
            Val::Str(s) => {
                let i = check_idx(self.as_int(&key)?, s.len())?;
                Ok((Val::Int(s.as_bytes()[i] as i64), true))
            }
            _ => Err(VmError::Runtime("cannot index value".to_string())),
        }
    }

    fn eval_slice(
        &mut self,
        expr: &Expr,
        low: Option<&Expr>,
        high: Option<&Expr>,
        sc: &mut Box<Env>,
    ) -> Result<Val, VmError> {
        let col = self.eval(expr, sc)?;
        let n = value_len(&col) as i64;
        let lo = match low {
            Some(l) => { let lv = self.eval(l, sc)?; self.as_int(&lv)? }
            None => 0,
        };
        let hi = match high {
            Some(h) => { let hv = self.eval(h, sc)?; self.as_int(&hv)? }
            None => n,
        };
        if lo < 0 || hi < lo || hi > n {
            return Err(VmError::Panic("slice bounds out of range".to_string()));
        }
        let (lo, hi) = (lo as usize, hi as usize);
        match col {
            Val::Str(s) => Ok(Val::Str(s[lo..hi].to_string())),
            Val::Bytes(b) => Ok(Val::Bytes(Arc::new(Mutex::new(b.lock()[lo..hi].to_vec())))),
            Val::Slice(s) => Ok(Val::Slice(Arc::new(Mutex::new(s.lock()[lo..hi].to_vec())))),
            Val::StrSlice(ss) => Ok(Val::StrSlice(ss[lo..hi].to_vec())),
            _ => Err(VmError::Runtime("cannot slice value".to_string())),
        }
    }

    fn eval_composite_lit(
        &mut self,
        ty: &TypeExpr,
        elts: &[CompositeElt],
        sc: &mut Box<Env>,
    ) -> Result<Val, VmError> {
        match ty {
            TypeExpr::Slice(elem) => {
                if matches!(elem.as_ref(), TypeExpr::Ident(n) if n == "byte") {
                    self.alloc(elts.len())?;
                    let mut out = Vec::with_capacity(elts.len());
                    for el in elts {
                        if let CompositeElt::Expr(e) = el {
                            let v = self.eval(e, sc)?;
                            out.push(self.as_int(&v)? as u8);
                        }
                    }
                    return Ok(Val::Bytes(Arc::new(Mutex::new(out))));
                }
                self.alloc(elts.len() * 16)?;
                let mut out = Vec::with_capacity(elts.len());
                for el in elts {
                    if let CompositeElt::Expr(e) = el {
                        out.push(self.eval(e, sc)?);
                    }
                }
                Ok(Val::Slice(Arc::new(Mutex::new(out))))
            }
            TypeExpr::Map(_, _) => {
                let mut map = BTreeMap::new();
                for el in elts {
                    match el {
                        CompositeElt::KeyValue(k_expr, v_expr) => {
                            let kv = self.eval(k_expr, sc)?;
                            let k = self.as_str(&kv)?;
                            self.alloc(k.len() + 32)?;
                            let v = self.eval(v_expr, sc)?;
                            map.insert(k, v);
                        }
                        _ => return Err(VmError::Runtime("map literal requires key:value".to_string())),
                    }
                }
                Ok(Val::Map(Arc::new(Mutex::new(map))))
            }
            _ => Err(VmError::Runtime("unsupported composite literal".to_string())),
        }
    }

    fn eval_make(&mut self, ty: &TypeExpr, args: &[Expr], sc: &mut Box<Env>) -> Result<Val, VmError> {
        let mut n = 0usize;
        if let Some(len_expr) = args.first() {
            let lv = self.eval(len_expr, sc)?;
            let li = self.as_int(&lv)?;
            if li < 0 {
                return Err(VmError::Runtime("make: negative length".to_string()));
            }
            n = li as usize;
        }
        match ty {
            TypeExpr::Slice(elem) => {
                if matches!(elem.as_ref(), TypeExpr::Ident(name) if name == "byte") {
                    self.alloc(n)?;
                    Ok(Val::Bytes(Arc::new(Mutex::new(vec![0u8; n]))))
                } else {
                    if n > self.mem_limit / 16 {
                        return Err(VmError::MemoryLimit);
                    }
                    self.alloc(n * 16)?;
                    Ok(Val::Slice(Arc::new(Mutex::new(vec![Val::Nil; n]))))
                }
            }
            TypeExpr::Map(_, _) => {
                if n > self.mem_limit / 32 {
                    return Err(VmError::MemoryLimit);
                }
                self.alloc(n * 32 + 32)?;
                Ok(Val::Map(Arc::new(Mutex::new(BTreeMap::new()))))
            }
            _ => Err(VmError::Runtime("unsupported make type".to_string())),
        }
    }

    fn eval_call(&mut self, fun: &Expr, raw_args: &[Expr], sc: &mut Box<Env>) -> Result<Val, VmError> {
        let mut args = Vec::with_capacity(raw_args.len());
        for a in raw_args {
            args.push(self.eval(a, sc)?);
        }
        match fun {
            Expr::Ident(name) => {
                if is_allowed_builtin(name) {
                    return self.call_builtin(name, args);
                }
                if let Some(decl) = self.prog.funcs.get(name) {
                    return self.call_func(decl, args);
                }
                Err(VmError::Runtime(format!("undefined function {:?}", name)))
            }
            Expr::Selector { expr, field } => {
                if let Expr::Ident(pkg_alias) = expr.as_ref() {
                    if let Some(pkg_path) = self.prog.imports.get(pkg_alias) {
                        return self.call_pkg(pkg_path, field, args);
                    }
                }
                let obj = self.eval(expr, sc)?;
                self.call_method(obj, field, args)
            }
            _ => Err(VmError::Runtime("unsupported call target".to_string())),
        }
    }

    fn call_builtin(&mut self, name: &str, args: Vec<Val>) -> Result<Val, VmError> {
        match name {
            "len" | "cap" => {
                if args.len() == 1 {
                    return Ok(Val::Int(value_len(&args[0]) as i64));
                }
            }
            "append" => {
                if args.len() < 2 {
                    return Err(VmError::Runtime("append expects >=2 args".to_string()));
                }
                if let Val::Bytes(ref b_arc) = args[0] {
                    let mut out = b_arc.lock().clone();
                    self.alloc(out.len())?;
                    for a in &args[1..] {
                        if let Val::Bytes(ref bb) = a {
                            let bb = bb.lock();
                            self.alloc(bb.len())?;
                            out.extend_from_slice(&bb);
                        } else {
                            self.alloc(1)?;
                            out.push(self.as_int(a)? as u8);
                        }
                    }
                    return Ok(Val::Bytes(Arc::new(Mutex::new(out))));
                }
                if let Val::Slice(ref s_arc) = args[0] {
                    let mut out = s_arc.lock().clone();
                    self.alloc((out.len() + args.len() - 1) * 16)?;
                    out.extend_from_slice(&args[1..]);
                    return Ok(Val::Slice(Arc::new(Mutex::new(out))));
                }
            }
            "delete" => {
                if args.len() == 2 {
                    let k = self.as_str(&args[1])?;
                    match &args[0] {
                        Val::Map(m) => {
                            m.lock().remove(&k);
                            return Ok(Val::Nil);
                        }
                        Val::HeaderMap(h) => {
                            h.lock().remove(&k);
                            return Ok(Val::Nil);
                        }
                        _ => {}
                    }
                }
            }
            "string" => {
                if args.len() == 1 {
                    match &args[0] {
                        Val::Str(s) => return Ok(Val::Str(s.clone())),
                        Val::Bytes(b) => {
                            let b = b.lock();
                            self.alloc(b.len())?;
                            return Ok(Val::Str(String::from_utf8_lossy(&b).to_string()));
                        }
                        Val::Int(n) => {
                            let ch = char::from_u32(*n as u32).unwrap_or('\u{FFFD}');
                            return Ok(Val::Str(ch.to_string()));
                        }
                        _ => {}
                    }
                }
            }
            "int" | "int64" => {
                if !args.is_empty() {
                    return Ok(Val::Int(self.as_int(&args[0])?));
                }
            }
            "float64" => {
                if !args.is_empty() {
                    return Ok(Val::Float(self.as_float(&args[0])?));
                }
            }
            "byte" => {
                if !args.is_empty() {
                    return Ok(Val::Int((self.as_int(&args[0])? as u8) as i64));
                }
            }
            "panic" => {
                let msg = args
                    .first()
                    .map(|v| format!("{v:?}"))
                    .unwrap_or_else(|| "hook panic".to_string());
                return Err(VmError::Panic(msg));
            }
            _ => {}
        }
        Err(VmError::Runtime(format!("unsupported builtin {:?}", name)))
    }

    fn call_method(&mut self, obj: Val, name: &str, args: Vec<Val>) -> Result<Val, VmError> {
        if let Val::Err(msg) = obj {
            if name == "Error" && args.is_empty() {
                return Ok(Val::Str(msg));
            }
            return Err(VmError::Runtime(format!("unsupported method {name} on error")));
        }

        let read_only = match &obj {
            Val::Req(req_arc) => req_arc.lock().read_only,
            Val::Resp(_) => false,
            _ => return Err(VmError::Runtime(format!("unsupported method {name}"))),
        };

        match name {
            "GetHeader" if args.len() == 1 => {
                let k = self.as_str(&args[0])?;
                let ck = canonical_header_key(&k);
                let val = match &obj {
                    Val::Req(r) => {
                        let g = r.lock();
                        g.headers
                            .get(&ck)
                            .or_else(|| {
                                g.headers
                                    .iter()
                                    .find(|(hk, _)| hk.eq_ignore_ascii_case(&k))
                                    .map(|(_, v)| v)
                            })
                            .and_then(|v| v.first())
                            .cloned()
                            .unwrap_or_default()
                    }
                    Val::Resp(r) => {
                        let g = r.lock();
                        g.headers
                            .get(&ck)
                            .or_else(|| {
                                g.headers
                                    .iter()
                                    .find(|(hk, _)| hk.eq_ignore_ascii_case(&k))
                                    .map(|(_, v)| v)
                            })
                            .and_then(|v| v.first())
                            .cloned()
                            .unwrap_or_default()
                    }
                    _ => String::new(),
                };
                Ok(Val::Str(val))
            }
            "SetHeader" | "AddHeader" if args.len() == 2 => {
                if read_only {
                    return Err(VmError::ForbiddenMutation(
                        "request is read-only in response phase".to_string(),
                    ));
                }
                let k = self.as_str(&args[0])?;
                let v = self.as_str(&args[1])?;
                self.alloc(k.len() + v.len() + 16)?;
                let ck = canonical_header_key(&k);
                let update = |headers: &mut BTreeMap<String, Vec<String>>| {
                    if name == "SetHeader" {
                        headers.insert(ck.clone(), vec![v.clone()]);
                    } else {
                        headers.entry(ck.clone()).or_default().push(v.clone());
                    }
                };
                match &obj {
                    Val::Req(r) => update(&mut r.lock().headers),
                    Val::Resp(r) => update(&mut r.lock().headers),
                    _ => {}
                }
                Ok(Val::Nil)
            }
            "DelHeader" if args.len() == 1 => {
                if read_only {
                    return Err(VmError::ForbiddenMutation(
                        "request is read-only in response phase".to_string(),
                    ));
                }
                let k = self.as_str(&args[0])?;
                let del = |headers: &mut BTreeMap<String, Vec<String>>| {
                    headers.retain(|hk, _| !hk.eq_ignore_ascii_case(&k));
                };
                match &obj {
                    Val::Req(r) => del(&mut r.lock().headers),
                    Val::Resp(r) => del(&mut r.lock().headers),
                    _ => {}
                }
                Ok(Val::Nil)
            }
            _ => Err(VmError::Runtime(format!("unsupported method {name}"))),
        }
    }

    fn call_pkg(&mut self, pkg: &str, fn_name: &str, args: Vec<Val>) -> Result<Val, VmError> {
        let need = |n: usize| -> Result<(), VmError> {
            if args.len() != n {
                Err(VmError::Runtime(format!(
                    "{pkg}.{fn_name} expects {n} arg(s)"
                )))
            } else {
                Ok(())
            }
        };
        match pkg {
            "strings" => match fn_name {
                "Contains" | "HasPrefix" | "HasSuffix" | "Index" | "TrimPrefix" | "TrimSuffix"
                | "Split" | "Join" | "Repeat" => {
                    need(2)?;
                    match fn_name {
                        "Contains" => Ok(Val::Bool(self.as_str(&args[0])?.contains(&self.as_str(&args[1])?))),
                        "HasPrefix" => Ok(Val::Bool(self.as_str(&args[0])?.starts_with(&self.as_str(&args[1])?))),
                        "HasSuffix" => Ok(Val::Bool(self.as_str(&args[0])?.ends_with(&self.as_str(&args[1])?))),
                        "Index" => {
                            let a = self.as_str(&args[0])?;
                            let b = self.as_str(&args[1])?;
                            Ok(Val::Int(a.find(&b).map(|i| i as i64).unwrap_or(-1)))
                        }
                        "TrimPrefix" => {
                            let a = self.as_str(&args[0])?;
                            let b = self.as_str(&args[1])?;
                            Ok(Val::Str(a.strip_prefix(&b).unwrap_or(&a).to_string()))
                        }
                        "TrimSuffix" => {
                            let a = self.as_str(&args[0])?;
                            let b = self.as_str(&args[1])?;
                            Ok(Val::Str(a.strip_suffix(&b).unwrap_or(&a).to_string()))
                        }
                        "Split" => {
                            let a = self.as_str(&args[0])?;
                            let sep = self.as_str(&args[1])?;
                            let parts: Vec<Val> = if sep.is_empty() {
                                a.chars().map(|c| Val::Str(c.to_string())).collect()
                            } else {
                                a.split(&sep).map(|p| Val::Str(p.to_string())).collect()
                            };
                            self.alloc(a.len() + parts.len() * 16)?;
                            Ok(Val::Slice(Arc::new(Mutex::new(parts))))
                        }
                        "Join" => {
                            let ss = self.as_str_slice(&args[0])?;
                            let sep = self.as_str(&args[1])?;
                            let est: usize = ss.iter().map(|p| p.len() + sep.len()).sum();
                            self.alloc(est)?;
                            Ok(Val::Str(ss.join(&sep)))
                        }
                        "Repeat" => {
                            let s = self.as_str(&args[0])?;
                            let cnt = self.check_repeat(s.len(), self.as_int(&args[1])?)?;
                            Ok(Val::Str(s.repeat(cnt)))
                        }
                        _ => unreachable!(),
                    }
                }
                "ToLower" | "ToUpper" | "TrimSpace" => {
                    need(1)?;
                    let s = self.as_str(&args[0])?;
                    if fn_name == "TrimSpace" {
                        return Ok(Val::Str(s.trim().to_string()));
                    }
                    self.alloc(s.len())?;
                    if fn_name == "ToLower" {
                        Ok(Val::Str(s.to_lowercase()))
                    } else {
                        Ok(Val::Str(s.to_uppercase()))
                    }
                }
                "ReplaceAll" => {
                    need(3)?;
                    let s = self.as_str(&args[0])?;
                    let old = self.as_str(&args[1])?;
                    let repl = self.as_str(&args[2])?;
                    let cnt = if old.is_empty() { s.len() + 1 } else { s.matches(&old).count() };
                    let est = (s.len() as isize + (cnt as isize) * (repl.len() as isize - old.len() as isize)).max(0) as usize;
                    self.alloc(est)?;
                    Ok(Val::Str(s.replace(&old, &repl)))
                }
                _ => Err(VmError::Runtime(format!("unsupported stdlib call {pkg}.{fn_name}"))),
            },
            "bytes" => match fn_name {
                "Contains" | "HasPrefix" | "HasSuffix" | "Equal" | "Index" | "Repeat" => {
                    need(2)?;
                    match fn_name {
                        "Contains" => {
                            let a = self.as_bytes(&args[0])?;
                            let b = self.as_bytes(&args[1])?;
                            let found = b.is_empty() || a.windows(b.len()).any(|w| w == b.as_slice());
                            Ok(Val::Bool(found))
                        }
                        "HasPrefix" => Ok(Val::Bool(self.as_bytes(&args[0])?.starts_with(&self.as_bytes(&args[1])?))),
                        "HasSuffix" => Ok(Val::Bool(self.as_bytes(&args[0])?.ends_with(&self.as_bytes(&args[1])?))),
                        "Equal" => Ok(Val::Bool(self.as_bytes(&args[0])? == self.as_bytes(&args[1])?)),
                        "Index" => {
                            let a = self.as_bytes(&args[0])?;
                            let b = self.as_bytes(&args[1])?;
                            let pos = if b.is_empty() {
                                Some(0)
                            } else {
                                a.windows(b.len()).position(|w| w == b.as_slice())
                            };
                            Ok(Val::Int(pos.map(|i| i as i64).unwrap_or(-1)))
                        }
                        "Repeat" => {
                            let b = self.as_bytes(&args[0])?;
                            let cnt = self.check_repeat(b.len(), self.as_int(&args[1])?)?;
                            Ok(Val::Bytes(Arc::new(Mutex::new(b.repeat(cnt)))))
                        }
                        _ => unreachable!(),
                    }
                }
                "TrimSpace" | "ToLower" | "ToUpper" => {
                    need(1)?;
                    let b = self.as_bytes(&args[0])?;
                    self.alloc(b.len())?;
                    let out = match fn_name {
                        "TrimSpace" => {
                            let start = b.iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(b.len());
                            let end = b.iter().rposition(|c| !c.is_ascii_whitespace()).map(|i| i + 1).unwrap_or(start);
                            b[start..end].to_vec()
                        }
                        "ToLower" => b.iter().map(|c| c.to_ascii_lowercase()).collect(),
                        "ToUpper" => b.iter().map(|c| c.to_ascii_uppercase()).collect(),
                        _ => unreachable!(),
                    };
                    Ok(Val::Bytes(Arc::new(Mutex::new(out))))
                }
                "ReplaceAll" => {
                    need(3)?;
                    let b = self.as_bytes(&args[0])?;
                    let old = self.as_bytes(&args[1])?;
                    let repl = self.as_bytes(&args[2])?;
                    let count = if old.is_empty() {
                        b.len() + 1
                    } else {
                        let mut c = 0usize;
                        let mut i = 0usize;
                        while i + old.len() <= b.len() {
                            if &b[i..i + old.len()] == old.as_slice() {
                                c += 1;
                                i += old.len();
                            } else {
                                i += 1;
                            }
                        }
                        c
                    };
                    let est = (b.len() as isize
                        + (count as isize) * (repl.len() as isize - old.len() as isize))
                        .max(0) as usize;
                    self.alloc(est)?;
                    let mut out = Vec::with_capacity(est);
                    if old.is_empty() {
                        out.extend_from_slice(&repl);
                        for &byte in &b {
                            out.push(byte);
                            out.extend_from_slice(&repl);
                        }
                    } else {
                        let mut i = 0usize;
                        while i < b.len() {
                            if b[i..].starts_with(&old) {
                                out.extend_from_slice(&repl);
                                i += old.len();
                            } else {
                                out.push(b[i]);
                                i += 1;
                            }
                        }
                    }
                    Ok(Val::Bytes(Arc::new(Mutex::new(out))))
                }
                _ => Err(VmError::Runtime(format!("unsupported stdlib call {pkg}.{fn_name}"))),
            },
            "encoding/json" => {
                need(1)?;
                match fn_name {
                    "Marshal" => {
                        let jv = args[0].to_json_val();
                        match serde_json::to_vec(&jv) {
                            Ok(raw) => {
                                self.alloc(raw.len())?;
                                Ok(Val::Multi(vec![
                                    Val::Bytes(Arc::new(Mutex::new(raw))),
                                    Val::Nil,
                                ]))
                            }
                            Err(e) => Ok(Val::Multi(vec![Val::Nil, Val::Err(e.to_string())])),
                        }
                    }
                    "Decode" => {
                        let b = self.as_bytes(&args[0])?;
                        self.alloc(b.len() * 4)?;
                        match serde_json::from_slice::<serde_json::Value>(&b) {
                            Ok(v) => Ok(Val::Multi(vec![Val::from_json_val(v), Val::Nil])),
                            Err(e) => Ok(Val::Multi(vec![Val::Nil, Val::Err(e.to_string())])),
                        }
                    }
                    _ => Err(VmError::Runtime(format!("unsupported stdlib call {pkg}.{fn_name}"))),
                }
            }
            "encoding/base64" => {
                need(1)?;
                let url = fn_name.starts_with("URL");
                if fn_name.ends_with("EncodeToString") {
                    let b = self.as_bytes(&args[0])?;
                    let out = if url {
                        base64_encode_raw_url(&b)
                    } else {
                        base64_encode_std(&b)
                    };
                    self.alloc(out.len())?;
                    Ok(Val::Str(out))
                } else if fn_name.ends_with("DecodeString") {
                    let s = self.as_str(&args[0])?;
                    self.alloc(s.len())?;
                    let res = if url {
                        base64_decode_raw_url(&s)
                    } else {
                        base64_decode_std(&s)
                    };
                    match res {
                        Ok(b) => Ok(Val::Multi(vec![
                            Val::Bytes(Arc::new(Mutex::new(b))),
                            Val::Nil,
                        ])),
                        Err(e) => Ok(Val::Multi(vec![Val::Nil, Val::Err(e)])),
                    }
                } else {
                    Err(VmError::Runtime(format!("unsupported stdlib call {pkg}.{fn_name}")))
                }
            }
            "encoding/hex" => {
                need(1)?;
                if fn_name == "EncodeToString" {
                    let b = self.as_bytes(&args[0])?;
                    self.alloc(b.len() * 2)?;
                    Ok(Val::Str(hex::encode(&b)))
                } else if fn_name == "DecodeString" {
                    let s = self.as_str(&args[0])?;
                    self.alloc(s.len())?;
                    match hex::decode(&s) {
                        Ok(b) => Ok(Val::Multi(vec![
                            Val::Bytes(Arc::new(Mutex::new(b))),
                            Val::Nil,
                        ])),
                        Err(e) => Ok(Val::Multi(vec![Val::Nil, Val::Err(e.to_string())])),
                    }
                } else {
                    Err(VmError::Runtime(format!("unsupported stdlib call {pkg}.{fn_name}")))
                }
            }
            "net/url" => {
                need(1)?;
                match fn_name {
                    "QueryEscape" => {
                        let s = self.as_str(&args[0])?;
                        let out: String = url::form_urlencoded::byte_serialize(s.as_bytes()).collect();
                        self.alloc(out.len())?;
                        Ok(Val::Str(out))
                    }
                    "QueryUnescape" => {
                        let s = self.as_str(&args[0])?;
                        match query_unescape(&s) {
                            Ok(out) => {
                                self.alloc(out.len())?;
                                Ok(Val::Multi(vec![Val::Str(out), Val::Nil]))
                            }
                            Err(e) => Ok(Val::Multi(vec![Val::Str(String::new()), Val::Err(e)])),
                        }
                    }
                    "ParseQuery" => {
                        let s = self.as_str(&args[0])?;
                        self.alloc(s.len() * 2)?;
                        let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
                        for (k, v) in url::form_urlencoded::parse(s.as_bytes()) {
                            m.entry(k.to_string()).or_default().push(v.to_string());
                        }
                        Ok(Val::Multi(vec![
                            Val::HeaderMap(Arc::new(Mutex::new(m))),
                            Val::Nil,
                        ]))
                    }
                    "EncodeQuery" => {
                        let m = match &args[0] {
                            Val::HeaderMap(h) => h.lock().clone(),
                            _ => return Err(VmError::Runtime("url.EncodeQuery expects map[string][]string".to_string())),
                        };
                        let mut ser = url::form_urlencoded::Serializer::new(String::new());
                        for (k, vs) in &m {
                            for v in vs {
                                ser.append_pair(k, v);
                            }
                        }
                        let out = ser.finish();
                        self.alloc(out.len())?;
                        Ok(Val::Str(out))
                    }
                    _ => Err(VmError::Runtime(format!("unsupported stdlib call {pkg}.{fn_name}"))),
                }
            }
            "regexp" => {
                if args.len() < 2 {
                    return Err(VmError::Runtime(format!(
                        "regexp.{fn_name} expects at least 2 args"
                    )));
                }
                let pat = self.as_str(&args[0])?;
                let s = self.as_str(&args[1])?;
                if pat.len() > DEFAULT_MAX_REGEX_BYTES {
                    return Err(VmError::Runtime(format!(
                        "regexp pattern exceeds {DEFAULT_MAX_REGEX_BYTES} bytes"
                    )));
                }
                self.alloc(REGEXP_COMPILE_COST + pat.len() * 32)?;
                let re = Regex::new(&pat).map_err(|e| VmError::Runtime(e.to_string()))?;
                match fn_name {
                    "MatchString" => {
                        need(2)?;
                        Ok(Val::Multi(vec![Val::Bool(re.is_match(&s)), Val::Nil]))
                    }
                    "FindString" => {
                        need(2)?;
                        Ok(Val::Str(re.find(&s).map(|m| m.as_str().to_string()).unwrap_or_default()))
                    }
                    "ReplaceAllString" => {
                        need(3)?;
                        let repl = self.as_str(&args[2])?;
                        let mut n = 0usize;
                        let mut matched = 0usize;
                        for m in re.find_iter(&s) {
                            n += 1;
                            matched += m.len();
                        }
                        let refs = repl.matches('$').count();
                        let est = s.len().saturating_sub(matched) + n * repl.len() + refs * matched;
                        self.alloc(est)?;
                        Ok(Val::Str(re.replace_all(&s, repl.as_str()).to_string()))
                    }
                    _ => Err(VmError::Runtime(format!("unsupported stdlib call {pkg}.{fn_name}"))),
                }
            }
            "crypto/sha256" => {
                need(1)?;
                let b = self.as_bytes(&args[0])?;
                let mut h = Sha256::new();
                h.update(&b);
                let sum: [u8; 32] = h.finalize().into();
                if fn_name == "Sum256" {
                    Ok(Val::Bytes(Arc::new(Mutex::new(sum.to_vec()))))
                } else if fn_name == "Sum256Hex" {
                    Ok(Val::Str(hex::encode(sum)))
                } else {
                    Err(VmError::Runtime(format!("unsupported stdlib call {pkg}.{fn_name}")))
                }
            }
            "crypto/hmac" => {
                need(2)?;
                let key = self.as_bytes(&args[0])?;
                let data = self.as_bytes(&args[1])?;
                let sum = hmac_sha256(&key, &data);
                if fn_name == "SHA256" {
                    Ok(Val::Bytes(Arc::new(Mutex::new(sum.to_vec()))))
                } else if fn_name == "SHA256Hex" {
                    Ok(Val::Str(hex::encode(sum)))
                } else {
                    Err(VmError::Runtime(format!("unsupported stdlib call {pkg}.{fn_name}")))
                }
            }
            "strconv" => {
                need(1)?;
                match fn_name {
                    "Atoi" => match self.as_str(&args[0])?.parse::<i64>() {
                        Ok(n) => Ok(Val::Multi(vec![Val::Int(n), Val::Nil])),
                        Err(e) => Ok(Val::Multi(vec![Val::Int(0), Val::Err(e.to_string())])),
                    },
                    "Itoa" => Ok(Val::Str(self.as_int(&args[0])?.to_string())),
                    "ParseBool" => match self.as_str(&args[0])?.as_str() {
                        "1" | "t" | "T" | "true" | "TRUE" | "True" => {
                            Ok(Val::Multi(vec![Val::Bool(true), Val::Nil]))
                        }
                        "0" | "f" | "F" | "false" | "FALSE" | "False" => {
                            Ok(Val::Multi(vec![Val::Bool(false), Val::Nil]))
                        }
                        s => Ok(Val::Multi(vec![
                            Val::Bool(false),
                            Val::Err(format!("strconv.ParseBool: parsing {:?}: invalid syntax", s)),
                        ])),
                    },
                    "FormatBool" => Ok(Val::Str(if self.as_bool(&args[0])? {
                        "true".to_string()
                    } else {
                        "false".to_string()
                    })),
                    _ => Err(VmError::Runtime(format!("unsupported stdlib call {pkg}.{fn_name}"))),
                }
            }
            "errors" => {
                if fn_name == "New" {
                    need(1)?;
                    return Ok(Val::Err(self.as_str(&args[0])?));
                }
                Err(VmError::Runtime(format!("unsupported stdlib call {pkg}.{fn_name}")))
            }
            _ => Err(VmError::Runtime(format!("unsupported stdlib call {pkg}.{fn_name}"))),
        }
    }

    fn eval_type_assert(
        &mut self,
        expr: &Expr,
        ty: &TypeExpr,
        sc: &mut Box<Env>,
    ) -> Result<(Val, bool), VmError> {
        let v = self.eval(expr, sc)?;
        match ty {
            TypeExpr::Ident(name) => match name.as_str() {
                "string" => Ok(match &v {
                    Val::Str(_) => (v, true),
                    _ => (Val::Str(String::new()), false),
                }),
                "bool" => Ok(match &v {
                    Val::Bool(_) => (v, true),
                    _ => (Val::Bool(false), false),
                }),
                "float64" => Ok(match &v {
                    Val::Float(_) => (v, true),
                    _ => (Val::Float(0.0), false),
                }),
                "int" | "int64" => Ok(match &v {
                    Val::Int(_) => (v, true),
                    _ => (Val::Int(0), false),
                }),
                _ => Err(VmError::Runtime("unsupported type assertion".to_string())),
            },
            TypeExpr::Map(_, _) => Ok(match &v {
                Val::Map(_) => (v, true),
                _ => (Val::Nil, false),
            }),
            TypeExpr::Slice(elem) => {
                if matches!(elem.as_ref(), TypeExpr::Ident(n) if n == "byte") {
                    Ok(match &v {
                        Val::Bytes(_) => (v, true),
                        _ => (Val::Nil, false),
                    })
                } else {
                    Ok(match &v {
                        Val::Slice(_) => (v, true),
                        _ => (Val::Nil, false),
                    })
                }
            }
            _ => Err(VmError::Runtime("unsupported type assertion".to_string())),
        }
    }

    fn get_field(&self, obj: Val, field: &str) -> Result<Val, VmError> {
        match obj {
            Val::Req(req_arc) => {
                let req = req_arc.lock();
                match field {
                    "Scheme" => Ok(Val::Str(req.scheme.clone())),
                    "Host" => Ok(Val::Str(req.host.clone())),
                    "Port" => Ok(Val::Str(req.port.clone())),
                    "Method" => Ok(Val::Str(req.method.clone())),
                    "Path" => Ok(Val::Str(req.path.clone())),
                    "RawQuery" => Ok(Val::Str(req.raw_query.clone())),
                    "Headers" => Ok(Val::HeaderMap(Arc::new(Mutex::new(req.headers.clone())))),
                    "Body" => Ok(Val::Bytes(Arc::new(Mutex::new(req.body.clone())))),
                    _ => Err(VmError::Runtime(format!("unknown Request field {:?}", field))),
                }
            }
            Val::Resp(resp_arc) => {
                let resp = resp_arc.lock();
                match field {
                    "Status" => Ok(Val::Int(resp.status as i64)),
                    "Headers" => Ok(Val::HeaderMap(Arc::new(Mutex::new(resp.headers.clone())))),
                    "Body" => Ok(Val::Bytes(Arc::new(Mutex::new(resp.body.clone())))),
                    _ => Err(VmError::Runtime(format!("unknown Response field {:?}", field))),
                }
            }
            _ => Err(VmError::Runtime(format!("unknown field {:?}", field))),
        }
    }

    fn check_repeat(&mut self, elem_len: usize, cnt: i64) -> Result<usize, VmError> {
        if cnt < 0 {
            return Err(VmError::Runtime("Repeat: negative count".to_string()));
        }
        let cnt = cnt as usize;
        if cnt > 0 && elem_len > self.mem_limit / cnt {
            return Err(VmError::MemoryLimit);
        }
        self.alloc(elem_len * cnt)?;
        Ok(cnt)
    }

    fn as_bool(&self, v: &Val) -> Result<bool, VmError> {
        match v {
            Val::Bool(b) => Ok(*b),
            _ => Err(VmError::Runtime("expected bool".to_string())),
        }
    }

    fn as_str(&self, v: &Val) -> Result<String, VmError> {
        match v {
            Val::Str(s) => Ok(s.clone()),
            _ => Err(VmError::Runtime("expected string".to_string())),
        }
    }

    fn as_bytes(&mut self, v: &Val) -> Result<Vec<u8>, VmError> {
        match v {
            Val::Bytes(b) => Ok(b.lock().clone()),
            Val::Str(s) => {
                self.alloc(s.len())?;
                Ok(s.as_bytes().to_vec())
            }
            _ => Err(VmError::Runtime("expected []byte or string".to_string())),
        }
    }

    fn as_str_slice(&mut self, v: &Val) -> Result<Vec<String>, VmError> {
        match v {
            Val::StrSlice(ss) => Ok(ss.clone()),
            Val::Slice(s) => {
                let s = s.lock();
                self.alloc(s.len() * 16)?;
                let mut out = Vec::with_capacity(s.len());
                for el in s.iter() {
                    out.push(self.as_str(el)?);
                }
                Ok(out)
            }
            _ => Err(VmError::Runtime("expected []string".to_string())),
        }
    }

    fn as_int(&self, v: &Val) -> Result<i64, VmError> {
        match v {
            Val::Int(n) => Ok(*n),
            Val::Float(f) => Ok(*f as i64),
            _ => Err(VmError::Runtime("expected int".to_string())),
        }
    }

    fn as_float(&self, v: &Val) -> Result<f64, VmError> {
        match v {
            Val::Float(f) => Ok(*f),
            Val::Int(n) => Ok(*n as f64),
            _ => Err(VmError::Runtime("expected float64".to_string())),
        }
    }
}

fn check_idx(i: i64, n: usize) -> Result<usize, VmError> {
    if i < 0 || (i as usize) >= n {
        return Err(VmError::Panic("index out of range".to_string()));
    }
    Ok(i as usize)
}

fn value_len(v: &Val) -> usize {
    match v {
        Val::Str(s) => s.len(),
        Val::Bytes(b) => b.lock().len(),
        Val::Slice(s) => s.lock().len(),
        Val::StrSlice(ss) => ss.len(),
        Val::Map(m) => m.lock().len(),
        Val::HeaderMap(h) => h.lock().len(),
        _ => 0,
    }
}

fn values_equal(a: &Val, b: &Val) -> bool {
    match (a, b) {
        (Val::Nil, Val::Nil) => true,
        (Val::Bool(x), Val::Bool(y)) => x == y,
        (Val::Str(x), Val::Str(y)) => x == y,
        (Val::Int(x), Val::Int(y)) => x == y,
        (Val::Float(x), Val::Float(y)) => x == y,
        (Val::Int(x), Val::Float(y)) => (*x as f64) == *y,
        (Val::Float(x), Val::Int(y)) => *x == (*y as f64),
        (Val::Err(x), Val::Err(y)) => x == y,
        _ => false,
    }
}

fn zero_value(ty: &TypeExpr) -> Val {
    match ty {
        TypeExpr::Ident(n) => match n.as_str() {
            "string" => Val::Str(String::new()),
            "int" | "int64" | "byte" => Val::Int(0),
            "float64" => Val::Float(0.0),
            "bool" => Val::Bool(false),
            _ => Val::Nil,
        },
        TypeExpr::Map(_, _) => Val::Map(Arc::new(Mutex::new(BTreeMap::new()))),
        TypeExpr::Slice(elem) => {
            if matches!(elem.as_ref(), TypeExpr::Ident(n) if n == "byte") {
                Val::Bytes(Arc::new(Mutex::new(Vec::new())))
            } else {
                Val::Slice(Arc::new(Mutex::new(Vec::new())))
            }
        }
        _ => Val::Nil,
    }
}

fn is_allowed_builtin(name: &str) -> bool {
    matches!(
        name,
        "len" | "cap" | "append" | "make" | "delete" | "string" | "int" | "int64" | "float64"
            | "byte" | "panic"
    )
}

fn query_unescape(s: &str) -> Result<String, String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(format!("invalid URL escape {:?}", &s[i..]));
                }
                let hi = from_hex_digit(bytes[i + 1]);
                let lo = from_hex_digit(bytes[i + 2]);
                match (hi, lo) {
                    (Some(h), Some(l)) => {
                        out.push((h << 4) | l);
                        i += 3;
                    }
                    _ => {
                        return Err(format!("invalid URL escape {:?}", &s[i..i + 3]));
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
