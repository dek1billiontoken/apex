use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct Program {
    pub phase: String,
    pub imports: HashMap<String, String>,
    pub funcs: HashMap<String, FuncDecl>,
    pub consts: HashMap<String, ConstVal>,
    pub entry: FuncDecl,
}

#[derive(Debug, Clone)]
pub enum ConstVal {
    Int(i64),
    Float(f64),
    Str(String),
    Bool(bool),
}

#[derive(Debug, Clone)]
pub struct FuncDecl {
    pub name: String,
    pub params: Vec<String>,
    pub num_results: usize,
    pub body: Vec<Stmt>,
}

#[derive(Debug, Clone)]
pub enum Stmt {
    Empty,
    Block(Vec<Stmt>),
    Expr(Expr),
    VarDecl {
        names: Vec<String>,
        ty: TypeExpr,
        values: Vec<Expr>,
    },
    Assign {
        lhs: Vec<Expr>,
        op: AssignOp,
        rhs: Vec<Expr>,
    },
    IncDec {
        target: Expr,
        inc: bool,
    },
    Return(Vec<Expr>),
    If {
        init: Option<Box<Stmt>>,
        cond: Expr,
        body: Vec<Stmt>,
        else_stmt: Option<Box<Stmt>>,
    },
    For {
        init: Option<Box<Stmt>>,
        cond: Option<Expr>,
        post: Option<Box<Stmt>>,
        body: Vec<Stmt>,
    },
    Range {
        key: Option<String>,
        val: Option<String>,
        define: bool,
        expr: Expr,
        body: Vec<Stmt>,
    },
    Break,
    Continue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssignOp {
    Define,
    Assign,
    AddAssign,
    SubAssign,
}

#[derive(Debug, Clone)]
pub enum TypeExpr {
    Ident(String),
    Slice(Box<TypeExpr>),
    Map(Box<TypeExpr>, Box<TypeExpr>),
    Pointer(Box<TypeExpr>),
    Other,
}

#[derive(Debug, Clone)]
pub enum Expr {
    Int(i64),
    Float(f64),
    Str(String),
    Char(i64),
    Ident(String),
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinaryOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Selector {
        expr: Box<Expr>,
        field: String,
    },
    Index {
        expr: Box<Expr>,
        index: Box<Expr>,
    },
    Slice {
        expr: Box<Expr>,
        low: Option<Box<Expr>>,
        high: Option<Box<Expr>>,
    },
    CompositeLit {
        ty: TypeExpr,
        elts: Vec<CompositeElt>,
    },
    Call {
        fun: Box<Expr>,
        args: Vec<Expr>,
    },
    Make {
        ty: TypeExpr,
        args: Vec<Expr>,
    },
    ByteCast(Box<Expr>),
    TypeAssert {
        expr: Box<Expr>,
        ty: TypeExpr,
    },
}

#[derive(Debug, Clone)]
pub enum CompositeElt {
    Expr(Expr),
    KeyValue(Expr, Expr),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Not,
    Neg,
    Plus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}
