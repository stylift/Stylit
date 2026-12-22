//! Abstract syntax tree for the supported Luau subset.
//!
//! Types are stripped before this AST is built, so there are no type nodes.
//! `LF_*` macros are *not* represented here: the parser emits ordinary
//! `Expr::Call`/`Expr::Name` for them and a later `macros` pass rewrites those
//! into IR-level operations, keeping this AST pure Luau.

#![allow(dead_code)]

pub type Block = Vec<Stat>;

#[derive(Clone, Debug, PartialEq)]
pub struct Func {
    pub debug_name: Option<String>,
    pub noinline: bool,
    pub native_hint: bool,
    pub params: Vec<String>,
    pub is_vararg: bool,
    pub body: Block,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Stat {
    /// Build-only source anchor. Line zero marks compiler-generated code.
    Line(usize),
    /// `local a, b = e1, e2`
    Local(Vec<String>, Vec<Expr>),
    /// `local function f() ... end`
    LocalFunction(String, Func),
    /// `function a.b.c() ... end` / `function a.b:c() ... end`
    /// `path` is the dotted path; `method` is the trailing `:name` if present.
    FunctionDecl { path: Vec<String>, method: Option<String>, func: Func },
    /// `a, b.c = e1, e2`
    Assign(Vec<Expr>, Vec<Expr>),
    /// `a += e` and friends; `op` is the arithmetic/concat op (`+`, `..`, …).
    CompoundAssign { target: Expr, op: String, value: Expr },
    /// A bare call used as a statement.
    Call(Expr),
    Do(Block),
    While { cond: Expr, body: Block },
    Repeat { body: Block, cond: Expr },
    If { arms: Vec<(Expr, Block)>, else_body: Option<Block> },
    NumericFor { var: String, start: Expr, end: Expr, step: Option<Expr>, body: Block },
    GenericFor { vars: Vec<String>, exprs: Vec<Expr>, body: Block },
    Return(Vec<Expr>),
    Break,
    Continue,
}

#[derive(Clone, Debug, PartialEq)]
pub enum TableItem {
    /// `expr` with an implicit integer key.
    Positional(Expr),
    /// `name = expr`
    Named(String, Expr),
    /// `[key] = expr`
    Keyed(Expr, Expr),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    Nil,
    Bool(bool),
    Num(f64),
    Str(Vec<u8>),
    Vararg,
    Name(String),
    /// `t[k]`
    Index(Box<Expr>, Box<Expr>),
    /// `t.name` — distinct from Index so the emitter can use a field opcode.
    Field(Box<Expr>, String),
    /// `f(args)`
    Call(Box<Expr>, Vec<Expr>),
    /// `obj:name(args)`
    Method(Box<Expr>, String, Vec<Expr>),
    Table(Vec<TableItem>),
    Function(Func),
    Unop(String, Box<Expr>),
    Binop(String, Box<Expr>, Box<Expr>),
    /// `if c then a else b` expression.
    IfElse { cond: Box<Expr>, then_: Box<Expr>, else_: Box<Expr> },
    /// A conditional binding exists only in its successful branch. The
    /// initializer and failed branch resolve names in the enclosing scope.
    IfLet { name: String, value: Box<Expr>, then_: Box<Expr>, else_: Box<Expr> },
    /// Parenthesized expression — preserved so `(f())` truncates to one value.
    Paren(Box<Expr>),
}

impl Expr {
    /// Whether this expression can produce multiple values (call / `...`),
    /// which matters for argument lists, returns and table tails. `LF_*` macro
    /// calls always yield exactly one value, so they are not multi.
    pub fn is_multi(&self) -> bool {
        match self {
            Expr::Call(callee, _) => {
                !matches!(&**callee, Expr::Name(n) if crate::macros::is_macro_name(n))
            }
            Expr::Method(..) | Expr::Vararg => true,
            _ => false,
        }
    }
}
