//! AST → Luau pretty-printer for `LF_NO_VIRTUALIZE` raw-function packs.
//!
//! A raw pack is a visible, *non-virtualized* Luau function emitted outside the
//! VM payload. It still needs to read and write the surrounding locals it
//! captured, which the VM holds as register cells (`{value}`). So the pack is
//! emitted as a wrapper `function(c0, c1, ...) return <func> end` that takes
//! one cell per captured enclosing local, and inside `<func>` every free use of
//! a captured name is rewritten to `cN[1]`. The VM passes the live cells in, so
//! reads and writes reach the same storage the virtualized code uses.
//!
//! The lowering form preserves source names. At emission, only local/parameter
//! names and string/number spellings are obfuscated. Scope tracking preserves
//! globals, field names, and captured cells without injecting control flow.

use crate::ast::{Block, Expr, Func, Stat, TableItem};
use crate::emit::{lua_number, lua_string};
use crate::macros::{self, Macro};
use std::collections::HashSet;

use crate::ir::RawPack;

pub(crate) fn render_block(block:&Block)->Result<String,String> {
    Printer {caps:Vec::new(),scopes:Vec::new(),names:None,expand_macros:true}.block(block)
}

pub(crate) fn render_expr(expr:&Expr)->Result<String,String> {
    Printer {caps:Vec::new(),scopes:Vec::new(),names:None,expand_macros:true}.expr(expr)
}

pub(crate) fn source_expr(expr:&Expr)->Result<String,String> {
    Printer {caps:Vec::new(),scopes:Vec::new(),names:None,expand_macros:false}.expr(expr)
}

/// Build the raw pack for `func`, whose captured enclosing-local names are
/// `captures` in upvalue order (so cell parameter `i` carries `captures[i]`).
pub fn raw_pack(func: &Func, captures: &[String]) -> Result<RawPack, String> {
    // Collect every value-identifier the function already uses, so generated
    // cell-parameter names cannot collide with user code.
    let mut used = HashSet::new();
    collect_idents_func(func, &mut used);

    let mut params = Vec::with_capacity(captures.len());
    let mut map: Vec<(String, String)> = Vec::with_capacity(captures.len());
    for (i, name) in captures.iter().enumerate() {
        let mut p = format!("_U{i}");
        let mut bump = 0;
        while used.contains(&p) || params.contains(&p) {
            bump += 1;
            p = format!("_U{i}_{bump}");
        }
        used.insert(p.clone());
        map.push((name.clone(), p.clone()));
        params.push(p);
    }

    let mut pr = Printer { caps: map, scopes: Vec::new(), names: None, expand_macros:true };
    let func_src = pr.func_text(func)?;
    Ok(RawPack { params, func_src, source_obfuscated:false })
}

/// Style an exposed wrapper independently of the VM's identifier randomizer.
#[allow(dead_code)]
pub(crate) fn styled_pack(pack: &RawPack, seed: u64) -> String {
    styled_pack_slot(pack, seed, 1)
}

/// Style an exposed wrapper using open/closed upvalue descriptors `{store, key, val}`
/// (`{p}[1][{p}[2]]`) for the flat-register VM3 core.
#[cfg(test)]
pub(crate) fn styled_pack_open(pack: &RawPack, seed: u64) -> String {
    styled_pack_open_layout(pack,seed,1,2)
}

pub(crate) fn styled_pack_open_layout(pack:&RawPack,seed:u64,storage:usize,slot:usize)->String {
    let source = format!("return function({}) return {} end", pack.params.join(","), pack.func_src);
    let mut block = crate::parser::parse(&source).expect("generated raw pack parses");
    // Rewrite references structurally: matching bytes inside a guest string
    // literal (for example "_U0[1]") must not change that string's value.
    crate::compact::block(&mut block,&mut |e| {
        if let Expr::Index(base,index)=e {
            if let (Expr::Name(p),Expr::Num(n))=(&**base,&**index) {
                if *n==1.0 && pack.params.contains(p) {
                    let key=Expr::Index(Box::new(Expr::Name(p.clone())),Box::new(Expr::Num(slot as f64)));
                    let bank=Expr::Index(Box::new(Expr::Name(p.clone())),Box::new(Expr::Num(storage as f64)));
                    *e=Expr::Index(Box::new(bank),Box::new(key));
                }
            }
        }
    });
    let Stat::Return(values) = &block[0] else { unreachable!() };
    let Expr::Function(func) = &values[0] else { unreachable!() };
    let mut used = HashSet::new();
    collect_idents_func(func, &mut used);
    let mut printer = Printer {
        caps: Vec::new(),
        scopes: Vec::new(),
        expand_macros:true, names: Some(Names {
            pool: crate::emit::NamePool::new(),
            rng: crate::emit::Rng::new(seed ^ 0x0e51_79ac_63d4_b820),
            used,
        }),
    };
    printer.func_text(func).expect("generated raw pack prints")
}

/// Style an exposed wrapper using the build's randomized register-cell value slot.
pub(crate) fn styled_pack_slot(pack: &RawPack, seed: u64, cell_slot: usize) -> String {
    let mut func_src = pack.func_src.clone();
    if cell_slot != 1 {
        for p in &pack.params {
            func_src = func_src.replace(&format!("{p}[1]"), &format!("{p}[{cell_slot}]"));
        }
    }
    let source = format!("return function({}) return {} end", pack.params.join(","), func_src);
    let block = crate::parser::parse(&source).expect("generated raw pack parses");
    let Stat::Return(values) = &block[0] else { unreachable!() };
    let Expr::Function(func) = &values[0] else { unreachable!() };
    let mut used = HashSet::new();
    collect_idents_func(func, &mut used);
    let mut printer = Printer {
        caps: Vec::new(),
        scopes: Vec::new(),
        expand_macros:true, names: Some(Names {
            pool: crate::emit::NamePool::new(),
            rng: crate::emit::Rng::new(seed ^ 0x0e51_79ac_63d4_b820),
            used,
        }),
    };
    printer.func_text(func).expect("generated raw pack prints")
}

struct Names {
    pool: crate::emit::NamePool,
    rng: crate::emit::Rng,
    used: HashSet<String>,
}

struct Printer {
    expand_macros: bool,
    /// Captured enclosing-local name -> cell parameter name.
    caps: Vec<(String, String)>,
    /// Stack of bound names (params, locals, loop vars) within the function.
    scopes: Vec<Vec<(String, String)>>,
    names: Option<Names>,
}

impl Printer {
    fn push(&mut self) {
        self.scopes.push(Vec::new());
    }
    fn pop(&mut self) {
        self.scopes.pop();
    }
    fn bind(&mut self, name: &str) -> String {
        let spelling = match &mut self.names {
            Some(names) => names.pool.next(&mut names.rng, &mut names.used),
            None => name.to_string(),
        };
        if let Some(s) = self.scopes.last_mut() {
            s.push((name.to_string(), spelling.clone()));
        }
        spelling
    }
    fn bound_name(&self, name: &str) -> Option<&str> {
        self.scopes.iter().rev().flat_map(|scope| scope.iter().rev())
            .find(|(original, _)| original == name).map(|(_, spelling)| spelling.as_str())
    }
    fn cell_of(&self, name: &str) -> Option<&str> {
        self.caps.iter().find(|(n, _)| n == name).map(|(_, p)| p.as_str())
    }

    /// A name used as a value: a bound local/param stays itself, a captured
    /// name becomes a cell read, anything else is a (real) global.
    fn name_ref(&self, name: &str) -> String {
        if let Some(spelling) = self.bound_name(name) {
            spelling.to_string()
        } else if let Some(cell) = self.cell_of(name) {
            format!("{cell}[1]")
        } else if self.names.is_some() {
            // Only true free globals use the environment. Locals and captured
            // cells retain their lexical binding even when called like pcall.
            format!("getfenv()[{}]",lua_string(name.as_bytes()))
        } else {
            name.to_string()
        }
    }

    fn string(&mut self, bytes: &[u8]) -> String {
        if let (Some(names), Ok(text)) = (&mut self.names, std::str::from_utf8(bytes)) {
            crate::emit::styled_lua_string(text, &mut names.rng)
        } else {
            lua_string(bytes)
        }
    }

    // ---- functions / blocks -----------------------------------------------

    fn func_text(&mut self, func: &Func) -> Result<String, String> {
        self.push();
        let mut params: Vec<String> = func.params.iter().map(|p| self.bind(p)).collect();
        if func.is_vararg {
            params.push("...".to_string());
        }
        let body = self.block(&func.body)?;
        self.pop();
        let attr=match (func.native_hint,func.noinline) {(true,true)=>"@[native,noinline] ",(true,false)=>"@native ",(false,true)=>"@noinline ",_=>""};
        Ok(format!("{attr}function({}) {}end", params.join(", "), body))
    }

    /// A block in its own lexical scope. Appends `;` ONLY when the following
    /// statement starts with `(` (the sole Luau statement-boundary ambiguity).
    fn block(&mut self, block: &Block) -> Result<String, String> {
        self.push();
        let mut parts: Vec<String> = Vec::new();
        for stat in block {
            if matches!(stat, Stat::Line(_)) {
                continue;
            }
            parts.push(self.stat(stat)?);
        }
        self.pop();
        let mut s = String::new();
        for (i, part) in parts.iter().enumerate() {
            if i > 0 {
                if part.starts_with('(') {
                    s.push(';');
                } else {
                    s.push(' ');
                }
            }
            s.push_str(part);
        }
        if !s.is_empty() {
            s.push(' ');
        }
        Ok(s)
    }

    // ---- statements -------------------------------------------------------

    fn stat(&mut self, stat: &Stat) -> Result<String, String> {
        Ok(match stat {
            Stat::Line(_) => String::new(),
            Stat::Local(names, exprs) => {
                let rhs = self.expr_list(exprs)?;
                let names: Vec<String> = names.iter().map(|n| self.bind(n)).collect();
                if exprs.is_empty() {
                    format!("local {}", names.join(", "))
                } else {
                    format!("local {} = {}", names.join(", "), rhs)
                }
            }
            Stat::LocalFunction(name, func) => {
                let name = self.bind(name);
                let f = self.func_body_after_name(func)?;
                let attr=match (func.native_hint,func.noinline) {(true,true)=>"@[native,noinline] ",(true,false)=>"@native ",(false,true)=>"@noinline ",_=>""};
                format!("{attr}local function {name}{f}")
            }
            Stat::FunctionDecl { path, method, func } => {
                // Desugar to assignment so a captured base (`cell[1].x`) is
                // valid Luau (the `function a.b()` sugar forbids indexing).
                let mut target = self.name_ref(&path[0]);
                for seg in &path[1..] {
                    target.push('.');
                    target.push_str(seg);
                }
                if let Some(m) = method {
                    target.push('.');
                    target.push_str(m);
                }
                // The parser already includes the implicit method receiver
                // in func.params; assignment syntax must not add it twice.
                let text = self.func_text(func)?;
                format!("{target} = {text}")
            }
            Stat::Assign(targets, values) => {
                let lhs = targets.iter().map(|t| self.target(t)).collect::<Result<Vec<_>, _>>()?;
                let rhs = self.expr_list(values)?;
                format!("{} = {}", lhs.join(", "), rhs)
            }
            Stat::CompoundAssign { target, op, value } => {
                format!("{} {}= {}", self.target(target)?, op, self.expr_top(value)?)
            }
            Stat::Call(e) => self.expr(e)?,
            Stat::Do(body) => format!("do {}end", self.block(body)?),
            Stat::While { cond, body } => {
                format!("while {} do {}end", self.expr_top(cond)?, self.block(body)?)
            }
            Stat::Repeat { body, cond } => {
                // repeat's condition can see the body's locals, so keep the
                // body scope open while printing the condition.
                self.push();
                let mut parts = Vec::new();
                for s in body {
                    if matches!(s, Stat::Line(_)) {
                        continue;
                    }
                    parts.push(self.stat(s)?);
                }
                let c = self.expr_top(cond)?;
                self.pop();
                let mut b = String::new();
                for (i, part) in parts.iter().enumerate() {
                    if i > 0 {
                        if part.starts_with('(') {
                            b.push(';');
                        } else {
                            b.push(' ');
                        }
                    }
                    b.push_str(part);
                }
                if !b.is_empty() {
                    b.push(' ');
                }
                format!("repeat {b}until {c}")
            }
            Stat::If { arms, else_body } => {
                let mut s = String::new();
                for (i, (cond, body)) in arms.iter().enumerate() {
                    let kw = if i == 0 { "if" } else { "elseif" };
                    s.push_str(&format!("{kw} {} then {}", self.expr_top(cond)?, self.block(body)?));
                }
                if let Some(body) = else_body {
                    s.push_str(&format!("else {}", self.block(body)?));
                }
                s.push_str("end");
                s
            }
            Stat::NumericFor { var, start, end, step, body } => {
                let start = self.expr_top(start)?;
                let end = self.expr_top(end)?;
                let step = match step {
                    Some(e) => format!(", {}", self.expr_top(e)?),
                    None => String::new(),
                };
                self.push();
                let var = self.bind(var);
                let body = self.block(body)?;
                self.pop();
                format!("for {var} = {start}, {end}{step} do {body}end")
            }
            Stat::GenericFor { vars, exprs, body } => {
                let exprs = self.expr_list(exprs)?;
                self.push();
                let vars: Vec<String> = vars.iter().map(|v| self.bind(v)).collect();
                let body = self.block(body)?;
                self.pop();
                format!("for {} in {exprs} do {body}end", vars.join(", "))
            }
            Stat::Return(exprs) => {
                if exprs.is_empty() {
                    "return".to_string()
                } else {
                    format!("return {}", self.expr_list(exprs)?)
                }
            }
            Stat::Break => "break".to_string(),
            Stat::Continue => "continue".to_string(),
        })
    }

    /// `(params) <body> end` after a `local function name` / `function name`.
    fn func_body_after_name(&mut self, func: &Func) -> Result<String, String> {
        self.push();
        let mut params: Vec<String> = func.params.iter().map(|p| self.bind(p)).collect();
        if func.is_vararg {
            params.push("...".to_string());
        }
        let body = self.block(&func.body)?;
        self.pop();
        Ok(format!("({}) {}end", params.join(", "), body))
    }

    // ---- expressions ------------------------------------------------------

    /// Print `e` in a standalone/delimited position (RHS, condition, call arg, index, table field)
    /// where outer parens emitted around `Binop`/`Unop` are redundant. Never strips `Expr::Paren`
    /// so multi-return truncation `(f())` is preserved.
    fn expr_top(&mut self, e: &Expr) -> Result<String, String> {
        let s = self.expr(e)?;
        if matches!(e, Expr::Binop(..) | Expr::Unop(..)) && s.starts_with('(') && s.ends_with(')') {
            Ok(s[1..s.len() - 1].to_string())
        } else {
            Ok(s)
        }
    }

    fn expr_list(&mut self, exprs: &[Expr]) -> Result<String, String> {
        let parts = exprs.iter().map(|e| self.expr_top(e)).collect::<Result<Vec<_>, _>>()?;
        Ok(parts.join(", "))
    }

    /// Print a target of an assignment / compound assignment.
    fn target(&mut self, e: &Expr) -> Result<String, String> {
        Ok(match e {
            Expr::Name(n) => self.name_ref(n),
            Expr::Field(o, f) => format!("{}.{}", self.prefix(o)?, f),
            Expr::Index(o, k) => format!("{}[{}]", self.prefix(o)?, self.expr_top(k)?),
            other => return Err(format!("invalid assignment target in raw pack: {other:?}")),
        })
    }

    /// Print `e` where a prefix expression is required (call / index base),
    /// parenthesizing anything that is not already a prefix expression.
    fn prefix(&mut self, e: &Expr) -> Result<String, String> {
        let is_prefix = matches!(
            e,
            Expr::Name(_) | Expr::Index(..) | Expr::Field(..) | Expr::Method(..) | Expr::Paren(_)
        ) || matches!(e, Expr::Call(..) if macros::as_macro_call(e).is_none());
        if is_prefix {
            self.expr(e)
        } else {
            Ok(format!("({})", self.expr(e)?))
        }
    }

    fn expr(&mut self, e: &Expr) -> Result<String, String> {
        if self.expand_macros {
            if let Some((name, args)) = macros::as_macro_call(e) {
                return self.macro_expr(name, args);
            }
        }
        Ok(match e {
            Expr::Nil => "nil".to_string(),
            Expr::Bool(b) => b.to_string(),
            Expr::Num(n) => lua_number(*n),
            Expr::Str(s) => self.string(s),
            Expr::Vararg => "...".to_string(),
            Expr::Name(n) => self.name_ref(n),
            Expr::Index(o, k) => format!("{}[{}]", self.prefix(o)?, self.expr_top(k)?),
            Expr::Field(o, f) => format!("{}.{}", self.prefix(o)?, f),
            Expr::Call(callee, args) => {
                format!("{}({})", self.prefix(callee)?, self.expr_list(args)?)
            }
            Expr::Method(obj, name, args) => {
                format!("{}:{}({})", self.prefix(obj)?, name, self.expr_list(args)?)
            }
            Expr::Table(items) => {
                let mut parts = Vec::new();
                for item in items {
                    parts.push(match item {
                        TableItem::Positional(v) => self.expr_top(v)?,
                        TableItem::Named(k, v) => format!("{k} = {}", self.expr_top(v)?),
                        TableItem::Keyed(k, v) => {
                            format!("[{}] = {}", self.expr_top(k)?, self.expr_top(v)?)
                        }
                    });
                }
                format!("{{{}}}", parts.join(", "))
            }
            Expr::Function(func) => self.func_text(func)?,
            Expr::Unop(op, a) => {
                let sep = if op == "not" { " " } else { "" };
                format!("({op}{sep}{})", self.expr(a)?)
            }
            Expr::Binop(op, a, b) => {
                let precedence=|op:&str|match op {"or"=>1,"and"=>3,"<"|">"|"<="|">="|"~="|"=="=>5,".."=>8,"+"|"-"=>9,"*"|"/"|"//"|"%"=>11,"^"=>15,_=>0};
                let mut child=|e:&Expr,left:bool|->Result<String,String> {
                    let text=self.expr(e)?;
                    if let Expr::Binop(child,_,_)=e {
                        let p=precedence(child);let parent=precedence(op);
                        // Only remove redundant grouping. Keep right-hand
                        // floating-point grouping and exponent/concat order.
                        if p>parent || (p==parent && left && op!="^" && op!="..") {
                            return Ok(text[1..text.len()-1].to_string());
                        }
                    } else if matches!(e, Expr::Unop(..)) && op != "^" && text.starts_with('(') && text.ends_with(')') {
                        return Ok(text[1..text.len()-1].to_string());
                    }
                    Ok(text)
                };
                format!("({} {op} {})", child(a,true)?, child(b,false)?)
            }
            Expr::IfElse { cond, then_, else_ } => format!(
                "(if {} then {} else {})",
                self.expr_top(cond)?,
                self.expr_top(then_)?,
                self.expr_top(else_)?
            ),
            Expr::IfLet{name,value,then_,else_}=>{
                let initial=self.expr_top(value)?;
                self.push();let name=self.bind(name);let yes=self.expr_top(then_)?;self.pop();
                let no=self.expr_top(else_)?;
                format!("(if local {name}={initial} then {yes} else {no})")
            },
            Expr::Paren(inner) => format!("({})", self.expr(inner)?),
        })
    }

    /// Expand a macro used *inside* a raw pack to its visible Luau form.
    fn macro_expr(&mut self, name: &str, args: &[Expr]) -> Result<String, String> {
        match macros::recognize(name, args)? {
            // Plaintext for now; phase 5 adds an inline decoder that keeps the
            // bytes out of the exposed source.
            Macro::EncStr(bytes) => Ok(self.string(&bytes)),
            Macro::EncNum(n) => Ok(lua_number(n)),
            Macro::Crash => self.expr(&macros::crash_call()?),
            Macro::Passthrough(func) => self.func_text(&func),
            Macro::EncFunc { func, key, runtime_key } => Ok(format!(
                "(({} == {}) and {} or nil)",
                self.expr(&runtime_key)?,
                self.string(&key),
                self.func_text(&func)?
            )),
            Macro::NoVirtualize(_) => {
                Err("nested LF_NO_VIRTUALIZE inside a raw pack is not supported".into())
            }
            Macro::NoVmVirtualize(_) => {
                Err("LF_NOVM_VIRTUALIZE inside LF_NO_VIRTUALIZE is not supported".into())
            }
            Macro::ProtectVirtualize(_) => {
                Err("LF_PROTECT_VIRTUALIZE inside LF_NO_VIRTUALIZE is not supported".into())
            }
        }
    }
}

// ---- identifier collection (for collision-free cell parameter names) ------

fn collect_idents_func(func: &Func, out: &mut HashSet<String>) {
    for p in &func.params {
        out.insert(p.clone());
    }
    collect_idents_block(&func.body, out);
}

pub(crate) fn collect_idents_block(block: &Block, out: &mut HashSet<String>) {
    for stat in block {
        collect_idents_stat(stat, out);
    }
}

fn collect_idents_stat(stat: &Stat, out: &mut HashSet<String>) {
    match stat {
        Stat::Local(names, exprs) => {
            for n in names {
                out.insert(n.clone());
            }
            exprs.iter().for_each(|e| collect_idents_expr(e, out));
        }
        Stat::LocalFunction(name, func) => {
            out.insert(name.clone());
            collect_idents_func(func, out);
        }
        Stat::FunctionDecl { path, func, .. } => {
            for p in path {
                out.insert(p.clone());
            }
            collect_idents_func(func, out);
        }
        Stat::Assign(targets, values) => {
            targets.iter().for_each(|e| collect_idents_expr(e, out));
            values.iter().for_each(|e| collect_idents_expr(e, out));
        }
        Stat::CompoundAssign { target, value, .. } => {
            collect_idents_expr(target, out);
            collect_idents_expr(value, out);
        }
        Stat::Call(e) => collect_idents_expr(e, out),
        Stat::Do(b) => collect_idents_block(b, out),
        Stat::While { cond, body } => {
            collect_idents_expr(cond, out);
            collect_idents_block(body, out);
        }
        Stat::Repeat { body, cond } => {
            collect_idents_block(body, out);
            collect_idents_expr(cond, out);
        }
        Stat::If { arms, else_body } => {
            for (c, b) in arms {
                collect_idents_expr(c, out);
                collect_idents_block(b, out);
            }
            if let Some(b) = else_body {
                collect_idents_block(b, out);
            }
        }
        Stat::NumericFor { var, start, end, step, body } => {
            out.insert(var.clone());
            collect_idents_expr(start, out);
            collect_idents_expr(end, out);
            if let Some(s) = step {
                collect_idents_expr(s, out);
            }
            collect_idents_block(body, out);
        }
        Stat::GenericFor { vars, exprs, body } => {
            for v in vars {
                out.insert(v.clone());
            }
            exprs.iter().for_each(|e| collect_idents_expr(e, out));
            collect_idents_block(body, out);
        }
        Stat::Return(exprs) => exprs.iter().for_each(|e| collect_idents_expr(e, out)),
        Stat::Line(_) | Stat::Break | Stat::Continue => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser;

    /// Parse `local f = <func>`, pull the function literal back out, and build a
    /// raw pack for it with the given captured names.
    fn pack(func_src: &str, captures: &[&str]) -> RawPack {
        let block = parser::parse(&format!("local f = {func_src}")).unwrap();
        let Stat::Local(_, exprs) = &block[0] else { panic!("expected local") };
        let Expr::Function(func) = &exprs[0] else { panic!("expected function") };
        let caps: Vec<String> = captures.iter().map(|s| s.to_string()).collect();
        raw_pack(func, &caps).unwrap()
    }

    #[test]
    fn captures_become_cell_access() {
        let rp = pack("function(n) count = count + n; return count end", &["count"]);
        assert_eq!(rp.params, vec!["_U0".to_string()]);
        assert!(rp.func_src.contains("_U0[1] = _U0[1] + n"));
        assert!(rp.func_src.contains("return _U0[1]"));
        // `n` is a parameter, so it stays a plain identifier.
        assert!(!rp.func_src.contains("_U0[1] = _U0[1] + _U"));
    }

    #[test]
    fn inner_binding_shadows_capture() {
        // A local named like the capture must not be rewritten to the cell.
        let rp = pack("function() local count = 99; return count end", &["count"]);
        assert!(rp.func_src.contains("local count = 99"));
        assert!(rp.func_src.contains("return count"));
        assert!(!rp.func_src.contains("_U0[1]"));
    }

    #[test]
    fn param_name_avoids_collision() {
        // The function already uses `_U0`, so the cell param must pick another.
        let rp = pack("function() return _U0 + x end", &["x"]);
        assert_ne!(rp.params[0], "_U0");
    }

    #[test]
    fn pack_wraps_and_reparses_as_luau() {
        let rp = pack(
            "function(a) count = count + a; return function() return count end end",
            &["count"],
        );
        let wrapped = format!(
            "local p = function({}) return {} end",
            rp.params.join(", "),
            rp.func_src
        );
        parser::parse(&wrapped).unwrap_or_else(|e| panic!("raw pack did not parse: {e}\n{wrapped}"));
        // Fresh names must follow lexical bindings, including a closure that
        // captures an earlier declaration later shadowed in the same block.
        let rp = pack(
            "function(amount) local total=amount;local function read() return total end;local total=99;repeat local done=true until done;local object={total=7};function object:add(extra) return self.total+extra end;return read()+object:add(total)+count+outside+#'hello world' end",
            &["count"],
        );
        for seed in 2..=40 {
            let styled = styled_pack(&rp, seed);
            assert_ne!(styled, rp.func_src);
            assert!(!styled.contains("amount"));
            assert!(styled.contains(".total"));
            assert!(styled.contains("outside"));
            let original = format!("outside=5;local f=(function({}) return {} end)({{3}});print(f(2))", rp.params.join(","), rp.func_src);
            let candidate = format!("outside=5;local f=({styled})({{3}});print(f(2))");
            let run = |source: &str| {
                let block = parser::parse(source).unwrap();
                crate::vm_ref::run(&crate::lower::lower(&block).unwrap()).unwrap()
            };
            assert_eq!(run(&candidate), run(&original), "raw pack seed {seed}");
        }
    }
}

fn collect_idents_expr(e: &Expr, out: &mut HashSet<String>) {
    match e {
        Expr::Name(n) => {
            out.insert(n.clone());
        }
        Expr::Nil | Expr::Bool(_) | Expr::Num(_) | Expr::Str(_) | Expr::Vararg => {}
        Expr::Index(a, b) => {
            collect_idents_expr(a, out);
            collect_idents_expr(b, out);
        }
        Expr::Field(a, _) => collect_idents_expr(a, out),
        Expr::Call(f, args) => {
            collect_idents_expr(f, out);
            args.iter().for_each(|e| collect_idents_expr(e, out));
        }
        Expr::Method(obj, _, args) => {
            collect_idents_expr(obj, out);
            args.iter().for_each(|e| collect_idents_expr(e, out));
        }
        Expr::Table(items) => {
            for item in items {
                match item {
                    TableItem::Positional(v) | TableItem::Named(_, v) => collect_idents_expr(v, out),
                    TableItem::Keyed(k, v) => {
                        collect_idents_expr(k, out);
                        collect_idents_expr(v, out);
                    }
                }
            }
        }
        Expr::Function(func) => collect_idents_func(func, out),
        Expr::Unop(_, a) => collect_idents_expr(a, out),
        Expr::Binop(_, a, b) => {
            collect_idents_expr(a, out);
            collect_idents_expr(b, out);
        }
        Expr::IfLet{name,value,then_,else_}=>{
            out.insert(name.clone());for e in [value,then_,else_]{collect_idents_expr(e,out);}
        },
        Expr::IfElse { cond, then_, else_ } => {
            collect_idents_expr(cond, out);
            collect_idents_expr(then_, out);
            collect_idents_expr(else_, out);
        }
        Expr::Paren(inner) => collect_idents_expr(inner, out),
    }
}
