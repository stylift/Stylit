//! `LF_*` macro recognition and validation.
//!
//! The parser emits ordinary `Expr::Call(Name("LF_..."), args)` for macro
//! calls (and already folds the two *value* macros `LF_LINE` / `LF_OBFUSCATED`
//! at parse time, since those need the source line / a parse-time constant).
//! Everything else is recognized here and lowered by `lower.rs`, so this module
//! owns the macro table, argument validation, and the one whole-program check
//! (`precheck`) that `LF_ENCFUNC` keys are unique.
//!
//! Semantics (phase 4, pre-heavy-crypto):
//! - `LF_ENCSTR` / `LF_ENCNUM` produce a value equal to the literal; the
//!   emitter gives them a distinct, stronger constant recipe than a plain
//!   literal. The real XTEA/base-N layer lands in phase 5.
//! - `LF_ENCFUNC(f, key, rk)` behaves as "return `f` when the runtime key
//!   matches, else `nil`" — modeled as `(rk == key) and f or nil`.
//! - `LF_JIT` / `LF_JIT_MAX` / `LF_NO_UPVALUES` are compatibility
//!   passthroughs that just return the function literal.
//! - `LF_NO_VIRTUALIZE` returns the function; the raw-pack emitter (a visible
//!   Luau function outside the VM payload) lands in phase 4b.
//! - `LF_NOVM_VIRTUALIZE` emits an obfuscated native body and protected VM
//!   constant readers; the body itself is omitted from serialized instructions.

use crate::ast::{Block, Expr, Func, Stat, TableItem};
use std::collections::HashMap;

/// The previous payload-loader spelling remains an LF-only alias.
pub(crate) fn canonical_name(name:&str)->Option<&'static str> {
    (name=="LF_PPAYLOAD").then_some("LF_PAYLOAD_LOADER")
}
pub(crate) fn is_macro_name(name:&str)->bool {name.starts_with("LF_")}

#[derive(Default)]
pub struct BuildHooks {
    pub checks: Vec<Func>,
    pub receiver: Option<Func>,
}

/// Use the same embedded response as VM1; do not substitute a catchable error.
pub(crate) fn crash_call()->Result<Expr,String> {
    let body=crate::parser::parse(crate::antitamper::fallback_source())?;
    let function=Func{debug_name:None,noinline:false,native_hint:false,params:Vec::new(),is_vararg:false,body};
    Ok(Expr::Call(Box::new(Expr::Function(function)),Vec::new()))
}

/// Build declarations execute before the application, so application locals
/// cannot be captured. Ordinary global reads remain available to the callback.
pub fn extract_build_hooks(body:&mut Block)->Result<BuildHooks,String> {
    let mut hooks=BuildHooks::default();
    let mut locals=std::collections::HashSet::new();
    let mut kept=Vec::new();
    for statement in std::mem::take(body) {
        if let Stat::Call(e)=&statement {
            if let Some((name,args))=as_macro_call(e) {
                if matches!(name,"LF_RUNTIME_CHECK"|"LF_PAYLOAD_LOADER") {
                    let f=one_function(name,args)?;
                    if !f.params.is_empty() || f.is_vararg {return Err(format!("{name} requires a zero-argument function"));}
                    let source=crate::pretty::source_expr(&Expr::Function(f.clone()))?;
                    let (reads,writes)=crate::parser::free_globals(&format!("return {source}"))?;
                    if let Some(n)=reads.union(&writes).find(|n|locals.contains(*n)) {
                        return Err(format!("{name} cannot capture application local {n}; it runs before the application"));
                    }
                    if name=="LF_RUNTIME_CHECK" {hooks.checks.push(f);} else {
                        if hooks.receiver.is_some() {return Err("only one LF_PAYLOAD_LOADER declaration is allowed".into());}
                        hooks.receiver=Some(f);
                    }
                    continue;
                }
            }
        }
        match &statement {
            Stat::Local(names,_)=>locals.extend(names.iter().cloned()),
            Stat::LocalFunction(name,_)=>{locals.insert(name.clone());},
            _=>{},
        }
        kept.push(statement);
    }
    let mut misplaced=None;
    crate::compact::block(&mut kept,&mut |e|if let Some((name,_))=as_macro_call(e) {
        if matches!(name,"LF_RUNTIME_CHECK"|"LF_PAYLOAD_LOADER") {misplaced=Some(name.to_string());}
    });
    if let Some(name)=misplaced {return Err(format!("{name} must be a standalone top-level declaration"));}
    for f in hooks.checks.iter_mut().chain(hooks.receiver.iter_mut()) {
        crate::compact::block(&mut f.body,&mut |e|if let Some((name,_))=as_macro_call(e) {
            if matches!(name,"LF_RUNTIME_CHECK"|"LF_PAYLOAD_LOADER") {misplaced=Some(name.to_string());}
        });
    }
    if let Some(name)=misplaced {return Err(format!("{name} cannot be nested in a build callback"));}
    *body=kept;Ok(hooks)
}

/// Explicit encryption inside native code still calls a virtualized constant
/// thunk. It must never become a plaintext native literal during pretty-printing.
pub fn protect_native_literals(body:&mut Block)->Result<(),String> {
    let mut used=std::collections::HashSet::new();
    crate::pretty::collect_idents_block(body,&mut used);
    let mut failure=None;
    crate::compact::block(body,&mut |e| {
        let Some((name,args))=as_macro_call(e) else {return};
        if name!="LF_NO_VIRTUALIZE" {return;}
        let Ok(mut f)=one_function(name,args) else {return};
        let mut thunks=Vec::new();
        crate::compact::block(&mut f.body,&mut |value| {
            let Some((name,args))=as_macro_call(value) else {return};
            if !matches!(name,"LF_ENCSTR"|"LF_STRENC"|"LF_ENCNUM"|"LF_NUMENC") {return;}
            if let Err(error)=recognize(name,args) {failure=Some(error);return;}
            let n=loop {let n=format!("__ProtectedLiteral{}",used.len());if used.insert(n.clone()) {break n;}};
            let original=value.clone();
            thunks.push(Stat::LocalFunction(n.clone(),Func{debug_name:None,noinline:false,native_hint:false,params:vec![],is_vararg:false,body:vec![Stat::Return(vec![original])]}));
            *value=Expr::Call(Box::new(Expr::Name(n)),vec![]);
        });
        if thunks.is_empty() {return;}
        thunks.push(Stat::Return(vec![Expr::Call(Box::new(Expr::Name("LF_NO_VIRTUALIZE".into())),vec![Expr::Function(f)])]));
        *e=Expr::Call(Box::new(Expr::Paren(Box::new(Expr::Function(Func{debug_name:None,noinline:false,native_hint:false,params:vec![],is_vararg:false,body:thunks})))),vec![]);
    });
    if let Some(error)=failure {return Err(error);}Ok(())
}

/// A recognized, validated macro call.
pub enum Macro {
    /// `LF_ENCSTR` / `LF_STRENC` — string literal, strongly encoded.
    EncStr(Vec<u8>),
    /// `LF_ENCNUM` / `LF_NUMENC` — numeric literal, encoded.
    EncNum(f64),
    /// `LF_ENCFUNC` / `LF_FUNCENC` — (function, 64-hex key bytes, runtime key).
    EncFunc { func: Func, key: Vec<u8>, runtime_key: Expr },
    /// `LF_CRASH` — execute the embedded anti-tamper fallback response.
    Crash,
    /// `LF_JIT` / `LF_JIT_MAX` / `LF_NO_UPVALUES` — compatibility passthrough.
    Passthrough(Func),
    /// `LF_NO_VIRTUALIZE` — raw-function pack.
    NoVirtualize(Func),
    /// Native source body with protected bytecode constant readers.
    NoVmVirtualize(Func),
    /// `LF_PROTECT_VIRTUALIZE` — maximum-obfuscation layered VM function
    /// (ignores performance; adds bait/decoy, full shuffle, AES-128 constants, Layer-2 routing).
    ProtectVirtualize(Func),
}

/// If `e` is a call of an `LF_`-prefixed name, return `(name, args)`.
pub fn as_macro_call(e: &Expr) -> Option<(&str, &[Expr])> {
    if let Expr::Call(callee, args) = e {
        if let Expr::Name(name) = &**callee {
            if is_macro_name(name) {
                return Some((canonical_name(name).unwrap_or(name.as_str()), args));
            }
        }
    }
    None
}

/// Explicit source-protection override. Call only on the user's AST, before
/// prepending the separately configured anti-tamper source. Function bodies,
/// literals, field names and ordinary bindings are not textually rewritten.
pub fn virtualize_user_exemptions(body: &mut Block) -> usize {
    fn expr(e: &mut Expr, count: &mut usize) {
        match e {
            Expr::Call(callee,args)=>{
                if let Expr::Name(name)=&mut **callee {
                    if name=="LF_NO_VIRTUALIZE" { *name="LF_JIT".into();*count+=1; }
                    else if name=="LF_NOVM_VIRTUALIZE" { *name="LF_PROTECT_VIRTUALIZE".into();*count+=1; }
                }
                expr(callee,count);for a in args {expr(a,count);}
            }
            Expr::Method(object,_,args)=>{expr(object,count);for a in args {expr(a,count);}}
            Expr::Index(a,b)|Expr::Binop(_,a,b)=>{expr(a,count);expr(b,count);}
            Expr::Field(a,_)|Expr::Unop(_,a)|Expr::Paren(a)=>expr(a,count),
            Expr::Function(f)=>block(&mut f.body,count),
            Expr::IfElse{cond,then_,else_}|Expr::IfLet{value:cond,then_,else_,..}=>{expr(cond,count);expr(then_,count);expr(else_,count);}
            Expr::Table(items)=>for item in items {
                match item {
                    TableItem::Positional(v)|TableItem::Named(_,v)=>expr(v,count),
                    TableItem::Keyed(k,v)=>{expr(k,count);expr(v,count);}
                }
            },
            Expr::Nil|Expr::Bool(_)|Expr::Num(_)|Expr::Str(_)|Expr::Vararg|Expr::Name(_)=>{},
        }
    }
    fn block(body: &mut Block, count: &mut usize) {
        for s in body {
            match s {
                Stat::Local(_,values)|Stat::Return(values)=>for v in values {expr(v,count);},
                Stat::LocalFunction(_,f)|Stat::FunctionDecl{func:f,..}=>block(&mut f.body,count),
                Stat::Assign(targets,values)=>for e in targets.iter_mut().chain(values) {expr(e,count);},
                Stat::CompoundAssign{target,value,..}=>{expr(target,count);expr(value,count);}
                Stat::Call(e)=>expr(e,count),
                Stat::Do(b)=>block(b,count),
                Stat::While{cond,body}|Stat::Repeat{body,cond}=>{expr(cond,count);block(body,count);}
                Stat::If{arms,else_body}=>{
                    for (cond,b) in arms {expr(cond,count);block(b,count);}
                    if let Some(b)=else_body {block(b,count);}
                }
                Stat::NumericFor{start,end,step,body,..}=>{
                    expr(start,count);expr(end,count);if let Some(s)=step {expr(s,count);}block(body,count);
                }
                Stat::GenericFor{exprs,body,..}=>{for e in exprs {expr(e,count);}block(body,count);}
                Stat::Line(_)|Stat::Break|Stat::Continue=>{},
            }
        }
    }
    let mut count=0;block(body,&mut count);count
}

/// Recognize and validate one macro call. `name` must be `LF_`-prefixed.
pub fn recognize(name: &str, args: &[Expr]) -> Result<Macro, String> {
    match name {
        "LF_ENCSTR" | "LF_STRENC" => {
            let [arg] = args else {
                return Err(format!("{name} takes exactly one argument"));
            };
            match string_literal(arg) {
                Some(bytes) => Ok(Macro::EncStr(bytes)),
                None => Err(format!("{name} requires a string literal")),
            }
        }
        "LF_ENCNUM" | "LF_NUMENC" => {
            let [arg] = args else {
                return Err(format!("{name} takes exactly one argument"));
            };
            match number_literal(arg) {
                Some(n) => Ok(Macro::EncNum(n)),
                None => Err(format!("{name} requires a numeric literal")),
            }
        }
        "LF_ENCFUNC" | "LF_FUNCENC" => {
            let [f, k, rk] = args else {
                return Err(format!(
                    "{name} takes (function, 64-hex key, runtime key)"
                ));
            };
            let Expr::Function(func) = f else {
                return Err(format!("{name} requires a function literal as its first argument"));
            };
            let key = string_literal(k)
                .ok_or_else(|| format!("{name} requires a string-literal key"))?;
            if !is_hex64(&key) {
                return Err(format!(
                    "{name} encryption key must contain exactly 64 hex characters"
                ));
            }
            Ok(Macro::EncFunc { func: func.clone(), key, runtime_key: rk.clone() })
        }
        "LF_CRASH" => {
            if !args.is_empty() {
                return Err("LF_CRASH takes no arguments".into());
            }
            Ok(Macro::Crash)
        }
        "LF_JIT" | "LF_JIT_MAX" | "LF_NO_UPVALUES" => {
            Ok(Macro::Passthrough(one_function(name, args)?))
        }
        "LF_NO_VIRTUALIZE" => Ok(Macro::NoVirtualize(one_function(name, args)?)),
        "LF_NOVM_VIRTUALIZE" => Ok(Macro::NoVmVirtualize(one_function(name, args)?)),
        "LF_PROTECT_VIRTUALIZE" => Ok(Macro::ProtectVirtualize(one_function(name, args)?)),
        _ => Err(format!("unknown macro {name}")),
    }
}

fn one_function(name: &str, args: &[Expr]) -> Result<Func, String> {
    let [arg] = args else {
        return Err(format!("{name} takes exactly one function argument"));
    };
    match arg {
        Expr::Function(func) => Ok(func.clone()),
        _ => Err(format!("{name} requires a function literal")),
    }
}

/// A string literal (`"x"`, `[[x]]`), possibly parenthesized.
fn string_literal(e: &Expr) -> Option<Vec<u8>> {
    match e {
        Expr::Str(bytes) => Some(bytes.clone()),
        Expr::Paren(inner) => string_literal(inner),
        _ => None,
    }
}

/// A numeric literal, allowing a leading unary minus and parentheses
/// (`42`, `-2`, `1e100`, `(3.5)`).
fn number_literal(e: &Expr) -> Option<f64> {
    match e {
        Expr::Num(n) => Some(*n),
        Expr::Unop(op, inner) if op == "-" => number_literal(inner).map(|n| -n),
        Expr::Paren(inner) => number_literal(inner),
        _ => None,
    }
}

fn is_hex64(bytes: &[u8]) -> bool {
    bytes.len() == 64 && bytes.iter().all(|b| b.is_ascii_hexdigit())
}

/// Whole-program check: every `LF_ENCFUNC` key literal must be a unique 64-hex
/// string that appears nowhere else as a string literal. Mirrors v3, where a
/// key colliding with any other string literal is rejected.
pub fn precheck(block: &Block) -> Result<(), String> {
    let mut counts: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut keys: Vec<Vec<u8>> = Vec::new();
    let mut w = Walk { counts: &mut counts, keys: &mut keys };
    w.block(block);
    for key in &keys {
        if counts.get(key).copied().unwrap_or(0) != 1 {
            return Err(format!(
                "LF_ENCFUNC key must be unique: {} is used more than once",
                String::from_utf8_lossy(key)
            ));
        }
    }
    Ok(())
}

/// AST walker that tallies string literals and collects `LF_ENCFUNC` keys.
struct Walk<'a> {
    counts: &'a mut HashMap<Vec<u8>, usize>,
    keys: &'a mut Vec<Vec<u8>>,
}

impl Walk<'_> {
    fn block(&mut self, block: &Block) {
        for stat in block {
            self.stat(stat);
        }
    }

    fn stat(&mut self, stat: &Stat) {
        match stat {
            Stat::Local(_, exprs) | Stat::Return(exprs) => self.exprs(exprs),
            Stat::LocalFunction(_, func) => self.func(func),
            Stat::FunctionDecl { func, .. } => self.func(func),
            Stat::Assign(targets, values) => {
                self.exprs(targets);
                self.exprs(values);
            }
            Stat::CompoundAssign { target, value, .. } => {
                self.expr(target);
                self.expr(value);
            }
            Stat::Call(e) => self.expr(e),
            Stat::Do(body) => self.block(body),
            Stat::While { cond, body } => {
                self.expr(cond);
                self.block(body);
            }
            Stat::Repeat { body, cond } => {
                self.block(body);
                self.expr(cond);
            }
            Stat::If { arms, else_body } => {
                for (cond, body) in arms {
                    self.expr(cond);
                    self.block(body);
                }
                if let Some(body) = else_body {
                    self.block(body);
                }
            }
            Stat::NumericFor { start, end, step, body, .. } => {
                self.expr(start);
                self.expr(end);
                if let Some(s) = step {
                    self.expr(s);
                }
                self.block(body);
            }
            Stat::GenericFor { exprs, body, .. } => {
                self.exprs(exprs);
                self.block(body);
            }
            Stat::Line(_) | Stat::Break | Stat::Continue => {}
        }
    }

    fn exprs(&mut self, exprs: &[Expr]) {
        for e in exprs {
            self.expr(e);
        }
    }

    fn func(&mut self, func: &Func) {
        self.block(&func.body);
    }

    fn expr(&mut self, e: &Expr) {
        // Record ENCFUNC keys before the generic descent so the key counts as
        // one string-literal occurrence (its only legal one).
        if let Some((name, args)) = as_macro_call(e) {
            if matches!(name, "LF_ENCFUNC" | "LF_FUNCENC") {
                if let [_, k, _] = args {
                    if let Some(key) = string_literal(k) {
                        self.keys.push(key);
                    }
                }
            }
        }
        match e {
            Expr::Str(bytes) => {
                *self.counts.entry(bytes.clone()).or_insert(0) += 1;
            }
            Expr::Nil
            | Expr::Bool(_)
            | Expr::Num(_)
            | Expr::Vararg
            | Expr::Name(_) => {}
            Expr::Index(a, b) => {
                self.expr(a);
                self.expr(b);
            }
            Expr::Field(a, _) => self.expr(a),
            Expr::Call(f, args) => {
                self.expr(f);
                self.exprs(args);
            }
            Expr::Method(obj, _, args) => {
                self.expr(obj);
                self.exprs(args);
            }
            Expr::Table(items) => {
                for item in items {
                    match item {
                        TableItem::Positional(v) | TableItem::Named(_, v) => self.expr(v),
                        TableItem::Keyed(k, v) => {
                            self.expr(k);
                            self.expr(v);
                        }
                    }
                }
            }
            Expr::Function(func) => self.func(func),
            Expr::Unop(_, a) => self.expr(a),
            Expr::Binop(_, a, b) => {
                self.expr(a);
                self.expr(b);
            }
            Expr::IfElse { cond, then_, else_ } | Expr::IfLet { value:cond, then_, else_, .. } => {
                self.expr(cond);
                self.expr(then_);
                self.expr(else_);
            }
            Expr::Paren(inner) => self.expr(inner),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser;

    #[test]
    fn payload_loader_names_share_validation_and_single_receiver_limit() {
        for name in ["LF_PAYLOAD_LOADER","LF_PPAYLOAD"] {
            let mut body=parser::parse(&format!("{name}(function()return FETCH()end)")).unwrap();
            assert!(super::extract_build_hooks(&mut body).unwrap().receiver.is_some());
            assert!(body.is_empty());
            let mut invalid=parser::parse(&format!("{name}(function(x)return x end)")).unwrap();
            assert!(super::extract_build_hooks(&mut invalid).err().unwrap().contains("LF_PAYLOAD_LOADER"));
        }
        let mut body=parser::parse("LF_PAYLOAD_LOADER(function()return 'a'end);LF_PPAYLOAD(function()return 'b'end)").unwrap();
        assert!(super::extract_build_hooks(&mut body).err().unwrap().contains("only one LF_PAYLOAD_LOADER"));
    }

    #[test]
    fn lf_hooks_share_validation_and_keep_protected_functions() {
        let source="local f=LF_PROTECT_VIRTUALIZE(function()return LF_ENCSTR('secret'),LF_ENCNUM(-0.0)end);return f()";
        let p=crate::lower::lower(&parser::parse(source).unwrap()).unwrap();
        assert!(p.protos.iter().any(|p|p.hardened_layer));
        let mut b=parser::parse("LF_RUNTIME_CHECK(function()return true end);LF_RUNTIME_CHECK(function()return true end);LF_PAYLOAD_LOADER(function()return FETCH() end);print(1)").unwrap();
        let hooks=super::extract_build_hooks(&mut b).unwrap();assert_eq!(hooks.checks.len(),2);assert!(hooks.receiver.is_some());assert_eq!(b.len(),1);
        assert!(parser::parse("LF_ANTI_TEMPER(function()return true end)").unwrap_err().contains("LF_RUNTIME_CHECK"));
    }

    #[test]
    fn lf_value_macros_keep_lines_and_do_not_rewrite_literal_or_field_names() {
        for prefix in ["LF_"] {
            let source=format!("print({prefix}LINE)\nprint({prefix}LINE,{prefix}OBFUSCATED);if {prefix}OBFUSCATED then print('OMITTED') end;if not {prefix}OBFUSCATED then print('OMITTED') else print('KEPT') end");
            let p=crate::lower::lower(&parser::parse(&source).unwrap()).unwrap();
            assert_eq!(crate::vm_ref::run(&p).unwrap(),["1","2\ttrue","KEPT"]);
        }
        let source="local t={LF_ENCSTR=function(x)return x end};print(LF_ENCSTR('LF_NO_VIRTUALIZE'),t.LF_ENCSTR('field'))";
        let p=crate::lower::lower(&parser::parse(source).unwrap()).unwrap();
        assert_eq!(crate::vm_ref::run(&p).unwrap(),["LF_NO_VIRTUALIZE\tfield"]);
    }

    fn recognize_src(src: &str) -> Result<(), String> {
        let block = parser::parse(src)?;
        precheck(&block)?;
        // Force recognition of every macro call in the program.
        fn walk(block: &Block) -> Result<(), String> {
            for stat in block {
                if let Stat::Local(_, exprs) | Stat::Return(exprs) = stat {
                    for e in exprs {
                        if let Some((name, args)) = as_macro_call(e) {
                            recognize(name, args)?;
                        }
                    }
                }
                if let Stat::Call(e) = stat {
                    if let Some((name, args)) = as_macro_call(e) {
                        recognize(name, args)?;
                    }
                }
            }
            Ok(())
        }
        walk(&block)
    }

    #[test]
    fn accepts_valid_macros() {
        let source="local literal='LF_NO_VIRTUALIZE';local n=1;local f=LF_NO_VIRTUALIZE(function(x,...) n+=x;return n,select('#',...),nil end);print(literal,f(2,nil));print(f(3,4,nil))";
        let mut overridden=parser::parse(source).unwrap();
        let original=crate::lower::lower(&overridden).unwrap();
        assert_eq!(virtualize_user_exemptions(&mut overridden),1);
        let compiled=crate::lower::lower(&overridden).unwrap();
        assert!(compiled.raw_packs.is_empty());
        assert_eq!(crate::vm_ref::run(&compiled).unwrap(),crate::vm_ref::run(&original).unwrap());
        let untouched=parser::parse("local s='LF_NO_VIRTUALIZE';local t={LF_NO_VIRTUALIZE=function(f) return f end};t.LF_NO_VIRTUALIZE(function() return 3 end)").unwrap();
        let mut copy=untouched.clone();
        assert_eq!(virtualize_user_exemptions(&mut copy),0);
        assert_eq!(copy,untouched,"override touched a literal, field or ordinary binding");
        let mut nested=parser::parse("local f=LF_NO_VIRTUALIZE(function() return LF_NO_VIRTUALIZE(function() return 4 end) end);print(f()())").unwrap();
        assert_eq!(virtualize_user_exemptions(&mut nested),2);
        assert_eq!(crate::vm_ref::run(&crate::lower::lower(&nested).unwrap()).unwrap(),vec!["4"]);
        crate::antitamper::prepend_runtime(&mut overridden,"local probe=LF_NO_VIRTUALIZE(function() return 1 end)").unwrap();
        assert_eq!(crate::lower::lower(&overridden).unwrap().raw_packs.len(),1,"user override changed the separately prepended anti-tamper path");
        let key = "6c7572617068203e20616c6c212023316c7572617068203e20616c6c21202331";
        assert!(recognize_src(&format!("local a=LF_ENCNUM(-2)")).is_ok());
        assert!(recognize_src("local a=LF_ENCNUM(1e100)").is_ok());
        assert!(recognize_src(r#"local a=LF_ENCSTR("hi")"#).is_ok());
        assert!(recognize_src("LF_CRASH()").is_ok());
        assert!(recognize_src("local f=LF_JIT(function() return 1 end)").is_ok());
        assert!(recognize_src("local f=LF_NO_VIRTUALIZE(function() return 1 end)").is_ok());
        assert!(
            recognize_src(&format!(
                "local f=LF_ENCFUNC(function() return 1 end,\"{key}\",key)"
            ))
            .is_ok()
        );
    }

    #[test]
    fn rejects_bad_macros() {
        let key = "6c7572617068203e20616c6c212023316c7572617068203e20616c6c21202331";
        // literal requirements
        assert!(recognize_src("local x=1 local a=LF_ENCSTR(x)").is_err());
        assert!(recognize_src("local x=1 local a=LF_ENCNUM(x)").is_err());
        // short key
        assert!(recognize_src(r#"local f=LF_ENCFUNC(function() end,"short",k)"#).is_err());
        // key collides with another string literal
        assert!(
            recognize_src(&format!(
                "local dup=\"{key}\" local f=LF_ENCFUNC(function() end,\"{key}\",k)"
            ))
            .is_err()
        );
        // unknown macro
        assert!(recognize_src("LF_WAT()").is_err());
        // crash takes no args
        assert!(recognize_src("LF_CRASH(1)").is_err());
    }
}
