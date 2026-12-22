//! Recursive-descent + Pratt parser for the supported Luau subset.
//!
//! Type annotations are stripped as they are parsed (no type nodes reach the
//! AST). `LF_LINE` and `LF_OBFUSCATED` are folded to a numeric line / `true`
//! here because they need parse-time information; the remaining `LF_*` macros
//! stay as ordinary `Expr::Call`/`Expr::Name` for the later macro pass.
//!
//! Unsupported constructs are reported as errors rather than executed, matching
//! the project's "report, don't dynamically handle" rule.

use crate::ast::{Block, Expr, Func, Stat, TableItem};
use crate::lexer::{self};
use crate::token::{Tok, Token};
use std::collections::{HashMap, HashSet};

pub fn parse(src: &str) -> Result<Block, String> {
    let tokens = lexer::lex(src).map_err(|e| e.to_string())?;
    let mut parser = Parser { toks: tokens, pos: 0, bindings: None, locations: false, immutable: Vec::new(), fresh: 0 };
    let block = parser.block()?;
    parser.expect(Tok::Eof)?;
    Ok(block)
}

pub fn parse_located(src:&str)->Result<Block,String> {
    let tokens=lexer::lex(src).map_err(|e|e.to_string())?;
    let mut parser=Parser{toks:tokens,pos:0,bindings:None,locations:true,immutable:Vec::new(),fresh:0};
    let block=parser.block()?;parser.expect(Tok::Eof)?;Ok(block)
}

struct Parser {
    toks: Vec<Token>,
    pos: usize,
    bindings: Option<Bindings>,
    locations: bool,
    immutable: Vec<HashMap<String,bool>>,
    fresh: usize,
}

/// One identity per declaration, not one spelling per input name. None marks
/// implicit method `self`, which has no declaration token to rewrite.
#[derive(Default)]
struct Bindings {
    scopes: Vec<HashMap<String, Option<usize>>>,
    edits: HashMap<usize, usize>,
    count: usize,
    writes: HashSet<usize>,
    scalars: Vec<(usize, Vec<usize>)>,
    conflicts: Vec<HashSet<usize>>,
    globals: HashSet<String>,
    free_refs: HashMap<usize,String>,
    global_writes: HashSet<String>,
    output: Option<OutputSites>,
}

#[derive(Default)]
pub(crate) struct OutputSites {
    pub loops:Vec<(usize,usize,usize)>,
    pub declarations:Vec<OutputDeclaration>,
    pub writes:HashSet<usize>,
    pub api_aliases:Vec<(usize,String,String)>,
    pub api_calls:Vec<(usize,Option<(String,String)>,Option<usize>)>,
    pub value_aliases:Vec<(usize,usize)>,
}
pub(crate) struct OutputDeclaration {
    pub start:usize,pub end:usize,pub value_start:usize,pub name:String,
    pub id:usize,pub truthy:bool,
}
pub(crate) fn output_sites(source:&str)->Result<(Vec<Token>,Vec<std::ops::Range<usize>>,OutputSites),String> {
    let(toks,spans)=lexer::lex_spanned(source).map_err(|e|e.to_string())?;
    let mut p=Parser{toks,pos:0,bindings:Some(Bindings{output:Some(OutputSites::default()),..Bindings::default()}),locations:false,immutable:Vec::new(),fresh:0};
    let block=p.block()?;p.expect(Tok::Eof)?;
    let mut b=p.bindings.unwrap();let mut sites=b.output.take().unwrap();sites.writes=b.writes;
    let mut numeric_fields=HashSet::new();let mut receivers=HashSet::new();
    // Only this private root owns the captured library slots. A similarly named
    // field on a guest table is never evidence that its result is a number.
    let root=(||{
        let Stat::Return(values)=block.iter().find(|s|matches!(s,Stat::Return(_)))? else{return None};
        let Expr::Call(kick,_)=values.first()? else{return None};
        let Expr::Method(ctor,_,_)=&**kick else{return None};
        let Expr::Call(_,args)=&**ctor else{return None};
        let Expr::Table(items)=args.first()? else{return None};Some(items)
    })();
    if let Some(items)=root {for item in items {
        if let TableItem::Named(key,Expr::Field(base,api))=item {
            if matches!(&**base,Expr::Name(n) if n=="bit32") && matches!(api.as_str(),"bxor"|"band"|"bor"|"bnot"|"arshift"|"rshift"|"lshift"|"lrotate"|"rrotate"|"extract"|"replace"|"countlz"|"countrz"|"byteswap") {numeric_fields.insert(key.clone());}
        }
        if let TableItem::Named(_,Expr::Function(f))|TableItem::Keyed(_,Expr::Function(f))=item {
            if let Some(name)=f.params.first(){receivers.insert(name.clone());}
        }
    }}
    let numeric_aliases:HashSet<_>=sites.api_aliases.iter().filter(|(id,base,key)|receivers.contains(base)&&numeric_fields.contains(key)&&!sites.writes.contains(id)).map(|(id,_,_)|*id).collect();
    for (start,key,id) in &sites.api_calls {
        if key.as_ref().is_some_and(|(base,key)|receivers.contains(base)&&numeric_fields.contains(key)) || id.is_some_and(|id|numeric_aliases.contains(&id)) {
            if let Some(d)=sites.declarations.iter_mut().find(|d|d.start==*start){d.truthy=true;}
        }
    }
    for _ in 0..sites.value_aliases.len() {
        let truthy:HashSet<_>=sites.declarations.iter().filter(|d|d.truthy&&!sites.writes.contains(&d.id)).map(|d|d.id).collect();
        let mut changed=false;
        for (start,id) in &sites.value_aliases {if truthy.contains(id) {if let Some(d)=sites.declarations.iter_mut().find(|d|d.start==*start&&!d.truthy){d.truthy=true;changed=true;}}}
        if !changed {break;}
    }
    Ok((p.toks,spans,sites))
}

/// Change only immutable literal/arithmetic scalar declarations. The complete
/// chunk is parsed so assignments in nested closures exclude captured bindings.
/// Original token spans preserve strings, payloads and the anti-format layout.
pub(crate) fn const_scalar_declarations(source: &str) -> Result<String, String> {
    let (toks, spans) = lexer::lex_spanned(source).map_err(|e| e.to_string())?;
    let mut parser = Parser { toks, pos: 0, bindings: Some(Bindings::default()), locations: false, immutable: Vec::new(), fresh: 0 };
    parser.block()?;
    parser.expect(Tok::Eof)?;
    let bindings = parser.bindings.unwrap();
    let mut output = String::with_capacity(source.len());
    let mut copied = 0;
    for (keyword, ids) in bindings.scalars {
        if ids.iter().any(|id| bindings.writes.contains(id)) { continue; }
        let span = &spans[keyword];
        output.push_str(&source[copied..span.start]);
        output.push_str("const");
        copied = span.end;
    }
    output.push_str(&source[copied..]);
    Ok(output)
}

// Infer only pure number/string/boolean expressions, without evaluating or
// rewriting their values. Other initialization forms conservatively keep `local`.
fn static_scalar(expr: &Expr) -> Option<u8> {
    match expr {
        Expr::Num(_) => Some(1), Expr::Str(_) => Some(2), Expr::Bool(_) => Some(3),
        Expr::Paren(value) => static_scalar(value),
        Expr::Unop(op, value) if op == "-" && static_scalar(value) == Some(1) => Some(1),
        Expr::Unop(op, value) if op == "not" && static_scalar(value).is_some() => Some(3),
        Expr::Binop(op, left, right) => {
            match (static_scalar(left), static_scalar(right), op.as_str()) {
                (Some(1),Some(1),"+"|"-"|"*"|"/"|"//"|"%"|"^") => Some(1),
                (Some(2),Some(2),"..") => Some(2),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Rename generated bindings without reprinting code, literals or payloads.
/// Parsing resolves initializer scope, recursion, captures and loop lifetimes.
pub(crate) fn rename_generated_locals(source: &str, seed: u64, reserved: &[String]) -> Result<String, String> {
    rename_locals(source,seed,reserved,true)
}
pub(crate) fn unique_generated_locals(source:&str,seed:u64)->Result<String,String> {
    rename_locals(source,seed,&[],false)
}

pub(crate) fn free_globals(source:&str)->Result<(HashSet<String>,HashSet<String>),String> {
    let toks=lexer::lex(source).map_err(|e|e.to_string())?;
    let mut parser=Parser{toks,pos:0,bindings:Some(Bindings::default()),locations:false,immutable:Vec::new(),fresh:0};
    parser.block()?;parser.expect(Tok::Eof)?;
    let b=parser.bindings.unwrap();Ok((b.globals,b.global_writes))
}
fn rename_locals(source: &str, seed: u64, reserved: &[String], reuse_scopes:bool) -> Result<String, String> {
    let (mut toks, spans) = lexer::lex_spanned(source).map_err(|e| e.to_string())?;
    // VM1 is spliced in after renaming. Its long-bracket staging token is a
    // statement placeholder, not an expression; only the parser view changes.
    // The original marker bytes remain untouched in the emitted source.
    for (token, span) in toks.iter_mut().zip(&spans) {
        if &source[span.clone()] == crate::antitamper::STAGE_MARKER { token.tok = Tok::Sym(";"); }
    }
    // Interpolated strings need edits inside their own token. Generated VM
    // expressions already lower these to concatenations; reject misuse here.
    if toks.iter().any(|t| matches!(t.tok, Tok::Interp(_))) {
        return Err("binding renamer expects lowered interpolation".into());
    }
    let mut parser = Parser { toks, pos: 0, bindings: Some(Bindings::default()), locations: false, immutable: Vec::new(), fresh: 0 };
    parser.block()?;
    parser.expect(Tok::Eof)?;
    let bindings = parser.bindings.unwrap();
    // Fields and metatable keys have a separate namespace from locals. Reuse
    // short spellings in disjoint scopes; preserve simultaneously visible
    // declarations, captures and actual free globals.
    let mut forbidden=bindings.globals.clone();
    forbidden.extend(crate::token::KEYWORDS.iter().map(|s|s.to_string()));
    let _=reserved;
    let mut rng = crate::emit::Rng::new(seed ^ 0xf18a_904c_3372_a6bd);
    let mut names:Vec<String>=Vec::new();
    let mut unique=forbidden.clone();
    let mut unique_pool=crate::emit::NamePool::new();
    for id in 0..bindings.count {
        let mut used=forbidden.clone();
        for &other in &bindings.conflicts[id] {
            if other<id {used.insert(names[other].clone());}
        }
        let mut pool=crate::emit::NamePool::new();
        names.push(if reuse_scopes {pool.next(&mut rng,&mut used)} else {unique_pool.next(&mut rng,&mut unique)});
    }
    // Permute an already-valid coloring bijectively: frequent spellings get
    // shorter names without changing interference or declaration order.
    if reuse_scopes {
        let mut frequency=HashMap::<String,usize>::new();
        for &id in bindings.edits.values(){*frequency.entry(names[id].clone()).or_default()+=1;}
        let mut popular=frequency.keys().cloned().collect::<Vec<_>>();
        popular.sort_by_key(|n|(std::cmp::Reverse(frequency[n]),n.clone()));
        let mut short=popular.clone();short.sort_by_key(|n|(n.len(),n.clone()));
        let remap=popular.into_iter().zip(short).collect::<HashMap<_,_>>();
        for n in &mut names {*n=remap[n].clone();}
    }
    let mut output = String::with_capacity(source.len());
    let mut copied = 0;
    for (index, span) in spans.iter().enumerate() {
        if let Some(binding) = bindings.edits.get(&index) {
            output.push_str(&source[copied..span.start]);
            output.push_str(&names[*binding]);
            copied = span.end;
        }
    }
    output.push_str(&source[copied..]);
    Ok(output)
}

#[cfg(test)]
pub(crate) fn binding_spellings(source:&str)->Vec<String> {
    let toks=lexer::lex(source).unwrap();
    let mut parser=Parser{toks,pos:0,bindings:Some(Bindings::default()),locations:false,immutable:Vec::new(),fresh:0};
    parser.block().unwrap();parser.expect(Tok::Eof).unwrap();
    let b=parser.bindings.unwrap();let mut names=vec![String::new();b.count];
    for (at,id)in b.edits {if let Tok::Name(n)=&parser.toks[at].tok {names[id]=n.clone();}}
    names
}

#[cfg(test)]
mod short_binding_tests {
    use super::*;
    #[test]
    fn reuses_single_characters_without_capturing_references() {
        for source in [
            "local x=4;local function read() return x end;local x=9;print(read(),x)",
            "local a,b=2,5;local function make(x) local y=x;return function(z)y+=z;return y+a end end;local first,second=make(a),make(b);print(first(1),second(2),first(3))",
            "local sum=0;for i=1,4 do local k=i+2;sum+=k end;repeat local done=true;sum+=1 until done;print(sum)",
        ] {
            let expected=crate::vm_ref::run(&crate::lower::lower(&parse(source).unwrap()).unwrap()).unwrap();
            for seed in 1..=24 {
                let renamed=rename_generated_locals(source,seed,&[]).unwrap();
                assert!(binding_spellings(&renamed).iter().all(|n|n.len()==1),"{renamed}");
                assert_eq!(crate::vm_ref::run(&crate::lower::lower(&parse(&renamed).unwrap()).unwrap()).unwrap(),expected,"{renamed}");
            }
        }
        let parameters=(0..60).map(|i|format!("parameter{i}")).collect::<Vec<_>>();
        let source=format!("local function long({})return {} end;return long",parameters.join(","),parameters.join("+"));
        let renamed=rename_generated_locals(&source,42,&[]).unwrap();
        let names=binding_spellings(&renamed);
        assert!(names.iter().all(|n|n.len()<=2));
        assert!(names.iter().any(|n|n.len()==2),"60 live parameters require wider names");
    }
}

const BLOCK_END: &[&str] = &["end", "else", "elseif", "until"];

impl Parser {
    fn push_scope(&mut self) {
        self.immutable.push(HashMap::new());
        if let Some(b) = &mut self.bindings { b.scopes.push(HashMap::new()); }
    }
    fn pop_scope(&mut self) {
        self.immutable.pop().expect("balanced immutable scopes");
        if let Some(b) = &mut self.bindings { b.scopes.pop().expect("balanced binding scopes"); }
    }
    fn bind_at(&mut self, index: usize, name: &str) {
        self.immutable.last_mut().expect("declaration scope").insert(name.into(),false);
        if let Some(b) = &mut self.bindings {
            let id = b.count; b.count += 1;
            b.conflicts.push(HashSet::new());
            b.edits.insert(index, id);
            b.scopes.last_mut().expect("declaration scope").insert(name.into(), Some(id));
        }
    }
    fn reference_at(&mut self, index: usize, name: &str) {
        if let Some(b) = &mut self.bindings {
            let mut found=false;
            for scope in b.scopes.iter().rev() {
                if let Some(binding) = scope.get(name) {
                    if let Some(id) = binding {
                        let id=*id;
                        b.edits.insert(index,id);
                        // A later declaration with the same spelling would
                        // capture this reference. Earlier declarations can be
                        // reused once their last lexical reference has passed.
                        let later:Vec<usize>=b.scopes.iter().flat_map(|s|s.values().filter_map(|v|*v)).filter(|&other|other>id).collect();
                        for other in later {b.conflicts[id].insert(other);b.conflicts[other].insert(id);}
                    }
                    found=true;
                    break;
                }
            }
            if !found {b.globals.insert(name.into());b.free_refs.insert(index,name.into());}
        }
    }
    fn bind_const_at(&mut self,index:usize,name:&str) {
        self.bind_at(index,name);
        self.immutable.last_mut().unwrap().insert(name.into(),true);
    }
    fn write_at(&mut self, index: usize) -> Result<(),String> {
        if let Tok::Name(name)=&self.toks[index].tok {
            if self.immutable.iter().rev().find_map(|scope|scope.get(name)).copied()==Some(true) {
                return Err(format!("line {}: cannot assign to const binding {name}",self.toks[index].line));
            }
        }
        if let Some(b) = &mut self.bindings {
            if let Some(id) = b.edits.get(&index) { b.writes.insert(*id); }
            else if let Some(name)=b.free_refs.get(&index) {b.global_writes.insert(name.clone());}
        }
        Ok(())
    }
    fn write_target(&mut self, target: &Expr, from: usize, to: usize) -> Result<(),String> {
        if let Expr::Name(name) = target {
            for index in from..to {
                if self.toks[index].is_name(name) { self.write_at(index)?; break; }
            }
        }
        Ok(())
    }
    // ---- token cursor -----------------------------------------------------

    fn cur(&self) -> &Token {
        &self.toks[self.pos]
    }
    fn line(&self) -> u32 {
        self.toks[self.pos].line
    }
    fn peek(&self, n: usize) -> &Tok {
        self.toks.get(self.pos + n).map(|t| &t.tok).unwrap_or(&Tok::Eof)
    }
    fn advance(&mut self) -> Tok {
        let t = self.toks[self.pos].tok.clone();
        if self.pos + 1 < self.toks.len() {
            self.pos += 1;
        }
        t
    }
    fn at_eof(&self) -> bool {
        matches!(self.cur().tok, Tok::Eof)
    }
    fn at_sym(&self, s: &str) -> bool {
        self.cur().is_sym(s)
    }
    fn at_kw(&self, k: &str) -> bool {
        self.cur().is_kw(k)
    }
    fn at_name(&self, n: &str) -> bool {
        self.cur().is_name(n)
    }
    fn eat_sym(&mut self, s: &str) -> bool {
        if self.at_sym(s) { self.advance(); true } else { false }
    }
    fn eat_kw(&mut self, k: &str) -> bool {
        if self.at_kw(k) { self.advance(); true } else { false }
    }
    fn expect_sym(&mut self, s: &str) -> Result<(), String> {
        if self.eat_sym(s) { Ok(()) } else { Err(self.unexpected(&format!("'{s}'"))) }
    }
    fn expect_kw(&mut self, k: &str) -> Result<(), String> {
        if self.eat_kw(k) { Ok(()) } else { Err(self.unexpected(&format!("'{k}'"))) }
    }
    fn expect(&mut self, t: Tok) -> Result<(), String> {
        if self.cur().tok == t { self.advance(); Ok(()) } else { Err(self.unexpected(&format!("{t:?}"))) }
    }
    fn name(&mut self) -> Result<String, String> {
        match self.advance() {
            Tok::Name(n) => Ok(n),
            other => Err(format!("line {}: expected identifier, got {other:?}", self.toks[self.pos.saturating_sub(1)].line)),
        }
    }
    fn unexpected(&self, want: &str) -> String {
        format!("line {}: expected {want}, got {:?}", self.line(), self.cur().tok)
    }

    fn at_block_end(&self) -> bool {
        self.at_eof() || BLOCK_END.iter().any(|k| self.at_kw(k))
    }

    // ---- blocks & statements ---------------------------------------------

    fn block(&mut self) -> Result<Block, String> {
        self.push_scope();
        let result = self.block_contents()?;
        self.pop_scope();
        Ok(result)
    }

    fn block_contents(&mut self) -> Result<Block, String> {
        let mut stats = Vec::new();
        while !self.at_block_end() {
            if self.eat_sym(";") {
                continue;
            }
            if self.locations {stats.push(Stat::Line(self.cur().line as usize));}
            if self.at_kw("return") {
                stats.push(self.return_stat()?);
                while self.eat_sym(";") {}
                break; // return is the last statement of a block
            }
            stats.push(self.statement()?);
            self.eat_sym(";");
        }
        Ok(stats)
    }

    fn return_stat(&mut self) -> Result<Stat, String> {
        self.expect_kw("return")?;
        let mut exprs = Vec::new();
        if !self.at_block_end() && !self.at_sym(";") {
            exprs = self.expr_list()?;
        }
        Ok(Stat::Return(exprs))
    }

    fn statement(&mut self) -> Result<Stat, String> {
        // Native compilation is an engine optimization hint, not a request to
        // exempt the function from virtualization.
        if self.at_sym("@") {
            let noinline=self.function_attributes()?;
            let mut stat=self.statement()?;
            if !matches!(stat,Stat::LocalFunction(..)|Stat::FunctionDecl{..}) {
                return Err(format!("line {}: attributes must annotate a function declaration",self.line()));
            }
            match &mut stat {Stat::LocalFunction(_,f)|Stat::FunctionDecl{func:f,..}=>f.noinline|=noinline,_=>{}}
            return Ok(stat);
        }
        // Type declarations: `type X = ...` / `export type X = ...`.
        if self.is_type_decl() {
            return self.skip_type_decl();
        }
        if self.at_kw("do") {
            self.advance();
            let body = self.block()?;
            self.expect_kw("end")?;
            return Ok(Stat::Do(body));
        }
        if self.at_kw("while") {
            let while_start=self.pos;
            self.advance();
            if self.condition_binding() {
                self.push_scope();
                let (name,value)=self.parse_condition_binding()?;
                self.expect_kw("do")?;
                let body=self.block()?;
                self.pop_scope();self.expect_kw("end")?;
                let mut iteration=vec![Stat::Local(vec![name.clone()],vec![value]),Stat::If{
                    arms:vec![(Expr::Unop("not".into(),Box::new(Expr::Name(name))),vec![Stat::Break])],else_body:None}];
                iteration.extend(body);
                return Ok(Stat::While{cond:Expr::Bool(true),body:iteration});
            }
            let cond = self.expr()?;
            self.expect_kw("do")?;let body_start=self.pos;
            let body = self.block()?;
            if matches!(cond,Expr::Bool(true)) {
                if let Some(sites)=self.bindings.as_mut().and_then(|b|b.output.as_mut()) {sites.loops.push((while_start,body_start-1,body_start));}
            }
            self.expect_kw("end")?;
            return Ok(Stat::While { cond, body });
        }
        if self.at_kw("repeat") {
            self.advance();
            self.push_scope();
            let body = self.block_contents()?;
            self.expect_kw("until")?;
            let cond = self.expr()?;
            self.pop_scope();
            return Ok(Stat::Repeat { body, cond });
        }
        if self.at_kw("if") {
            return self.if_stat();
        }
        if self.at_kw("for") {
            return self.for_stat();
        }
        if self.at_kw("function") {
            return self.function_decl();
        }
        if self.at_kw("local") {
            return self.local_stat();
        }
        // Contextual Luau `const` declaration (`const x = ...`, `const function f() ... end`).
        if self.at_name("const") && matches!(self.peek(1), Tok::Kw("function") | Tok::Name(_)) {
            return self.const_stat();
        }
        if self.at_kw("break") {
            self.advance();
            return Ok(Stat::Break);
        }
        // Contextual `continue` statement.
        if self.at_name("continue") && self.continue_is_statement() {
            self.advance();
            return Ok(Stat::Continue);
        }
        self.expr_statement()
    }

    /// `continue` is a statement when it is not being used as the head of an
    /// expression (a call or index), i.e. the next token ends the statement.
    fn continue_is_statement(&self) -> bool {
        matches!(self.peek(1), Tok::Eof)
            || matches!(&self.peek(1), Tok::Kw(k) if BLOCK_END.contains(k))
            || matches!(&self.peek(1), Tok::Sym(s) if *s == ";")
    }

    fn if_stat(&mut self) -> Result<Stat, String> {
        self.expect_kw("if")?;
        // The exact positive directive excludes the complete statement from
        // compilation. Other uses of the value macro still evaluate to true.
        let omitted = self.at_name("LF_OBFUSCATED") && matches!(self.peek(1),Tok::Kw("then"));
        let native_only=self.at_kw("not") && matches!(self.peek(1),Tok::Name(n) if n=="LF_OBFUSCATED") && matches!(self.peek(2),Tok::Kw("then"));
        let stat=self.if_arm()?;
        self.expect_kw("end")?;
        if omitted { return Ok(Stat::Do(Vec::new())); }
        let Stat::If{mut arms,else_body}=stat else{return Ok(stat)};
        if native_only {arms.remove(0);if arms.is_empty() {return Ok(Stat::Do(else_body.unwrap_or_default()));}}
        Ok(Stat::If { arms, else_body })
    }

    fn condition_binding(&self)->bool {
        self.at_kw("local") || (self.at_name("const") && matches!(self.peek(1),Tok::Name(_)))
    }
    fn parse_condition_binding(&mut self)->Result<(String,Expr),String> {
        let immutable=self.eat_name("const");if !immutable {self.expect_kw("local")?;}
        let index=self.pos;let name=self.name()?;self.skip_annotation()?;self.expect_sym("=")?;
        let value=self.expr()?;
        if immutable {self.bind_const_at(index,&name)}else{self.bind_at(index,&name)};
        Ok((name,value))
    }
    fn fresh_condition_name(&mut self)->String {
        loop {let name=format!("__LF_CONDITION_{}",self.fresh);self.fresh+=1;
            if !self.toks.iter().any(|t|t.is_name(&name) || matches!(&t.tok,Tok::Interp(raw) if raw.contains(&name)))
                && !self.immutable.iter().any(|scope|scope.contains_key(&name)) {return name;}}
    }
    // A failed arm cannot see the binding from a previous condition. Normalize
    // statement bindings to ordinary lexical blocks without an extra VM call.
    fn if_arm(&mut self)->Result<Stat,String> {
        let binding=self.condition_binding();
        self.push_scope();
        let (cond,local)=if binding {
            let (name,value)=self.parse_condition_binding()?;(value,Some(name))
        }else{(self.expr()?,None)};
        self.expect_kw("then")?;let mut body=self.block()?;self.pop_scope();
        let else_body=if self.eat_kw("elseif") {Some(vec![self.if_arm()?])}
            else if self.eat_kw("else") {Some(self.block()?)}else{None};
        if let Some(name)=local {
            let temp=self.fresh_condition_name();
            body.insert(0,Stat::Local(vec![name],vec![Expr::Name(temp.clone())]));
            Ok(Stat::Do(vec![Stat::Local(vec![temp.clone()],vec![cond]),Stat::If{arms:vec![(Expr::Name(temp),body)],else_body}]))
        }else{
            let mut arms=vec![(cond,body)];let mut tail=else_body;
            if let Some(next)=&mut tail {
                if next.len()==1 && matches!(next[0],Stat::If{..}) {
                    let Stat::If{arms:more,else_body:rest}=next.pop().unwrap() else{unreachable!()};
                    arms.extend(more);tail=rest;
                }
            }
            Ok(Stat::If{arms,else_body:tail})
        }
    }

    fn function_attributes(&mut self)->Result<bool,String> {
        let mut noinline=false;
        while self.eat_sym("@") {
            let bracketed=self.eat_sym("[");
            loop {
                let attr=self.name()?;
                noinline|=attr=="noinline";
                if !matches!(attr.as_str(),"native"|"noinline"|"checked"|"deprecated") {
                    return Err(format!("line {}: unsupported function attribute @{attr}",self.line()));
                }
                if self.at_sym("{") {self.consume_balanced("{","}")?;}
                if !bracketed || !self.eat_sym(",") {break;}
            }
            if bracketed {self.expect_sym("]")?;}
        }
        Ok(noinline)
    }

    fn for_stat(&mut self) -> Result<Stat, String> {
        self.expect_kw("for")?;
        let first_at = self.pos;
        let first = self.name()?;
        self.skip_annotation()?;
        if self.eat_sym("=") {
            let start = self.expr()?;
            self.expect_sym(",")?;
            let end = self.expr()?;
            let step = if self.eat_sym(",") { Some(self.expr()?) } else { None };
            self.expect_kw("do")?;
            self.push_scope();
            self.bind_at(first_at, &first);
            let body = self.block()?;
            self.pop_scope();
            self.expect_kw("end")?;
            return Ok(Stat::NumericFor { var: first, start, end, step, body });
        }
        let mut vars = vec![first];
        let mut positions = vec![first_at];
        while self.eat_sym(",") {
            positions.push(self.pos);
            vars.push(self.name()?);
            self.skip_annotation()?;
        }
        self.expect_kw("in")?;
        let exprs = self.expr_list()?;
        self.expect_kw("do")?;
        self.push_scope();
        for (index, name) in positions.into_iter().zip(&vars) { self.bind_at(index, name); }
        let body = self.block()?;
        self.pop_scope();
        self.expect_kw("end")?;
        Ok(Stat::GenericFor { vars, exprs, body })
    }

    fn function_decl(&mut self) -> Result<Stat, String> {
        self.expect_kw("function")?;
        let index = self.pos;
        let mut path = vec![self.name()?];
        self.reference_at(index, &path[0]);
        while self.eat_sym(".") {
            path.push(self.name()?);
        }
        let method = if self.eat_sym(":") { Some(self.name()?) } else { None };
        if path.len() == 1 && method.is_none() { self.write_at(index)?; }
        let mut func = self.func_body(method.is_some())?;
        func.debug_name=method.clone().or_else(||path.last().cloned());
        Ok(Stat::FunctionDecl { path, method, func })
    }

    fn local_stat(&mut self) -> Result<Stat, String> {
        let keyword = self.pos;
        self.expect_kw("local")?;
        if self.eat_kw("function") {
            let index = self.pos;
            let name = self.name()?;
            self.bind_at(index, &name);
            let mut func = self.func_body(false)?;func.debug_name=Some(name.clone());
            return Ok(Stat::LocalFunction(name, func));
        }
        let mut positions = vec![self.pos];
        let mut names = vec![self.name()?];
        self.skip_attrib();
        self.skip_annotation()?;
        while self.eat_sym(",") {
            positions.push(self.pos);
            names.push(self.name()?);
            self.skip_attrib();
            self.skip_annotation()?;
        }
        let mut value_start=self.pos+1;
        let exprs = if self.eat_sym("=") {value_start=self.pos;self.expr_list()?} else { Vec::new() };
        for (index, name) in positions.iter().copied().zip(&names) { self.bind_at(index, name); }
        if let Some(b)=self.bindings.as_mut() {if let Some(sites)=b.output.as_mut() {
            for (index,v) in positions.iter().zip(&exprs) {
                if let Expr::Field(base,key)=v {if let Expr::Name(base)=&**base {sites.api_aliases.push((b.edits[index],base.clone(),key.clone()));}}
            }
            if exprs.len()==1 && names.len()==1 {
                let reference=(value_start..self.pos).find_map(|at|b.edits.get(&at).copied());
                match &exprs[0] {
                    Expr::Call(c,_)=>match &**c {
                        Expr::Field(base,key)=>if let Expr::Name(base)=&**base {sites.api_calls.push((keyword,Some((base.clone(),key.clone())),None));},
                        Expr::Name(_)=>sites.api_calls.push((keyword,None,reference)),_=>{},
                    },
                    Expr::Name(_)=>if let Some(id)=reference{sites.value_aliases.push((keyword,id));},_=>{},
                }
            }
        }}
        if names.len()==1 && exprs.len()==1 {
            if let Some(b)=self.bindings.as_mut() {
                if let Some(sites)=b.output.as_mut() {
                    let truthy=matches!(exprs[0],Expr::Bool(true)) || matches!(static_scalar(&exprs[0]),Some(1|2));
                    sites.declarations.push(OutputDeclaration{start:keyword,end:self.pos,value_start,name:names[0].clone(),id:b.edits[&positions[0]],truthy});
                }
            }
        }
        if names.len() == exprs.len() && exprs.iter().all(|expr| static_scalar(expr).is_some()) {
            if let Some(b) = &mut self.bindings {
                let ids = positions.iter().map(|index| b.edits[index]).collect();
                b.scalars.push((keyword, ids));
            }
        }
        Ok(Stat::Local(names, exprs))
    }

    fn const_stat(&mut self) -> Result<Stat, String> {
        self.advance();
        if self.eat_kw("function") {
            let index = self.pos;
            let name = self.name()?;
            self.bind_const_at(index, &name);
            let mut func = self.func_body(false)?;func.debug_name=Some(name.clone());
            return Ok(Stat::LocalFunction(name, func));
        }
        let mut positions = vec![self.pos];
        let mut names = vec![self.name()?];
        self.skip_attrib();
        self.skip_annotation()?;
        while self.eat_sym(",") {
            positions.push(self.pos);
            names.push(self.name()?);
            self.skip_attrib();
            self.skip_annotation()?;
        }
        let exprs = if self.eat_sym("=") { self.expr_list()? } else { Vec::new() };
        for (index, name) in positions.iter().copied().zip(&names) { self.bind_const_at(index, name); }
        Ok(Stat::Local(names, exprs))
    }

    /// `local x <const>` style attributes are accepted and ignored.
    fn skip_attrib(&mut self) {
        if self.at_sym("<") {
            self.advance();
            while !self.at_sym(">") && !self.at_eof() {
                self.advance();
            }
            self.eat_sym(">");
        }
    }

    fn expr_statement(&mut self) -> Result<Stat, String> {
        let first_at = self.pos;
        let first = self.suffixed_expr()?;
        let first_end = self.pos;
        if let Some(op) = self.compound_op() {
            self.advance();
            let value = self.expr()?;
            if !matches!(first, Expr::Name(_) | Expr::Index(..) | Expr::Field(..)) {
                return Err(format!("line {}: invalid compound-assignment target", self.line()));
            }
            self.write_target(&first, first_at, first_end)?;
            return Ok(Stat::CompoundAssign { target: first, op, value });
        }
        if self.at_sym("=") || self.at_sym(",") {
            let mut targets = vec![first];
            let mut positions = vec![(first_at, first_end)];
            while self.eat_sym(",") {
                let start = self.pos;
                targets.push(self.suffixed_expr()?);
                positions.push((start, self.pos));
            }
            self.expect_sym("=")?;
            let values = self.expr_list()?;
            for t in &targets {
                if !matches!(t, Expr::Name(_) | Expr::Index(..) | Expr::Field(..)) {
                    return Err(format!("line {}: invalid assignment target", self.line()));
                }
            }
            for (target, (from, to)) in targets.iter().zip(positions) { self.write_target(target, from, to)?; }
            return Ok(Stat::Assign(targets, values));
        }
        match &first {
            Expr::Call(..) | Expr::Method(..) => Ok(Stat::Call(first)),
            _ => Err(format!("line {}: expected statement (call or assignment)", self.line())),
        }
    }

    fn compound_op(&self) -> Option<String> {
        if let Tok::Sym(s) = &self.cur().tok {
            let op = match *s {
                "+=" => "+", "-=" => "-", "*=" => "*", "/=" => "/",
                "//=" => "//", "%=" => "%", "^=" => "^", "..=" => "..",
                _ => return None,
            };
            return Some(op.to_string());
        }
        None
    }

    // ---- functions --------------------------------------------------------

    fn func_body(&mut self, is_method: bool) -> Result<Func, String> {
        self.skip_generics(); // `<T, U...>`
        self.expect_sym("(")?;
        self.push_scope();
        let mut params = Vec::new();
        if is_method {
            params.push("self".to_string());
            self.immutable.last_mut().unwrap().insert("self".into(),false);
            if let Some(b) = &mut self.bindings { b.scopes.last_mut().unwrap().insert("self".into(), None); }
        }
        let mut is_vararg = false;
        if !self.at_sym(")") {
            loop {
                if self.eat_sym("...") {
                    self.skip_annotation()?; // `...: T`
                    is_vararg = true;
                    break;
                }
                let index = self.pos;
                let name = self.name()?;
                self.bind_at(index, &name);
                params.push(name);
                self.skip_annotation()?;
                if !self.eat_sym(",") {
                    break;
                }
            }
        }
        self.expect_sym(")")?;
        self.skip_annotation()?; // return type `: T`
        let body = self.block()?;
        self.pop_scope();
        self.expect_kw("end")?;
        Ok(Func { params, is_vararg, body, debug_name:None, noinline:false,native_hint:false })
    }

    // ---- expressions (Pratt) ---------------------------------------------

    fn expr_list(&mut self) -> Result<Vec<Expr>, String> {
        let mut out = vec![self.expr()?];
        while self.eat_sym(",") {
            out.push(self.expr()?);
        }
        Ok(out)
    }

    fn expr(&mut self) -> Result<Expr, String> {
        self.binary(0)
    }

    /// Binary-operator precedence climbing.
    fn binary(&mut self, min_bp: u8) -> Result<Expr, String> {
        let mut left = self.unary()?;
        loop {
            let Some((op, lbp, rbp)) = self.binop_binding() else { break };
            if lbp < min_bp {
                break;
            }
            self.advance();
            let right = self.binary(rbp)?;
            left = Expr::Binop(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    /// Returns (operator, left binding power, right binding power).
    /// Right-associative operators (`..`, `^`) use rbp = lbp.
    fn binop_binding(&self) -> Option<(String, u8, u8)> {
        let op = match &self.cur().tok {
            Tok::Kw("or") => ("or", 1, 2),
            Tok::Kw("and") => ("and", 3, 4),
            Tok::Sym(s @ ("<" | ">" | "<=" | ">=" | "~=" | "==")) => (*s, 5, 6),
            Tok::Sym("..") => ("..", 8, 8), // right assoc
            Tok::Sym(s @ ("+" | "-")) => (*s, 9, 10),
            Tok::Sym(s @ ("*" | "/" | "//" | "%")) => (*s, 11, 12),
            Tok::Sym("^") => ("^", 15, 15), // right assoc, above unary
            _ => return None,
        };
        Some((op.0.to_string(), op.1, op.2))
    }

    fn unary(&mut self) -> Result<Expr, String> {
        let op = match &self.cur().tok {
            Tok::Kw("not") => Some("not"),
            Tok::Sym("-") => Some("-"),
            Tok::Sym("#") => Some("#"),
            _ => None,
        };
        if let Some(op) = op {
            self.advance();
            // unary binds at 13, below ^ (15) so `-x^2` = -(x^2)
            let operand = self.binary(13)?;
            return Ok(Expr::Unop(op.to_string(), Box::new(operand)));
        }
        // A simpleexp with an optional type assertion `e :: T` (Luau binds the
        // cast to the simpleexp, tighter than binary operators).
        let e = self.suffixed_expr()?;
        while self.eat_sym("::") {
            self.skip_type()?;
        }
        Ok(e)
    }

    /// A primary expression followed by any chain of `.k`, `[k]`, `(args)`,
    /// `:m(args)`, `"str"` / `{tbl}` call sugar.
    fn suffixed_expr(&mut self) -> Result<Expr, String> {
        let mut e = self.primary()?;
        loop {
            if self.eat_sym(".") {
                let name = self.name()?;
                e = Expr::Field(Box::new(e), name);
            } else if self.eat_sym("[") {
                let key = self.expr()?;
                self.expect_sym("]")?;
                e = Expr::Index(Box::new(e), Box::new(key));
            } else if self.eat_sym(":") {
                let name = self.name()?;
                self.type_instantiation()?;
                let args = self.call_args()?;
                e = Expr::Method(Box::new(e), name, args);
            } else if self.at_sym("<") && matches!(self.peek(1),Tok::Sym("<")) {
                self.type_instantiation()?;
            } else if self.at_sym("(") || self.at_call_sugar() {
                let args = self.call_args()?;
                e = Expr::Call(Box::new(e), args);
            } else {
                break;
            }
        }
        Ok(e)
    }

    fn at_call_sugar(&self) -> bool {
        matches!(self.cur().tok, Tok::Str(_) | Tok::LongStr(_) | Tok::Sym("{"))
    }

    fn call_args(&mut self) -> Result<Vec<Expr>, String> {
        if self.at_sym("{") {
            return Ok(vec![self.table()?]);
        }
        match &self.cur().tok {
            Tok::Str(bytes) => {
                let e = Expr::Str(bytes.clone());
                self.advance();
                return Ok(vec![e]);
            }
            Tok::LongStr(bytes) => {
                let e = Expr::Str(bytes.clone());
                self.advance();
                return Ok(vec![e]);
            }
            _ => {}
        }
        self.expect_sym("(")?;
        let args = if self.at_sym(")") { Vec::new() } else { self.expr_list()? };
        self.expect_sym(")")?;
        Ok(args)
    }

    fn primary(&mut self) -> Result<Expr, String> {
        let line = self.line();
        match self.cur().tok.clone() {
            Tok::Sym("@")=>{
                let noinline=self.function_attributes()?;self.expect_kw("function")?;
                let mut f=self.func_body(false)?;f.noinline=noinline;Ok(Expr::Function(f))
            }
            Tok::Kw("nil") => { self.advance(); Ok(Expr::Nil) }
            Tok::Kw("true") => { self.advance(); Ok(Expr::Bool(true)) }
            Tok::Kw("false") => { self.advance(); Ok(Expr::Bool(false)) }
            Tok::Sym("...") => { self.advance(); Ok(Expr::Vararg) }
            Tok::Num(raw) => { self.advance(); Ok(Expr::Num(parse_number(&raw)?)) }
            Tok::Str(bytes) => { self.advance(); Ok(Expr::Str(bytes)) }
            Tok::LongStr(bytes) => { self.advance(); Ok(Expr::Str(bytes)) }
            Tok::Interp(raw) => { self.advance(); self.interp_expr(&raw) }
            Tok::Kw("function") => {
                self.advance();
                let func = self.func_body(false)?;
                Ok(Expr::Function(func))
            }
            Tok::Kw("if") => {
                self.advance();
                self.finish_if_expr()
            }
            Tok::Sym("(") => {
                self.advance();
                let inner = self.expr()?;
                self.expect_sym(")")?;
                // Parentheses only matter when they truncate a multi-value
                // expression to one value; otherwise they are a no-op.
                if inner.is_multi() {
                    Ok(Expr::Paren(Box::new(inner)))
                } else {
                    Ok(inner)
                }
            }
            Tok::Sym("{") => self.table(),
            Tok::Name(name) => {
                self.reference_at(self.pos, &name);
                self.advance();
                if name=="LF_ANTI_TEMPER" {return Err(format!("line {line}: LF_ANTI_TEMPER was renamed to LF_RUNTIME_CHECK"));}
                let name=crate::macros::canonical_name(&name).map(str::to_owned).unwrap_or(name);
                match name.as_str() {
                    // Parse-time macro folds (need the source line / a constant).
                    "LF_LINE" => Ok(Expr::Num(line as f64)),
                    "LF_OBFUSCATED" => Ok(Expr::Bool(true)),
                    _ => Ok(Expr::Name(name)),
                }
            }
            other => Err(format!("line {line}: unexpected token {other:?}")),
        }
    }

    /// Parse the tail of an `if … then … (elseif …)* else …` expression after
    /// the leading `if`/`elseif` keyword has been consumed.
    fn finish_if_expr(&mut self) -> Result<Expr, String> {
        self.push_scope();
        let (cond,name)=if self.condition_binding() {
            let (name,value)=self.parse_condition_binding()?;(value,Some(name))
        }else{(self.expr()?,None)};
        self.expect_kw("then")?;
        let then_ = self.expr()?;
        self.pop_scope();
        let else_ = if self.eat_kw("elseif") {
            self.finish_if_expr()?
        } else {
            self.expect_kw("else")?;
            self.expr()?
        };
        Ok(if let Some(name)=name {Expr::IfLet{name,value:Box::new(cond),then_:Box::new(then_),else_:Box::new(else_)}}
            else {Expr::IfElse { cond: Box::new(cond), then_: Box::new(then_), else_: Box::new(else_) }})
    }

    fn table(&mut self) -> Result<Expr, String> {
        self.expect_sym("{")?;
        let mut items = Vec::new();
        while !self.at_sym("}") {
            if self.eat_sym("[") {
                let key = self.expr()?;
                self.expect_sym("]")?;
                self.expect_sym("=")?;
                let value = self.expr()?;
                items.push(TableItem::Keyed(key, value));
            } else if matches!(self.cur().tok, Tok::Name(_)) && matches!(self.peek(1), Tok::Sym("=")) {
                let name = self.name()?;
                self.expect_sym("=")?;
                let value = self.expr()?;
                items.push(TableItem::Named(name, value));
            } else {
                items.push(TableItem::Positional(self.expr()?));
            }
            if !self.eat_sym(",") && !self.eat_sym(";") {
                break;
            }
        }
        self.expect_sym("}")?;
        Ok(Expr::Table(items))
    }

    /// Parse the raw inner of a backtick string into a `..` concatenation,
    /// wrapping interpolated expressions in `tostring(...)` to match Luau's
    /// interpolation coercion.
    fn interp_expr(&mut self, raw: &str) -> Result<Expr, String> {
        let mut parts: Vec<Expr> = Vec::new();
        for part in lexer::interpolation_parts(raw).map_err(|e|e.to_string())? {
            match part {
                lexer::InterpolationPart::Literal(bytes)=>parts.push(Expr::Str(bytes)),
                lexer::InterpolationPart::Expression(source)=>{
                    let expr=parse_subexpr(&source,&self.immutable)?;
                    parts.push(Expr::Call(Box::new(Expr::Name("tostring".into())),vec![expr]));
                },
            }
        }
        if parts.is_empty() {
            return Ok(Expr::Str(Vec::new()));
        }
        let mut iter = parts.into_iter();
        let mut acc = iter.next().unwrap();
        for part in iter {
            acc = Expr::Binop("..".into(), Box::new(acc), Box::new(part));
        }
        Ok(acc)
    }

    // ---- type stripping ---------------------------------------------------

    fn is_type_decl(&self) -> bool {
        if self.at_name("type") {
            if matches!(self.peek(1),Tok::Kw("function")) {return true;}
            return matches!(self.peek(1), Tok::Name(_))
                && matches!(self.peek(2), Tok::Sym("=") | Tok::Sym("<"));
        }
        if self.at_name("export") {
            return matches!(&self.peek(1), Tok::Name(n) if n == "type");
        }
        false
    }

    fn skip_type_decl(&mut self) -> Result<Stat, String> {
        self.eat_name("export");
        self.eat_name("type");
        if self.eat_kw("function") {
            self.name()?;self.func_body(false)?;return Ok(Stat::Do(Vec::new()));
        }
        self.name()?;
        self.skip_generics();
        self.expect_sym("=")?;
        self.skip_type()?;
        // Represent a stripped type decl as an empty do-block (no-op).
        Ok(Stat::Do(Vec::new()))
    }

    fn eat_name(&mut self, n: &str) -> bool {
        if self.at_name(n) { self.advance(); true } else { false }
    }

    /// Optional `: Type` annotation.
    fn skip_annotation(&mut self) -> Result<(), String> {
        if self.eat_sym(":") {
            self.skip_type()?;
        }
        Ok(())
    }

    fn skip_generics(&mut self) {
        if self.at_sym("<") {
            let mut depth = 0;
            loop {
                match &self.cur().tok {
                    Tok::Sym("<") => depth += 1,
                    Tok::Sym(">") => {
                        depth -= 1;
                        if depth == 0 {
                            self.advance();
                            break;
                        }
                    }
                    Tok::Eof => break,
                    _ => {}
                }
                self.advance();
            }
        }
    }

    fn skip_type(&mut self) -> Result<(), String> {
        self.eat_sym("|");self.eat_sym("&");
        self.skip_type_unit()?;
        loop {
            if self.eat_sym("?") {
                continue;
            }
            if self.eat_sym("|") || self.eat_sym("&") {
                self.skip_type_unit()?;
                continue;
            }
            if self.eat_sym("->") {
                self.skip_type_unit()?;
                continue;
            }
            break;
        }
        Ok(())
    }

    fn skip_type_unit(&mut self) -> Result<(), String> {
        if self.at_sym("<") {self.skip_generics();return self.skip_type_unit();}
        if self.eat_sym("(") {
            // Parameter/tuple/parenthesized type list.
            if !self.at_sym(")") {
                loop {
                    // optional `name:` or `...:`
                    self.eat_sym("...");
                    if matches!(self.cur().tok, Tok::Name(_)) && matches!(self.peek(1), Tok::Sym(":")) {
                        self.advance();
                        self.advance();
                    }
                    self.skip_type()?;
                    if !self.eat_sym(",") {
                        break;
                    }
                }
            }
            self.expect_sym(")")?;
            return Ok(());
        }
        if self.at_sym("{") {
            return self.consume_balanced("{", "}");
        }
        if self.at_name("typeof") {
            self.advance();
            return self.consume_balanced("(", ")");
        }
        if self.eat_kw("nil") || self.eat_kw("true") || self.eat_kw("false") {
            return Ok(());
        }
        if matches!(self.cur().tok, Tok::Str(_) | Tok::LongStr(_)) {
            self.advance();
            return Ok(());
        }
        // Named type: Name (. Name)* <generics>?
        self.name()?;
        if self.at_sym("<") {
            self.skip_generics();
        }
        while self.eat_sym(".") {
            self.name()?;
            if self.at_sym("<") {
                self.skip_generics();
            }
        }
        self.eat_sym("..."); // Named generic type-pack reference, e.g. U...
        Ok(())
    }

    fn consume_balanced(&mut self, open: &str, close: &str) -> Result<(), String> {
        self.expect_sym(open)?;
        let mut depth = 1;
        while depth > 0 {
            if self.at_eof() {
                return Err(format!("line {}: unterminated {open}...{close}", self.line()));
            }
            if self.at_sym(open) {
                depth += 1;
            } else if self.at_sym(close) {
                depth -= 1;
            }
            self.advance();
        }
        Ok(())
    }

    fn type_instantiation(&mut self)->Result<(),String> {
        if !self.at_sym("<") || !matches!(self.peek(1),Tok::Sym("<")) {return Ok(());}
        self.advance();self.advance();
        self.skip_type()?;
        while self.eat_sym(",") {self.skip_type()?;}
        self.expect_sym(">")?;self.expect_sym(">")?;Ok(())
    }
}

fn parse_subexpr(src: &str, scopes:&[HashMap<String,bool>]) -> Result<Expr, String> {
    let tokens = lexer::lex(src).map_err(|e| e.to_string())?;
    let mut parser = Parser { toks: tokens, pos: 0, bindings: None, locations: false, immutable: scopes.to_vec(), fresh: 0 };
    let e = parser.expr()?;
    parser.expect(Tok::Eof)?;
    Ok(e)
}

/// Parse a Luau numeric literal (hex/binary/decimal, `_` separators, exponent).
pub fn parse_number(raw: &str) -> Result<f64, String> {
    let s: String = raw.chars().filter(|c| *c != '_').collect();
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u64::from_str_radix(h, 16).map(|v| v as f64).map_err(|e| e.to_string());
    }
    if let Some(b) = s.strip_prefix("0b").or_else(|| s.strip_prefix("0B")) {
        return u64::from_str_radix(b, 2).map(|v| v as f64).map_err(|e| e.to_string());
    }
    s.parse::<f64>().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(src: &str) -> Block {
        parse(src).unwrap_or_else(|e| panic!("parse failed: {e}\nsrc: {src}"))
    }

    #[test]
    fn locals_and_assignment() {
        p("local a, b = 1, 2");
        p("a, b.c, d[1] = f()");
        p("x += 1");
        p("s ..= \"!\"");
    }

    #[test]
    fn control_flow() {
        p("if a then b() elseif c then d() else e() end");
        p("while x do y() end");
        p("repeat z() until done");
        p("do local x = 1 end");
    }

    #[test]
    fn loops_numeric_and_generic() {
        p("for i = 1, 10, 2 do print(i) end");
        p("for i = 1, 10 do print(i) end");
        p("for k, v in pairs(t) do print(k, v) end");
        p("for a, b, c in it() do end");
    }

    #[test]
    fn functions_all_forms() {
        p("local function f(a, b) return a + b end");
        p("function a.b.c(x) return x end");
        p("function obj:method(x) return self end");
        p("local g = function(...) return ... end");
    }

    #[test]
    fn expression_precedence() {
        // `-x^2` parses as -(x^2); `..` is right assoc; `and`/`or` bind loosely.
        let b = p("return -2 ^ 2, 1 .. 2 .. 3, a and b or c");
        assert!(matches!(b.last(), Some(Stat::Return(v)) if v.len() == 3));
    }

    #[test]
    fn calls_and_sugar() {
        p("print \"hello\"");
        p("f { a = 1 }");
        p("obj:m(1)(2).x[3]:n()");
        let source="if LF_OBFUSCATED then local f=function() if true then LF_UNKNOWN() end end;print('OMITTED') else print('ALSO_OMITTED') end;print(LF_OBFUSCATED);if not LF_OBFUSCATED then print('NOT') end";
        let ast=p(source);
        assert_eq!(ast[0],Stat::Do(Vec::new()));
        let proto=crate::lower::lower(&ast).unwrap();
        assert_eq!(crate::vm_ref::run(&proto).unwrap(),["true"]);
    }

    #[test]
    fn tables() {
        p("local t = { 1, 2, [k] = v, name = 3; 4 }");
        p("local empty = {}");
    }

    #[test]
    fn interpolation_builds_concat_with_tostring() {
        let b = p("return `Slot {i}: {name}!`");
        let Some(Stat::Return(exprs)) = b.last() else { panic!() };
        // Must be a `..` chain containing tostring calls.
        fn has_tostring(e: &Expr) -> bool {
            match e {
                Expr::Call(f, _) => matches!(&**f, Expr::Name(n) if n == "tostring"),
                Expr::Binop(_, a, b) => has_tostring(a) || has_tostring(b),
                _ => false,
            }
        }
        assert!(has_tostring(&exprs[0]));
    }

    #[test]
    fn nested_interpolation_and_full_escape_semantics() {
        let source=r#"local n=3;print(`Ω\{\x41\u{03A3}\065\z
            {if n>2 then `N:{({x="}"}).x}:{n}` else "no"}\}`)"#;
        let proto=crate::lower::lower(&p(source)).unwrap();
        assert_eq!(crate::vm_ref::run(&proto).unwrap(),vec!["Ω{AΣAN:}:3}"]);
        p("export type Transform<A...,R...> = (A...) -> (R...);@native local function f<T,U...>(x:T,...:U...):(T,U...) return x,... end");
        assert!(parse("@native local x=1").is_err());
        assert!(parse("@unknown local function f()end").is_err());
    }

    #[test]
    fn type_annotations_are_stripped() {
        p("local x: number = 1");
        p("local f: (number) -> number = function(n: number): number return n end");
        p("type Status = \"a\" | \"b\" | \"c\"");
        p("export type T = { x: number, y: number? }");
        p("type Box<T> = { value: T }");
        p("local y = x :: number");
        p("local c = typeof(setmetatable({} :: { a: number }, M))");
        p("function new(name: string, hp: number): CharacterType return self end");
    }

    #[test]
    fn if_else_expression() {
        p("local m = if cond then 1 else 2");
        p("local n = if a then 1 elseif b then 2 else 3");
    }

    #[test]
    fn number_forms() {
        assert_eq!(parse_number("0xABC").unwrap(), 2748.0);
        assert_eq!(parse_number("0b1010").unwrap(), 10.0);
        assert_eq!(parse_number("1_000_000").unwrap(), 1000000.0);
        assert_eq!(parse_number("1e-3").unwrap(), 0.001);
    }

    #[test]
    fn rejects_invalid_syntax() {
        assert!(parse("goto label").is_err());
        assert!(parse("1 + ").is_err());
    }

    #[test]
    fn contextual_const_declarations() {
        p("const x = 1; const a, b: number = 2, 3; const function f(n) return x + a + b + n end");
        p("local const = 1; const = const + 2; const(3)");
    }

    #[test]
    fn modern_syntax_and_const_write_validation() {
        p(include_str!("../new-luau-syntax.luau"));
        for source in [
            "const x=1;x=2", "const x=1;x+=2", "const function f()end;function f()end",
            "const x=1;local function f()x=2 end", "if const x=1 then x=2 end",
            "while const x=1 do x+=1 end", "const x=1;return `{(function()x=2 end)()}`",
        ] {assert!(parse(source).unwrap_err().contains("const binding"),"{source}");}
        for source in [
            "const x=1;do local x=2;x=3 end", "const t={};t.x=3",
            "const x=1;local function f(x)x=3 end", "const self={};function self:run()self={} end",
            "local v=1;if const v=nil then print(v) elseif local v=v then v+=1 else v=2 end",
            "local f=function(x)return x end;local g=f<<((number|string)?)>>;g(1)",
        ] {p(source);}
        let ast=p("@[native,noinline] const function f()end");
        let Stat::LocalFunction(_,f)=&ast[0] else{panic!("expected function")};
        assert!(f.noinline);assert_eq!(f.debug_name.as_deref(),Some("f"));
    }

    #[test]
    fn modern_binding_renamer_preserves_branch_scope() {
        let source="local x=7;local const=true;while const do const=false end;if local x=nil then print(x) elseif const x=x then print(x) else print(x) end;print(if local x=false then x else x)";
        let expected=crate::vm_ref::run(&crate::lower::lower(&p(source)).unwrap()).unwrap();
        for seed in [1,7,42] {
            let renamed=rename_generated_locals(source,seed,&[]).unwrap();
            assert_eq!(crate::vm_ref::run(&crate::lower::lower(&p(&renamed)).unwrap()).unwrap(),expected,"{renamed}");
        }
        let tree=p("if local x=true then print(`{__LF_CONDITION_0}`) end");
        let Stat::Do(body)=&tree[0] else{panic!("binding block")};
        let Stat::Local(names,_)=&body[0] else{panic!("binding temporary")};
        assert_ne!(names[0],"__LF_CONDITION_0","must not capture interpolated global references");
    }

    #[test]
    fn parses_the_sample() {
        p(include_str!("../sample.original.luau"));
    }
}
