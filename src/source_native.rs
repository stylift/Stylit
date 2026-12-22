//! Source-native execution with uncached VM constant readers. Source remains
//! inspectable; this is not equivalent to a protected instruction interpreter.
use crate::ast::{Block,Expr,Func,Stat,TableItem};
use crate::ir::{Const,Insn,Proto};
use std::collections::{BTreeMap,HashMap,HashSet};

pub struct Prepared {pub function:Func,pub pool_name:String,pub pool:Expr}
struct Rewrite {pool:String,binder:String,values:Vec<Expr>,ids:HashMap<Vec<u8>,usize>,methods:bool}
fn name(n:&str)->Expr {Expr::Name(n.into())}
fn call(f:Expr,args:Vec<Expr>)->Expr {Expr::Call(Box::new(f),args)}
fn function(params:Vec<String>,is_vararg:bool,body:Block)->Func {
    Func{debug_name:None,noinline:false,native_hint:false,params,is_vararg,body}
}
pub fn prepare(mut f:Func)->Result<Prepared,String> {
    let source=crate::pretty::source_expr(&Expr::Function(f.clone()))?;
    let mut used=HashSet::new();crate::pretty::collect_idents_block(&vec![Stat::Return(vec![Expr::Function(f.clone())])],&mut used);
    let mut fresh=|base:&str|{let mut n=base.to_string();while !used.insert(n.clone()){n.push('_');}n};
    let pool=fresh("__LfSourceConstants");let binder=fresh("__LfSourceMethod");
    let mut rw=Rewrite{pool:pool.clone(),binder,values:Vec::new(),ids:HashMap::new(),methods:false};
    rw.block(&mut f.body)?;
    if rw.methods {
        // Lookup precedes argument evaluation; a receiver is evaluated once.
        // The small returned closure also preserves arbitrary result arity.
        let mut helper=crate::parser::parse("local function B(o,k) local f=o[k];return function(...) return f(o,...) end end")?;
        let Stat::LocalFunction(n,_)=&mut helper[0]else{unreachable!()};*n=rw.binder.clone();
        f.body.splice(0..0,helper);
    }
    let seed=source.bytes().fold(0xcbf29ce484222325u64,|h,b|(h^u64::from(b)).wrapping_mul(0x100000001b3));
    crate::protect::invert_branches(&mut f.body,seed);
    let pool_expr=Expr::Table(rw.values.into_iter().map(|v| {
        let thunk=Expr::Function(function(vec![],false,vec![Stat::Return(vec![v])]));
        TableItem::Positional(call(name("LF_PROTECT_VIRTUALIZE"),vec![thunk]))
    }).collect());
    Ok(Prepared{function:f,pool_name:pool,pool:pool_expr})
}

impl Rewrite {
    fn literal(&mut self,value:Expr)->Expr {
        let key=match &value {
            Expr::Str(v)=>{let mut k=vec![0];k.extend(v);k},
            Expr::Num(n)=>{let mut k=vec![1];k.extend(n.to_bits().to_le_bytes());k},
            Expr::Bool(v)=>vec![2,*v as u8],Expr::Nil=>vec![3],
            _=>crate::pretty::source_expr(&value).expect("validated constant macro").into_bytes(),
        };
        let value=match value {
            Expr::Str(_)=>call(name("LF_ENCSTR"),vec![value]),
            Expr::Num(_)=>call(name("LF_ENCNUM"),vec![value]),
            _=>value,
        };
        let next=self.values.len();let id=*self.ids.entry(key).or_insert_with(||{self.values.push(value);next});
        call(Expr::Index(Box::new(name(&self.pool)),Box::new(Expr::Num((id+1)as f64))),vec![])
    }
    fn expr(&mut self,e:&mut Expr)->Result<(),String> {
        if let Some((n,args))=crate::macros::as_macro_call(e) {
            match crate::macros::recognize(n,args)? {
                crate::macros::Macro::EncStr(_)|crate::macros::Macro::EncNum(_)=>{*e=self.literal(e.clone());return Ok(());}
                crate::macros::Macro::NoVmVirtualize(f)|crate::macros::Macro::NoVirtualize(f)|crate::macros::Macro::Passthrough(f)=>{*e=Expr::Function(f);return self.expr(e);}
                crate::macros::Macro::Crash=>{
                    *e=crate::macros::crash_call()?;return self.expr(e);
                }
                _=>return Err(format!("{n} cannot be nested inside LF_NOVM_VIRTUALIZE; use an enclosing virtualized function")),
            }
        }
        match e {
            Expr::Nil|Expr::Bool(_)|Expr::Num(_)|Expr::Str(_)=>*e=self.literal(e.clone()),
            Expr::Field(base,key)=>{
                self.expr(base)?;let k=self.literal(Expr::Str(key.as_bytes().to_vec()));
                *e=Expr::Index(base.clone(),Box::new(k));
            }
            Expr::Method(base,key,args)=>{
                self.expr(base)?;for a in args.iter_mut(){self.expr(a)?;}
                let k=self.literal(Expr::Str(key.as_bytes().to_vec()));self.methods=true;
                *e=call(call(name(&self.binder),vec![(**base).clone(),k]),std::mem::take(args));
            }
            Expr::Index(a,b)|Expr::Binop(_,a,b)=>{self.expr(a)?;self.expr(b)?;}
            Expr::Unop(_,v)|Expr::Paren(v)=>self.expr(v)?,
            Expr::Call(f,args)=>{self.expr(f)?;for a in args {self.expr(a)?;}}
            Expr::Function(f)=>self.block(&mut f.body)?,
            Expr::IfElse{cond,then_,else_}|Expr::IfLet{value:cond,then_,else_,..}=>{self.expr(cond)?;self.expr(then_)?;self.expr(else_)?;}
            Expr::Table(items)=>for item in items {
                match item {
                    TableItem::Named(k,v)=>{self.expr(v)?;*item=TableItem::Keyed(self.literal(Expr::Str(k.as_bytes().to_vec())),v.clone());}
                    TableItem::Keyed(k,v)=>{self.expr(k)?;self.expr(v)?;}
                    TableItem::Positional(v)=>self.expr(v)?,
                }
            },
            Expr::Name(_)|Expr::Vararg=>{},
        }
        Ok(())
    }
    fn block(&mut self,b:&mut Block)->Result<(),String> {
        for s in b {
            match s {
                Stat::Local(_,v)|Stat::Return(v)=>for e in v {self.expr(e)?;},
                Stat::LocalFunction(_,f)=>self.block(&mut f.body)?,
                Stat::FunctionDecl{path,method,func}=>{
                    self.block(&mut func.body)?;let mut target=name(&path[0]);
                    for k in path.iter().skip(1).chain(method.iter()) {target=Expr::Index(Box::new(target),Box::new(self.literal(Expr::Str(k.as_bytes().to_vec()))));}
                    *s=Stat::Assign(vec![target],vec![Expr::Function(func.clone())]);
                }
                Stat::Assign(a,b)=>for e in a.iter_mut().chain(b) {self.expr(e)?;},
                Stat::CompoundAssign{target,value,..}=>{self.expr(target)?;self.expr(value)?;},
                Stat::Call(e)=>self.expr(e)?,Stat::Do(b)=>self.block(b)?,
                Stat::If{arms,else_body}=>{for(c,b)in arms {self.expr(c)?;self.block(b)?;}if let Some(b)=else_body{self.block(b)?;}},
                Stat::While{cond,body}|Stat::Repeat{cond,body}=>{self.expr(cond)?;self.block(body)?;},
                Stat::NumericFor{start,end,step,body,..}=>{self.expr(start)?;self.expr(end)?;if let Some(v)=step{self.expr(v)?;}self.block(body)?;},
                Stat::GenericFor{exprs,body,..}=>{for e in exprs{self.expr(e)?;}self.block(body)?;},
                Stat::Line(_)|Stat::Break|Stat::Continue=>{},
            }
        }
        Ok(())
    }
}

/// Keep capture descriptors and an import/write manifest, never application
/// instructions or literal values. The full proto is reference-interpreter only.
pub fn descriptor(original:Proto)->Proto {
    fn imports(p:&Proto,out:&mut BTreeMap<Vec<u8>,bool>) {
        for ins in &p.code {
            let (k,write)=match ins {Insn::GetGlobal{name,..}|Insn::GetGlobalField{name,..}=>(*name,false),Insn::SetGlobal{name,..}=>(*name,true),_=>continue};
            if let Const::Str(n)=&p.consts[k as usize] {*out.entry(n.clone()).or_default()|=write;}
        }
        for child in &p.protos {imports(child,out);}
    }
    let mut names=BTreeMap::new();imports(&original,&mut names);
    let mut stub=Proto::new();stub.num_params=original.num_params;stub.is_vararg=original.is_vararg;
    stub.num_regs=u16::from(original.num_params).max(1);stub.upvals=original.upvals.clone();
    for (n,write) in names {let k=stub.consts.len()as u32;stub.consts.push(Const::Str(n));stub.code.push(Insn::GetGlobal{dst:0,name:k});if write{stub.code.push(Insn::SetGlobal{name:k,src:0});}}
    stub.code.push(Insn::Return{start:0,count:0});stub.reference_body=Some(Box::new(original));stub
}

#[cfg(test)]
mod tests {
    use super::*;
    fn lower(s:&str)->Proto {crate::lower::lower(&crate::parser::parse(s).unwrap()).unwrap()}
    #[test]
    fn source_execution_keeps_captures_methods_and_result_arity() {
        let p=lower("local n=3;local f=LF_NOVM_VIRTUALIZE(function(x,...) local t={value=x};function t:add(a)self.value+=a;return self.value,nil,'tail' end;n+=1;local a,b,c=t:add(n);return a,b,c,select('#',...),function()n+=1;return n end end);local a,b,c,d,g=f(7,nil,2,nil);print(a,b,c,d,g(),n)");
        assert_eq!(crate::vm_ref::run(&p).unwrap(),["11\tnil\ttail\t3\t5\t5"]);
        assert!(p.raw_packs[0].source_obfuscated);
        assert!(!p.raw_packs[0].func_src.contains("tail"));
        assert!(!p.raw_packs[0].func_src.contains("value"));
    }
    #[test]
    fn application_body_is_reference_only_and_constants_are_vm_records() {
        let p=lower("return LF_NOVM_VIRTUALIZE(function(n) local sum=0;for i=1,n do sum+=i*7 end;return sum,'unique-source-secret-7431',false,-0.0 end)");
        let mut flat=Vec::new();crate::emit::flatten(&p,&mut flat);
        let descriptors=flat.iter().filter(|p|p.proto.reference_body.is_some()).collect::<Vec<_>>();
        assert_eq!(descriptors.len(),1);
        let descriptor=descriptors[0].proto;
        assert!(descriptor.protos.is_empty());
        assert!(descriptor.code.iter().all(|i|matches!(i,Insn::GetGlobal{..}|Insn::SetGlobal{..}|Insn::Return{..})));
        assert!(descriptor.reference_body.as_ref().unwrap().code.len()>descriptor.code.len());
        assert!(flat.iter().any(|p|p.proto.consts.iter().any(|c|matches!(c,Const::EncStr(s) if s==b"unique-source-secret-7431"))));
        let source=crate::pretty::styled_pack_open(&p.raw_packs[0],42);
        assert!(!source.contains("unique-source-secret-7431"));
    }
    #[test]
    fn pools_close_before_register_reuse_and_reference_captures_survive_shuffle() {
        let mut p=lower("local a=1;local f=LF_NOVM_VIRTUALIZE(function()a+=2;return 'first',a end);local g=LF_NOVM_VIRTUALIZE(function()a+=3;return 'second',a end);print(f());print(g());print(f())");
        crate::protect::shuffle_registers(&mut p,42);
        assert_eq!(crate::vm_ref::run(&p).unwrap(),["first\t3","second\t6","first\t8"]);
    }
    #[test]
    fn validation_rejects_unsupported_nested_virtualized_functions() {
        for s in ["return LF_NOVM_VIRTUALIZE(3)","return LF_NOVM_VIRTUALIZE()","return LF_NOVM_VIRTUALIZE(function()return LF_PROTECT_VIRTUALIZE(function()end)end)"] {
            assert!(crate::lower::lower(&crate::parser::parse(s).unwrap()).is_err());
        }
        let p=lower("local f=LF_NOVM_VIRTUALIZE(function()return 'alias' end);print(f())");
        assert_eq!(crate::vm_ref::run(&p).unwrap(),["alias"]);
    }
}
