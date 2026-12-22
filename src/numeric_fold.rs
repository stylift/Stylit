//! Literal numeric propagation only. Writes anywhere conservatively exclude a
//! spelling, even across shadowed scopes; native/protection macros are barriers.
use crate::ast::{Block,Expr,Stat,TableItem};
use std::collections::{HashMap,HashSet};

fn expr_writes(e:&Expr,w:&mut HashSet<String>) {
    match e {
        Expr::Function(f)=>writes(&f.body,w),
        Expr::Index(a,b)|Expr::Binop(_,a,b)=>{expr_writes(a,w);expr_writes(b,w);},
        Expr::Field(a,_)|Expr::Unop(_,a)|Expr::Paren(a)=>expr_writes(a,w),
        Expr::Call(a,v)|Expr::Method(a,_,v)=>{expr_writes(a,w);for e in v{expr_writes(e,w);}},
        Expr::Table(v)=>for i in v{match i{TableItem::Keyed(k,v)=>{expr_writes(k,w);expr_writes(v,w);},TableItem::Named(_,v)|TableItem::Positional(v)=>expr_writes(v,w)}},
        Expr::IfElse{cond,then_,else_}|Expr::IfLet{value:cond,then_,else_,..}=>for e in [cond,then_,else_]{expr_writes(e,w);},
        _=>{},
    }
}
fn writes(b:&Block,w:&mut HashSet<String>) {
    for s in b {match s {
        Stat::Assign(targets,v)=>{for e in targets{if let Expr::Name(n)=e{w.insert(n.clone());}expr_writes(e,w);}for e in v{expr_writes(e,w);}},
        Stat::CompoundAssign{target,value,..}=>{if let Expr::Name(n)=target{w.insert(n.clone());}expr_writes(target,w);expr_writes(value,w);},
        Stat::Local(_,v)|Stat::Return(v)=>for e in v{expr_writes(e,w);},
        Stat::LocalFunction(_,f)=>writes(&f.body,w),
        Stat::FunctionDecl{path,func,..}=>{if let Some(n)=path.first(){w.insert(n.clone());}writes(&func.body,w);},
        Stat::Call(e)=>expr_writes(e,w),
        Stat::Do(b)=>writes(b,w),
        Stat::If{arms,else_body}=>{for(e,b)in arms{expr_writes(e,w);writes(b,w);}if let Some(b)=else_body{writes(b,w);}},
        Stat::While{cond,body}|Stat::Repeat{cond,body}=>{expr_writes(cond,w);writes(body,w);},
        Stat::NumericFor{var,start,end,step,body}=>{w.insert(var.clone());expr_writes(start,w);expr_writes(end,w);if let Some(e)=step{expr_writes(e,w);}writes(body,w);},
        Stat::GenericFor{vars,exprs,body}=>{w.extend(vars.iter().cloned());for e in exprs{expr_writes(e,w);}writes(body,w);},
        _=>{},
    }}
}
fn expr(e:&mut Expr,env:&HashMap<String,f64>,w:&HashSet<String>) {
    if let Expr::Name(n)=e {if let Some(v)=env.get(n){*e=Expr::Num(*v);}return;}
    // Never rewrite macro arguments or native functions after their literal
    // protection pass, and never weaken LF_ENCNUM's protected constant kind.
    if matches!(e,Expr::Call(f,_) if matches!(&**f,Expr::Name(n) if crate::macros::is_macro_name(n))){return;}
    match e {
        Expr::Function(f)=>{let mut scope=env.clone();for p in &f.params{scope.remove(p);}block(&mut f.body,&mut scope,w);},
        Expr::Index(a,b)|Expr::Binop(_,a,b)=>{expr(a,env,w);expr(b,env,w);},
        Expr::Field(a,_)|Expr::Unop(_,a)|Expr::Paren(a)=>expr(a,env,w),
        Expr::Call(a,v)|Expr::Method(a,_,v)=>{expr(a,env,w);for e in v{expr(e,env,w);}},
        Expr::Table(v)=>for i in v{match i{TableItem::Keyed(k,v)=>{expr(k,env,w);expr(v,env,w);},TableItem::Named(_,v)|TableItem::Positional(v)=>expr(v,env,w)}},
        Expr::IfElse{cond,then_,else_}=>for e in [cond,then_,else_]{expr(e,env,w);},
        Expr::IfLet{name,value,then_,else_}=>{
            expr(value,env,w);let mut scope=env.clone();scope.remove(name);
            expr(then_,&scope,w);expr(else_,env,w);
        },
        _=>{},
    }
    if matches!(e,Expr::Binop(..)|Expr::Unop(..)|Expr::Paren(..)) {
        if let Some(n)=crate::lower::literal_number(e){*e=Expr::Num(n);}
    }
}
fn block(b:&mut Block,env:&mut HashMap<String,f64>,w:&HashSet<String>) {
    for s in b {match s {
        Stat::Local(names,values)=>{
            for e in values.iter_mut(){expr(e,env,w);}
            for (i,n) in names.iter().enumerate(){env.remove(n);if !w.contains(n){if let Some(Expr::Num(v))=values.get(i){env.insert(n.clone(),*v);}}}
        },
        Stat::LocalFunction(n,f)=>{env.remove(n);let mut scope=env.clone();for p in &f.params{scope.remove(p);}block(&mut f.body,&mut scope,w);},
        Stat::FunctionDecl{func,..}=>{let mut scope=env.clone();for p in &func.params{scope.remove(p);}block(&mut func.body,&mut scope,w);},
        Stat::Assign(targets,v)=>{for e in v{expr(e,env,w);}for e in targets{if !matches!(e,Expr::Name(_)){expr(e,env,w);}}},
        Stat::CompoundAssign{target,value,..}=>{if !matches!(target,Expr::Name(_)){expr(target,env,w);}expr(value,env,w);},
        Stat::Return(v)=>for e in v{expr(e,env,w);},
        Stat::Call(e)=>expr(e,env,w),
        Stat::Do(b)=>block(b,&mut env.clone(),w),
        Stat::If{arms,else_body}=>{for(e,b)in arms{expr(e,env,w);block(b,&mut env.clone(),w);}if let Some(b)=else_body{block(b,&mut env.clone(),w);}},
        Stat::While{cond,body}=>{expr(cond,env,w);block(body,&mut env.clone(),w);},
        Stat::Repeat{body,cond}=>{let mut scope=env.clone();block(body,&mut scope,w);expr(cond,&scope,w);},
        Stat::NumericFor{var,start,end,step,body}=>{expr(start,env,w);expr(end,env,w);if let Some(e)=step{expr(e,env,w);}let mut scope=env.clone();scope.remove(var);block(body,&mut scope,w);},
        Stat::GenericFor{vars,exprs,body}=>{for e in exprs{expr(e,env,w);}let mut scope=env.clone();for n in vars{scope.remove(n);}block(body,&mut scope,w);},
        _=>{},
    }}
}
fn remove_unused(b:&mut Block,used:&HashSet<String>) {
    b.retain(|s|!matches!(s,Stat::Local(n,v) if n.len()==v.len() && !n.is_empty() && n.iter().all(|n|!used.contains(n)) && v.iter().all(|v|matches!(v,Expr::Num(_)))));
    // Recurse through ordinary scopes/functions; macros remain untouched.
    for s in b {match s {
        Stat::LocalFunction(_,f)|Stat::FunctionDecl{func:f,..}=>remove_unused(&mut f.body,used),
        Stat::Do(b)|Stat::While{body:b,..}|Stat::Repeat{body:b,..}|Stat::NumericFor{body:b,..}|Stat::GenericFor{body:b,..}=>remove_unused(b,used),
        Stat::If{arms,else_body}=>{for(_,b)in arms{remove_unused(b,used);}if let Some(b)=else_body{remove_unused(b,used);}},
        _=>{},
    }}
}
pub fn apply(b:&mut Block) {
    let mut forbidden=HashSet::new();writes(b,&mut forbidden);
    block(b,&mut HashMap::new(),&forbidden);
    let mut used=HashSet::new();crate::compact::block(b,&mut |e|if let Expr::Name(n)=e{used.insert(n.clone());});
    used.extend(forbidden);
    remove_unused(b,&used);
}

#[cfg(test)]
mod tests {
    #[test]
    fn propagation_respects_mutations_shadowing_and_effect_order() {
        for (source,expected) in [
            ("local a=3;do local a=9;print(a)end;print(a)",vec!["9","3"]),
            ("local a=3;local function read()return a end;print(read())",vec!["3"]),
            ("local a=3;local function set()a=7 end;set();print(a)",vec!["7"]),
            ("local a=0;for i=1,3 do print(a);a+=1 end",vec!["0","1","2"]),
            ("local a,b=2,5;a,b=b,a;print(a,b)",vec!["5\t2"]),
            ("local published=0;local saved=published;function published()return 8 end;print(published(),saved)",vec!["8\t0"]),
            ("local a=7;local function f()a=20;return 1 end;print(a+f(),a);a=7;a=a+f();print(a)",vec!["8\t20","8"]),
            ("local a=3;repeat local a=9;print(a)until a==9;print(a)",vec!["9","3"]),
            ("local t={n=3};function t:read(v)return self.n+v end;local saved=t;local function arg()t={n=99};return 4 end;print(saved:read(arg()))",vec!["7"]),
        ] {
            let p=crate::lower::lower(&crate::parser::parse(source).unwrap()).unwrap();
            assert_eq!(crate::vm_ref::run(&p).unwrap(),expected, "{source}");
        }
    }
    #[test]
    fn protected_macros_and_native_captures_are_barriers() {
        let mut b=crate::parser::parse("local n=17;local f=LF_NO_VIRTUALIZE(function()return n+3 end);print(f(),LF_ENCNUM(19))").unwrap();
        let original=b.clone();
        super::apply(&mut b);
        assert_eq!(b[1],original[1]);
        assert_eq!(b[2],original[2]);
        let p=crate::lower::lower(&b).unwrap();
        assert!(p.consts.iter().any(|c|matches!(c,crate::ir::Const::EncNum(n) if *n==19.0)));
    }
    #[test]
    fn arithmetic_folds_preserve_signed_zero_and_leave_nan_and_finite_pow() {
        let value=|s:&str| {
            let b=crate::parser::parse(&format!("return {s}")).unwrap();
            let crate::ast::Stat::Return(v)=&b[0] else{unreachable!()};
            crate::lower::literal_number(&v[0])
        };
        assert_eq!(value("-(0/7)").unwrap().to_bits(),(-0.0f64).to_bits());
        assert_eq!(value("1/0"),Some(f64::INFINITY));
        assert_eq!(value("12387^12873"),Some(f64::INFINITY));
        assert_eq!(value("0/0"),None);
        assert_eq!(value("2^3"),None);
        assert_eq!(value("2^1024"),None);
        assert_eq!(value("call()+1"),None);
    }
}
