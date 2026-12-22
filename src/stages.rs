//! Merge VM1 into the existing root namespace. It has no constructor or boot.
use crate::ast::{Block,Expr,Stat,TableItem};
use std::collections::{HashMap,HashSet};

fn key(expr:&Expr)->Option<String> {
    match expr {
        Expr::Str(s)=>Some(format!("s{s:?}")),
        Expr::Num(n)=>Some(format!("n{}",n.to_bits())),
        _=>None,
    }
}
fn item_key(item:&TableItem)->Option<String> {
    match item {TableItem::Named(n,_)=>key(&Expr::Str(n.as_bytes().to_vec())),TableItem::Keyed(k,_)=>key(k),_=>None}
}

pub fn merge(
    stage:&str, vm1_field:&str, payload_field:&str, substring_field:&str,
    span:(usize,usize), reuse:&HashMap<String,String>, mut fresh:impl FnMut()->String,
)->Result<Vec<String>,String> {
    let canonical=crate::parser::unique_generated_locals(stage,0x6175_3a2f)?;
    let source=crate::parser::parse(&canonical)?;
    let Some(Stat::Return(values))=source.first() else {return Err("VM1 has no return expression".into())};
    let Expr::Call(kick,_) = &values[0] else {return Err("VM1 has no runner call".into())};
    let Expr::Method(ctor,boot,_) = &**kick else {return Err("VM1 has no bootstrap method".into())};
    let Expr::Call(_,args) = &**ctor else {return Err("VM1 has no constructor".into())};
    let Expr::Table(items)=&args[0] else {return Err("VM1 constructor is not a table".into())};
    let boot_key=key(&Expr::Str(boot.as_bytes().to_vec())).unwrap();
    let mut receiver_names=HashSet::new();
    let mut fields=HashMap::new();
    let mut retained=Vec::new();
    let mut entry=None;
    for item in items {
        let old=item_key(item).ok_or("unsupported VM1 member key")?;
        let value=match item {TableItem::Named(_,v)|TableItem::Keyed(_,v)=>v,_=>unreachable!()};
        if let Expr::Function(f)=value {
            if let Some(name)=f.params.first() {receiver_names.insert(name.clone());}
        }
        if old==boot_key {
            let Expr::Function(f)=value else {return Err("VM1 entry is not a function".into())};
            entry=Some(f.clone());continue;
        }
        // The encrypted VM1 import records address these slots dynamically.
        // Keep their numeric ABI; only VM1's private static slots are remapped.
        if let TableItem::Keyed(Expr::Num(slot),_)=item {
            if *slot>=1000.0 && matches!(value,Expr::Name(_)|Expr::Field(..)) {
                retained.push((format!("[{}]",*slot as u32),value.clone()));
                continue;
            }
        }
        let shared=if matches!(value,Expr::Name(_)|Expr::Field(..)) {
            reuse.get(&crate::pretty::render_expr(value)?).cloned()
        } else {None};
        let name=shared.clone().unwrap_or_else(&mut fresh);
        fields.insert(old,name.clone());
        if shared.is_none() {retained.push((name,value.clone()));}
    }
    let mut entry=entry.ok_or("VM1 boot function was not found")?;
    let receiver=entry.params.first().ok_or("VM1 entry has no receiver")?.clone();
    entry.params.truncate(1);
    // Discard the nested boot's ticket check; the single outer BOOT checks it.
    if entry.body.len()<3 || !matches!(entry.body[0],Stat::Local(..)) || !matches!(entry.body[1],Stat::If{..}) {
        return Err("VM1 boot ticket prefix changed".into());
    }
    entry.body.drain(..2);
    let Some(Stat::Return(values))=entry.body.last_mut() else {return Err("VM1 runner return is missing".into())};
    if values.len()!=1 {return Err("VM1 runner return is ambiguous".into());}
    values[0]=Expr::Call(Box::new(values[0].clone()),Vec::new());
    entry.body.insert(0,Stat::Call(Expr::Call(Box::new(Expr::Name(crate::bootflow::VM1_MARKER.into())),Vec::new())));
    let payload=Expr::Call(Box::new(Expr::Field(Box::new(Expr::Name(receiver.clone())),substring_field.into())),vec![
        Expr::Field(Box::new(Expr::Name(receiver)),payload_field.into()),Expr::Num(span.0 as f64),Expr::Num(span.1 as f64),
    ]);
    retained.push((vm1_field.into(),Expr::Function(entry)));
    let mut entries=Vec::new();
    for (name,mut value) in retained {
        rewrite_expr(&mut value,&receiver_names,&mut fields,&payload,&mut fresh);
        let source=crate::pretty::render_expr(&value)?;
        let (tokens,spans)=crate::lexer::lex_spanned(&source).map_err(|e|e.to_string())?;
        let mut multiline=String::new();let mut copied=0;
        for (token,span)in tokens.iter().zip(spans) {
            if token.is_sym(";") {multiline.push_str(&source[copied..span.end]);multiline.push('\n');copied=span.end;}
        }
        multiline.push_str(&source[copied..]);
        entries.push(format!("{name}={multiline}"));
    }
    Ok(entries)
}

fn rewrite_expr(e:&mut Expr, receivers:&HashSet<String>, fields:&mut HashMap<String,String>, payload:&Expr, fresh:&mut impl FnMut()->String) {
    if matches!(e,Expr::Name(n) if n=="StageCipherData") {*e=payload.clone();return;}
    match e {
        Expr::Field(base,name)|Expr::Method(base,name,_) if matches!(&**base,Expr::Name(n) if receivers.contains(n))=>{
            let old=key(&Expr::Str(name.as_bytes().to_vec())).unwrap();
            let new=fields.entry(old).or_insert_with(&mut *fresh).clone();*name=new;
        }
        Expr::Index(base,k) if matches!(&**base,Expr::Name(n) if receivers.contains(n))=>{
            let private=matches!(&**k,Expr::Str(_)) || matches!(&**k,Expr::Num(n) if *n<1000.0);
            if private {
                if let Some(old)=key(k) {let new=fields.entry(old).or_insert_with(&mut *fresh).clone();*e=Expr::Field(base.clone(),new);}
            }
        }
        _=>{},
    }
    match e {
        Expr::Function(f)=>rewrite_block(&mut f.body,receivers,fields,payload,fresh),
        Expr::Index(a,b)|Expr::Binop(_,a,b)=>{rewrite_expr(a,receivers,fields,payload,fresh);rewrite_expr(b,receivers,fields,payload,fresh);},
        Expr::Field(a,_)|Expr::Unop(_,a)|Expr::Paren(a)=>rewrite_expr(a,receivers,fields,payload,fresh),
        Expr::Call(a,args)|Expr::Method(a,_,args)=>{rewrite_expr(a,receivers,fields,payload,fresh);for arg in args {rewrite_expr(arg,receivers,fields,payload,fresh);}},
        Expr::Table(items)=>for item in items {match item {TableItem::Positional(v)|TableItem::Named(_,v)=>rewrite_expr(v,receivers,fields,payload,fresh),TableItem::Keyed(k,v)=>{rewrite_expr(k,receivers,fields,payload,fresh);rewrite_expr(v,receivers,fields,payload,fresh);}}},
        Expr::IfElse{cond,then_,else_}|Expr::IfLet{value:cond,then_,else_,..}=>for expr in [cond,then_,else_] {rewrite_expr(expr,receivers,fields,payload,fresh);},
        _=>{},
    }
}
fn rewrite_block(b:&mut Block,r:&HashSet<String>,m:&mut HashMap<String,String>,p:&Expr,fresh:&mut impl FnMut()->String) {
    for s in b {
        match s {
            Stat::Local(_,v)|Stat::Return(v)=>for e in v {rewrite_expr(e,r,m,p,fresh);},
            Stat::LocalFunction(_,f)|Stat::FunctionDecl{func:f,..}=>rewrite_block(&mut f.body,r,m,p,fresh),
            Stat::Assign(a,b)=>for e in a.iter_mut().chain(b) {rewrite_expr(e,r,m,p,fresh);},
            Stat::CompoundAssign{target,value,..}=>{rewrite_expr(target,r,m,p,fresh);rewrite_expr(value,r,m,p,fresh);},
            Stat::Call(e)=>rewrite_expr(e,r,m,p,fresh),Stat::Do(b)=>rewrite_block(b,r,m,p,fresh),
            Stat::If{arms,else_body}=>{for(e,b)in arms {rewrite_expr(e,r,m,p,fresh);rewrite_block(b,r,m,p,fresh);}if let Some(b)=else_body {rewrite_block(b,r,m,p,fresh);}},
            Stat::While{cond,body}|Stat::Repeat{cond,body}=>{rewrite_expr(cond,r,m,p,fresh);rewrite_block(body,r,m,p,fresh);},
            Stat::NumericFor{start,end,step,body,..}=>{rewrite_expr(start,r,m,p,fresh);rewrite_expr(end,r,m,p,fresh);if let Some(e)=step {rewrite_expr(e,r,m,p,fresh);}rewrite_block(body,r,m,p,fresh);},
            Stat::GenericFor{exprs,body,..}=>{for e in exprs {rewrite_expr(e,r,m,p,fresh);}rewrite_block(body,r,m,p,fresh);},
            _=>{},
        }
    }
}
