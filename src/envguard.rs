//! Stage/native-pack environment guards, installed through the single root.
use crate::ast::{Block,Expr,Stat,TableItem};
use std::collections::{BTreeMap,HashSet};

pub(crate) const VM_MARKER:&str="__LF_STAGE_ENV";
pub(crate) const NATIVE_MARKER:&str="__LF_NATIVE_ENV";

fn path(e:&Expr)->Option<String> {
    match e {Expr::Name(n)=>Some(n.clone()),Expr::Field(a,n)=>Some(format!("{}.{n}",path(a)?)),_=>None}
}
fn value(item:&mut TableItem)->&mut Expr {
    match item {TableItem::Named(_,v)|TableItem::Keyed(_,v)|TableItem::Positional(v)=>v}
}

pub(crate) fn apply(tree:&mut Block,seed:u64,phase_tables:&[String])->Result<(),String> {
    let original=crate::pretty::render_block(tree)?;
    let Some(Stat::Return(v))=tree.first_mut() else {return Err("stage guard needs root return".into())};
    let Expr::Call(kick,_) = &mut v[0] else {return Err("stage guard needs root invocation".into())};
    let Expr::Method(ctor,_,_) = &mut **kick else {return Err("stage guard needs root boot".into())};
    let Expr::Call(_,args)=&mut **ctor else {return Err("stage guard needs root constructor".into())};
    let Expr::Table(items)=&mut args[0] else {return Err("stage guard needs root table".into())};
    let native_key=|global:&str|items.iter().find_map(|i|match i {
        TableItem::Named(n,Expr::Name(g)) if g==global=>Some(n.clone()),_=>None,
    }).ok_or_else(||format!("missing root capture for {global}"));
    let sf=native_key("setfenv")?;let sm=native_key("setmetatable")?;
    let needs_gate=original.contains(crate::guestenv::MARKER);
    let gf=if needs_gate{Some(native_key("getfenv")?)}else{None};
    let mut prefix="__ScopedEnv".to_string();
    while original.contains(&prefix) {prefix.push('_');}
    let installer=format!("{prefix}Install");
    let selector=format!("{prefix}Select");let registry=format!("{prefix}Grants");let serial=format!("{prefix}Serial");
    let root_keys:HashSet<_>=items.iter().filter_map(|i|if let TableItem::Named(n,_)=i {Some(n.clone())} else {None}).collect();
    let mut captures=BTreeMap::<String,String>::new();
    for item in items.iter() {
        if let TableItem::Named(n,v)=item {if let Some(p)=path(v) {captures.entry(p).or_insert(n.clone());}}
    }
    let mut additions=Vec::new();
    let mut root_functions=Vec::new();
    for item in items.iter_mut() {
        let is_phase=matches!(item,TableItem::Named(n,_) if phase_tables.contains(n));
        match value(item) {
            Expr::Function(f)=>root_functions.push(f),
            Expr::Table(records) if is_phase=>for record in records {
                if let Expr::Table(fields)=value(record) {
                    if let Some(TableItem::Positional(Expr::Function(f)))=fields.first_mut() {root_functions.push(f);}
                }
            },
            _=>{},
        }
    }
    for f in root_functions {
        let Some(receiver)=f.params.first().cloned() else {continue};
        // IO adapters receive an input string/buffer as their first argument.
        let mut root_receiver=false;
        crate::compact::block(&mut f.body,&mut |e|match e {
            Expr::Field(base,n)|Expr::Method(base,n,_) if matches!(&**base,Expr::Name(v) if v==&receiver) && root_keys.contains(n)=>root_receiver=true,
            Expr::Index(base,_) if matches!(&**base,Expr::Name(v) if v==&receiver)=>root_receiver=true,
            _=>{},
        });
        if !root_receiver {continue;}
        crate::compact::block(&mut f.body,&mut |e| {
            if let Expr::Field(base,field)=e {
                if matches!(&**base,Expr::Name(n) if n=="buffer") {
                    let p=format!("buffer.{field}");
                    let key=if let Some(key)=captures.get(&p) {key.clone()} else {
                        let key=format!("{prefix}Buffer{}",captures.len());
                        captures.insert(p,key.clone());additions.push(TableItem::Named(key.clone(),e.clone()));key
                    };
                    *e=Expr::Field(Box::new(Expr::Name(receiver.clone())),key);
                }
            }
            if let Expr::Call(c,args)=e {
                if matches!(&**c,Expr::Name(n) if n==crate::guestenv::MARKER) {
                    *e=Expr::Method(Box::new(Expr::Name(receiver.clone())),selector.clone(),std::mem::take(args));return;
                }
                if matches!(&**c,Expr::Name(n) if n==VM_MARKER || n==NATIVE_MARKER) {
                    *e=Expr::Method(Box::new(Expr::Name(receiver.clone())),installer.clone(),std::mem::take(args));
                }
            }
        });
    }
    // Decode private guard keys once. Do not leave recognizable metamethod names
    // or the lock sentinel in the generated constant pool or named table fields.
    let mut capture=|path:&str|->String {
        if let Some(key)=captures.get(path) {return key.clone();}
        let key=format!("{prefix}Api{}",captures.len());
        let mut parsed=crate::parser::parse(&format!("return {path}")).expect("static builtin path");
        let Stat::Return(v)=parsed.remove(0) else {unreachable!()};
        additions.push(TableItem::Named(key.clone(),v.into_iter().next().unwrap()));
        captures.insert(path.into(),key.clone());key
    };
    let char_fn=capture("string.char");let xor_fn=capture("bit32.bxor");let concat_fn=capture("table.concat");
    let cache=format!("{prefix}Keys");
    let mut rng=crate::emit::Rng::new(seed^0x4e7b_98a2_103d_6fc1);
    let mut encoded=Vec::new();let mut masks=Vec::new();
    let mut texts=vec!["__index","__newindex","__metatable","The metatable is locked"];
    if needs_gate{texts.extend(["__mode","k"]);}
    for text in texts {
        let mask=rng.next()%256;masks.push(mask.to_string());
        let bytes=text.bytes().enumerate().map(|(i,b)|(u64::from(b)^((mask+(i as u64+1)*37)%256)).to_string()).collect::<Vec<_>>().join(",");
        encoded.push(format!("{{{bytes}}}"));
    }
    let s=format!("{prefix}Root");let f=format!("{prefix}Function");let g=format!("{prefix}Latch");let flag=format!("{prefix}Flag");
    let mut order=vec![0usize,1,2];rng.shuffle(&mut order);
    let targets=order.iter().map(|i|format!("Trap[Keys[{}]]",i+1)).collect::<Vec<_>>().join(",");
    let values=order.iter().map(|i|if *i==2 {"Keys[4]".to_string()} else if needs_gate {if *i==0{"ReadGrant".into()}else{"WriteGrant".into()}}else{flag.clone()}).collect::<Vec<_>>().join(",");
    let encoded=encoded.join(",");let masks=masks.join(",");
    let grant=if let Some(gf)=&gf {
        let start=rng.next() as u32;let step=(rng.next() as u32)|1;
        format!(r#"local Grants={s}.{registry}
if not Grants then Grants={s}.{sm}({{}},{{[Keys[5]]=Keys[6]}});{s}.{registry}=Grants end
local Serial=(({s}.{serial} or {start})+{step})%4294967296;{s}.{serial}=Serial
local Grant={{Serial,false}};local RealEnvironment={s}.{gf}(0)
local function ReadGrant(_,Key)
 if Grant[2] and Key==Grant[1] then Grant[2]=false;Grant[1]=(Grant[1]+{step})%4294967296;return RealEnvironment end
 return {flag}()
end
local function WriteGrant(_,Key,Value)
 if not Grant[2] and Key==Grant[1] and Value==Key then Grant[2]=true;return end
 return {flag}()
end
"#)
    }else{String::new()};
    let register=if needs_gate{"Grants[Environment]=Grant"}else{""};
    let code=format!(r#"function({s},{f},{g})
local Keys={s}.{cache}
if not Keys then
 Keys={{}};local Encoded,Masks={{{encoded}}},{{{masks}}}
 local Char,Xor,Concat={s}.{char_fn},{s}.{xor_fn},{s}.{concat_fn}
 for Row=1,#Encoded do local Bytes,Parts=Encoded[Row],{{}};for Index=1,#Bytes do Parts[Index]=Char(Xor(Bytes[Index],(Masks[Row]+Index*37)%256)) end;Keys[Row]=Concat(Parts) end
 {s}.{cache}=Keys
end
local function {flag}() {g}[1]=true;while true do end end
{grant}
local Trap={{}};{targets}={values}
local Environment={s}.{sm}({{}},Trap)
{register}
{s}.{sf}({f},Environment)
return {f}
end"#);
    let mut definition=crate::parser::parse(&format!("return {code}"))?;
    let Stat::Return(v)=definition.remove(0) else {unreachable!()};
    additions.push(TableItem::Named(installer,v.into_iter().next().unwrap()));
    if let Some(gf)=gf {
        let code=format!(r#"return function(R,F)
 if F~=R.{gf} then return F end
 local E=R.{gf}(2);local Grants=R.{registry};local Grant=Grants and Grants[E]
 if not Grant then return F end
 return function(...) local Key=Grant[1];E[Key]=Key;return E[Key] end
end"#);
        let mut parsed=crate::parser::parse(&code)?;let Stat::Return(v)=parsed.remove(0)else{unreachable!()};
        additions.push(TableItem::Named(selector,v.into_iter().next().unwrap()));
    }
    items.extend(additions);
    Ok(())
}
