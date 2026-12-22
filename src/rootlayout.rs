//! Generated helper words and cold root fields. Guest constant records, decoder
//! permits and metatable boot tickets are deliberately left intact.
use crate::ast::{Block,Expr,Func,Stat,TableItem};
use crate::emit::Rng;
use std::collections::{BTreeSet,HashMap,HashSet};

fn constructor(tree:&mut Block)->Result<&mut Vec<Expr>,String> {
    let Some(Stat::Return(v))=tree.iter_mut().find(|s|matches!(s,Stat::Return(_))) else {return Err("missing layout return".into())};
    let Expr::Call(kick,_)=&mut v[0] else {return Err("missing layout invocation".into())};
    let Expr::Method(ctor,_,_)=&mut **kick else {return Err("missing layout boot".into())};
    let Expr::Call(_,args)=&mut **ctor else {return Err("missing layout constructor".into())};
    Ok(args)
}
fn value(item:&mut TableItem)->&mut Expr {
    match item {TableItem::Named(_,v)|TableItem::Keyed(_,v)|TableItem::Positional(v)=>v}
}
// Only known root methods and the boot router's lifted records own a root
// parameter. Never infer this from an arbitrary guest function's argument.
fn functions(items:&mut [TableItem],phases:&[String],mut visit:impl FnMut(&mut Func)) {
    for item in items {
        let phase=matches!(item,TableItem::Named(n,_) if phases.contains(n));
        match value(item) {
            Expr::Function(f)=>visit(f),
            Expr::Table(records) if phase=>for record in records {
                if let Expr::Table(fields)=value(record) {
                    if let Some(TableItem::Positional(Expr::Function(f)))=fields.first_mut() {visit(f);}
                }
            },
            _=>{},
        }
    }
}
fn root_read(f:&mut Func,keys:&HashSet<String>)->bool {
    let Some(receiver)=f.params.first() else {return false};
    let mut found=false;
    crate::compact::block(&mut f.body,&mut |e|if let Expr::Field(base,k)|Expr::Method(base,k,_)=e {
        if matches!(&**base,Expr::Name(n) if n==receiver) && keys.contains(k) {found=true;}
    });found
}
fn helper_word(bytes:&[u8])->bool {
    matches!(bytes,b"table"|b"number"|b"function"|b"string"|b"boolean"|b"nil"|b"thread"|b"userdata"|b"buffer"|b"vector")
}
fn long_literal(text:&str)->String {
    let mut eq="=".to_string();while text.contains(&format!("]{eq}]")){eq.push('=');}
    format!("[{eq}[{text}]{eq}]")
}

fn replace_scrub(block:&mut Block,receiver:&str,transport:&str,load:Option<&str>,slices:&[(usize,usize)]) {
    let mut i=0;
    while i<block.len() {
        if matches!(&block[i],Stat::Call(Expr::Call(c,args)) if matches!(&**c,Expr::Name(n) if n=="__LF_SCRUB_TRANSPORT") && args.is_empty()) {
            let mut replacement=Vec::new();
            if let Some(load)=load {
                for &(start,end) in slices {
                    replacement.push(Stat::Call(Expr::Method(
                        Box::new(Expr::Name(receiver.into())),
                        load.into(),
                        vec![Expr::Num(start as f64),Expr::Num(end as f64)],
                    )));
                }
            }
            replacement.push(Stat::Assign(
                vec![Expr::Field(Box::new(Expr::Name(receiver.into())),transport.into())],
                vec![Expr::Nil],
            ));
            let n=replacement.len();
            block.splice(i..=i,replacement);
            i+=n;
            continue;
        }
        match &mut block[i] {
            Stat::If{arms,else_body}=>{for(_,b)in arms{replace_scrub(b,receiver,transport,load,slices);}if let Some(b)=else_body{replace_scrub(b,receiver,transport,load,slices);}},
            Stat::Do(b)|Stat::While{body:b,..}|Stat::Repeat{body:b,..}|Stat::NumericFor{body:b,..}|Stat::GenericFor{body:b,..}=>replace_scrub(b,receiver,transport,load,slices),
            _=>{},
        }
        i+=1;
    }
}

/// Append small, non-secret VM words to the existing transport, with randomized
/// spacing/order. Absolute slice boundaries leave every encrypted section as-is.
/// Each helper captures its needed words once; the shared cache slices lazily.
pub(crate) fn pack_words(tree:&mut Block,payloads:&mut [(String,String)],phases:&[String],seed:u64)->Result<(),String> {
    let original=crate::pretty::render_block(tree)?;
    let args=constructor(tree)?;
    let Expr::Table(items)=&mut args[0] else {return Err("missing layout root".into())};
    let Some((transport,payload))=items.iter().find_map(|i|match i {
        TableItem::Named(k,Expr::Name(n))=>payloads.iter().position(|(p,_)|p==n).map(|p|(k.clone(),p)),_=>None,
    }) else {return Ok(())};
    let keys=items.iter().filter_map(|i|if let TableItem::Named(k,_)=i {Some(k.clone())}else{None}).collect();
    let mut words=BTreeSet::new();
    functions(items,phases,|f|if root_read(f,&keys) {
        crate::compact::block(&mut f.body,&mut |e|if let Expr::Str(s)=e {if helper_word(s){words.insert(s.clone());}});
    });
    if words.is_empty(){
        functions(items,phases,|f|if let Some(receiver)=f.params.first().cloned() {
            replace_scrub(&mut f.body,&receiver,&transport,None,&[]);
        });
        return Ok(());
    }
    let tokens=crate::lexer::lex(&payloads[payload].1).map_err(|e|e.to_string())?;
    let crate::token::Tok::LongStr(text)=&tokens[0].tok else {return Err("layout transport is not raw".into())};
    let mut text=String::from_utf8(text.clone()).map_err(|_|"layout transport must be ASCII")?;
    let mut prefix="__HelperWords".to_string();while original.contains(&prefix){prefix.push('_');}
    let cache=format!("{prefix}Cache");let load=format!("{prefix}Load");
    let sub=items.iter().find_map(|i|match i {
        TableItem::Named(k,Expr::Field(b,n)) if n=="sub" && matches!(&**b,Expr::Name(n) if n=="string")=>Some(k.clone()),_=>None,
    }).unwrap_or_else(||format!("{prefix}Sub"));
    if !items.iter().any(|i|matches!(i,TableItem::Named(k,_) if k==&sub)) {
        items.push(TableItem::Named(sub.clone(),Expr::Field(Box::new(Expr::Name("string".into())),"sub".into())));
    }
    let mut rng=Rng::new(seed^0x95a8_c134_37b6_02df);
    let mut words=words.into_iter().collect::<Vec<_>>();rng.shuffle(&mut words);
    let mut slices=HashMap::new();
    let mut slice_list=Vec::new();
    for word in words {
        for _ in 0..(rng.next()%7+2){text.push((b'a'+(rng.next()%26) as u8) as char);}
        let start=text.len()+1;text.push_str(std::str::from_utf8(&word).unwrap());
        slices.insert(word,(start,text.len()));
        slice_list.push((start,text.len()));
    }
    for _ in 0..7 {text.push((b'a'+(rng.next()%26) as u8) as char);}
    payloads[payload].1=long_literal(&text);
    let mut serial=0;
    functions(items,phases,|f| {
        if !root_read(f,&keys){return;}
        let receiver=f.params[0].clone();let mut used=BTreeSet::new();
        crate::compact::block(&mut f.body,&mut |e|if let Expr::Str(s)=e {if slices.contains_key(s){used.insert(s.clone());}});
        let mut aliases=HashMap::new();let mut names=Vec::new();let mut values=Vec::new();
        for word in used {
            let name=format!("{prefix}Value{serial}");serial+=1;
            let (start,end)=slices[&word];
            values.push(Expr::Method(Box::new(Expr::Name(receiver.clone())),load.clone(),vec![Expr::Num(start as f64),Expr::Num(end as f64)]));
            names.push(name.clone());aliases.insert(word,name);
        }
        crate::compact::block(&mut f.body,&mut |e|if let Expr::Str(s)=e {if let Some(n)=aliases.get(s){*e=Expr::Name(n.clone());}});
        if !names.is_empty(){f.body.insert(0,Stat::Local(names,values));}
        replace_scrub(&mut f.body,&receiver,&transport,Some(&load),&slice_list);
    });
    let code=format!("return function(R,A,B) local C=R.{cache};local V=C[A];if V==nil then V=R.{sub}(R.{transport},A,B);C[A]=V end;return V end");
    let mut parsed=crate::parser::parse(&code)?;let Stat::Return(mut v)=parsed.remove(0) else {unreachable!()};
    items.push(TableItem::Named(load,v.remove(0)));items.push(TableItem::Named(cache,Expr::Table(vec![])));
    Ok(())
}

/// Split cold constructors between root and metatable, without an __index hook
/// or a wrapper call. A method obtains its metadata once and keeps normal direct
/// field reads thereafter. Captured library APIs stay on the root's fast path.
pub(crate) fn split_fields(tree:&mut Block,phases:&[String],boot:&str,seed:u64)->Result<(),String> {
    let original=crate::pretty::render_block(tree)?;
    let args=constructor(tree)?;
    let [Expr::Table(items),Expr::Table(meta)]=&mut args[..] else {return Err("layout needs two plain constructor tables".into())};
    let Some(gm)=items.iter().find_map(|i|match i {TableItem::Named(k,Expr::Name(n)) if n=="getmetatable"=>Some(k.clone()),_=>None}) else {return Ok(())};
    let mut rng=Rng::new(seed^0x438d_7a12_c891_f6be);
    let mut candidates=items.iter().filter_map(|i|match i {
        TableItem::Named(k,Expr::Function(f)) if k!=boot && k!=&gm && !phases.contains(k) && (phases.is_empty() || f.params.len()!=6) => Some(k.clone()),
        TableItem::Named(k,Expr::Table(_)) if k!=boot && k!=&gm && !phases.contains(k) => Some(k.clone()),
        TableItem::Named(k,Expr::Name(n)) if k!=boot && k!=&gm && !phases.contains(k) && n.starts_with("__CompactPayloadLiteral") => Some(k.clone()),
        // Numeric dispatch slots and boot-route registries/router stay direct on root.
        _=>None,
    }).collect::<Vec<_>>();
    candidates.sort();rng.shuffle(&mut candidates);
    let count=candidates.len().div_ceil(2);
    let moved=candidates.into_iter().take(count).collect::<HashSet<_>>();
    if moved.is_empty(){return Ok(());}
    let keys=items.iter().filter_map(|i|if let TableItem::Named(k,_)=i {Some(k.clone())}else{None}).collect();
    let mut prefix="__RootMetadata".to_string();while original.contains(&prefix){prefix.push('_');}
    let mut serial=0;
    functions(items,phases,|f| {
        if !root_read(f,&keys){return;}
        let receiver=f.params[0].clone();let alias=format!("{prefix}{serial}");serial+=1;let mut used=false;
        crate::compact::block(&mut f.body,&mut |e|match e {
            Expr::Field(base,k) if matches!(&**base,Expr::Name(n) if n==&receiver) && moved.contains(k)=>{
                *base=Box::new(Expr::Name(alias.clone()));used=true;
            },
            Expr::Method(base,k,a) if matches!(&**base,Expr::Name(n) if n==&receiver) && moved.contains(k)=>{
                let mut values=vec![Expr::Name(receiver.clone())];values.append(a);
                *e=Expr::Call(Box::new(Expr::Field(Box::new(Expr::Name(alias.clone())),k.clone())),values);used=true;
            },_=>{},
        });
        if used {f.body.insert(0,Stat::Local(vec![alias],vec![Expr::Call(Box::new(Expr::Field(Box::new(Expr::Name(receiver.clone())),gm.clone())),vec![Expr::Name(receiver)])]));}
    });
    let mut root=Vec::new();for item in std::mem::take(items) {
        if matches!(&item,TableItem::Named(k,_) if moved.contains(k)){meta.push(item);}else{root.push(item);}
    }*items=root;
    rng.shuffle(items);rng.shuffle(meta);Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn helper_words_use_disjoint_slices_after_unchanged_transport() {
        let mut tree=crate::parser::parse("return setmetatable({gm=getmetatable,sub=string.sub,ty=type,payload=__Payload,boot=function(R) if R.ty(R)~='table' then return end;local function inner()return 'number','table' end;return inner end},{}):boot()()").unwrap();
        let mut payloads=vec![("__Payload".into(),"[=[CIPHER_UNCHANGED]=]".into())];
        pack_words(&mut tree,&mut payloads,&[],42).unwrap();
        let tokens=crate::lexer::lex(&payloads[0].1).unwrap();
        let crate::token::Tok::LongStr(bytes)=&tokens[0].tok else{panic!()};
        assert!(bytes.starts_with(b"CIPHER_UNCHANGED"));
        let rendered=crate::pretty::render_block(&tree).unwrap();
        let strings=crate::lexer::lex(&rendered).unwrap();
        assert!(!strings.iter().any(|t|matches!(&t.tok,crate::token::Tok::Str(s) if helper_word(s))));
        let args=constructor(&mut tree).unwrap();let Expr::Table(items)=&mut args[0] else{panic!()};
        let mut ranges=Vec::new();
        functions(items,&[],|f|crate::compact::block(&mut f.body,&mut |e|if let Expr::Method(_,k,a)=e {
            if k.ends_with("Load") {if let [Expr::Num(start),Expr::Num(end)]=&a[..]{ranges.push((*start as usize,*end as usize));}}
        }));
        assert_eq!(ranges.len(),2);
        let mut actual=ranges.into_iter().map(|(a,b)|bytes[a-1..b].to_vec()).collect::<Vec<_>>();actual.sort();
        assert_eq!(actual,vec![b"number".to_vec(),b"table".to_vec()]);
    }
    #[test]
    fn metadata_split_preserves_native_captures_and_explicit_self() {
        let source="return setmetatable({gm=getmetatable,ty=type,sub=string.sub,a=function(R,x,...)return x,... end,b=function(R,x,...)return R:a(x,...)end,c={4},boot=function(R) return R:b(17,nil,8)end},{[987]=456}):boot()()";
        for seed in [1,7,42,9023744658744808297] {
            let mut tree=crate::parser::parse(source).unwrap();split_fields(&mut tree,&[],"boot",seed).unwrap();
            let args=constructor(&mut tree).unwrap();
            let [Expr::Table(root),Expr::Table(meta)]=&mut args[..] else{panic!()};
            assert!(root.iter().any(|i|matches!(i,TableItem::Named(k,Expr::Name(n)) if k=="gm"&&n=="getmetatable")));
            assert!(root.iter().any(|i|matches!(i,TableItem::Named(k,_) if k=="boot")));
            assert!(meta.iter().any(|i|matches!(i,TableItem::Keyed(Expr::Num(k),Expr::Num(v)) if *k==987.0&&*v==456.0)));
            assert!(meta.iter().filter(|i|matches!(i,TableItem::Named(..))).count()>0);
            assert!(!meta.iter().any(|i|matches!(i,TableItem::Named(k,_) if k.starts_with("__")||k=="gm"||k=="ty"||k=="sub")));
            crate::parser::parse(&crate::pretty::render_block(&tree).unwrap()).unwrap();
        }
    }
}
