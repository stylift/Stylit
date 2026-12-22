//! Size passes over generated code. Guest constants remain in encrypted records.
use crate::ast::{Block, Expr, Stat, TableItem};
use std::collections::{BTreeMap, HashMap, HashSet};

// Visit expressions post-order, including nested closures and assignment targets.
pub(crate) fn expr(e: &mut Expr, visit: &mut impl FnMut(&mut Expr)) {
    match e {
        Expr::Function(f) => block(&mut f.body, visit),
        Expr::Index(a,b)|Expr::Binop(_,a,b) => {expr(a,visit);expr(b,visit);},
        Expr::Field(a,_)|Expr::Unop(_,a)|Expr::Paren(a) => expr(a,visit),
        Expr::Call(a,args)|Expr::Method(a,_,args) => {expr(a,visit);for a in args {expr(a,visit);}},
        Expr::Table(items) => for i in items {match i {
            TableItem::Positional(v)|TableItem::Named(_,v) => expr(v,visit),
            TableItem::Keyed(k,v) => {expr(k,visit);expr(v,visit);},
        }},
        Expr::IfElse{cond,then_,else_}|Expr::IfLet{value:cond,then_,else_,..} => for e in [cond,then_,else_] {expr(e,visit);},
        _ => {},
    }
    visit(e);
}
pub(crate) fn block(b: &mut Block, visit: &mut impl FnMut(&mut Expr)) {
    for s in b {match s {
        Stat::Local(_,v)|Stat::Return(v) => for e in v {expr(e,visit);},
        Stat::LocalFunction(_,f)|Stat::FunctionDecl{func:f,..} => block(&mut f.body,visit),
        Stat::Assign(a,b) => for e in a.iter_mut().chain(b) {expr(e,visit);},
        Stat::CompoundAssign{target,value,..} => {expr(target,visit);expr(value,visit);},
        Stat::Call(e) => expr(e,visit), Stat::Do(b) => block(b,visit),
        Stat::If{arms,else_body} => {for(e,b)in arms {expr(e,visit);block(b,visit);}if let Some(b)=else_body {block(b,visit);}},
        Stat::While{cond,body}|Stat::Repeat{cond,body} => {expr(cond,visit);block(body,visit);},
        Stat::NumericFor{start,end,step,body,..} => {expr(start,visit);expr(end,visit);if let Some(e)=step {expr(e,visit);}block(body,visit);},
        Stat::GenericFor{exprs,body,..} => {for e in exprs {expr(e,visit);}block(body,visit);},
        _ => {},
    }}
}

fn item_value(i:&mut TableItem)->&mut Expr {
    match i {TableItem::Named(_,v)|TableItem::Keyed(_,v)|TableItem::Positional(v)=>v}
}
fn root_items(b:&mut Block)->Result<(&mut Vec<TableItem>,&mut String),String> {
    let Some(Stat::Return(v))=b.iter_mut().find(|s|matches!(s,Stat::Return(_))) else {return Err("missing root return".into())};
    let Expr::Call(kick,_) = &mut v[0] else {return Err("missing root invocation".into())};
    let Expr::Method(ctor,boot,_) = &mut **kick else {return Err("missing root boot".into())};
    let Expr::Call(_,args)=&mut **ctor else {return Err("missing root constructor".into())};
    let Expr::Table(items)=&mut args[0] else {return Err("missing root table".into())};
    Ok((items,boot))
}

pub(crate) fn runtime(source:&str,seed:u64)->Result<String,String> {
    Ok(runtime_options(source,seed,false)?.0)
}
pub(crate) fn runtime_options(source:&str,seed:u64,modern:bool)->Result<(String,crate::output_syntax::Stats),String> {
    let mut syntax=crate::output_syntax::Stats::default();
    // Receiver identities must survive same-spelling locals in nested closures.
    let canonical=crate::parser::unique_generated_locals(source,seed^0x29c7_a481)?;
    // Keep transport literals byte-for-byte: printing them as quoted strings
    // would run the string stylist over the entire encrypted base64 payload.
    let(tokens,spans)=crate::lexer::lex_spanned(&canonical).map_err(|e|e.to_string())?;
    let mut staged=String::new();let mut copied=0;let mut payloads=Vec::new();
    let mut payload_prefix="__CompactPayloadLiteral".to_string();
    while canonical.contains(&payload_prefix) {payload_prefix.push('_');}
    for(token,span)in tokens.iter().zip(spans) {
        if matches!(token.tok,crate::token::Tok::LongStr(_)) {
            let name=format!("{payload_prefix}{}",payloads.len());
            staged.push_str(&canonical[copied..span.start]);staged.push_str(&name);
            payloads.push((name,canonical[span.clone()].to_string()));copied=span.end;
        }
    }
    staged.push_str(&canonical[copied..]);
    let mut tree=crate::parser::parse(&staged)?;
    let initial_count=root_items(&mut tree)?.0.len();
    if modern {crate::output_syntax::helpers(root_items(&mut tree)?.0,0,seed,&mut syntax);}
    let phase_tables=crate::bootflow::apply(root_items(&mut tree)?.0,seed)?;
    crate::envguard::apply(&mut tree,seed,&phase_tables)?;
    crate::rootlayout::pack_words(&mut tree,&mut payloads,&phase_tables,seed)?;
    if modern {crate::output_syntax::helpers(root_items(&mut tree)?.0,initial_count,seed^0xbc51_a48f,&mut syntax);}
    let (items,boot)=root_items(&mut tree)?;
    let mut receivers=HashSet::new();
    let mut methods=Vec::new();let mut data=Vec::new();
    for item in items.iter_mut() {
        if let Expr::Function(f)=item_value(item) {
            if let Some(p)=f.params.first() {receivers.insert(p.clone());}
        }
        if let TableItem::Named(name,value)=item {
            if let Expr::Function(f)=value {
                if let Some(p)=f.params.first() {receivers.insert(p.clone());}
                methods.push(name.clone());
            } else {data.push(name.clone());}
        }
    }
    // Give methods the single-character namespace first, independently of locals.
    methods.sort();data.sort();methods.extend(data);
    let mut used=HashSet::new();let mut names=crate::emit::NamePool::new();
    let mut rng=crate::emit::Rng::new(seed^0x6abc_481d);
    let mut fields:HashMap<String,String>=methods.into_iter().map(|old| {
        let new=names.next(&mut rng,&mut used);(old,new)
    }).collect();
    *boot=fields.get(boot).ok_or("root boot field missing")?.clone();
    for item in items.iter_mut() {
        if let TableItem::Named(name,_)=item {*name=fields[name].clone();}
        expr(item_value(item),&mut |e| match e {
            Expr::Field(base,name)|Expr::Method(base,name,_) if matches!(&**base,Expr::Name(n) if receivers.contains(n)) => {
                // Include lazy string fields which have no constructor entry.
                *name=fields.entry(name.clone()).or_insert_with(||names.next(&mut rng,&mut used)).clone();
            },
            _=>{},
        });
    }
    let pool_name=names.next(&mut rng,&mut used);
    // Count within each root method, including its captured interpreter helpers.
    // Pure IO adapters have no receiver reads and must not treat their buffer as root.
    let mut counts=Vec::new();let mut benefit=BTreeMap::<u64,i64>::new();
    for item in items.iter_mut() {
        let mut count=BTreeMap::<u64,usize>::new();let mut has_root=false;
        if let Expr::Function(f)=item_value(item) {
            let receiver=f.params.first().cloned().unwrap_or_default();
            block(&mut f.body,&mut |e|match e {
                Expr::Field(base,_)|Expr::Method(base,_,_) if matches!(&**base,Expr::Name(n) if n==&receiver)=>has_root=true,
                Expr::Num(n) if n.is_finite() && n.fract()==0.0 && *n>=100.0 && *n<9007199254740992.0 => {*count.entry(n.to_bits()).or_default()+=1;},
                _=>{},
            });
        }
        if !has_root {count.clear();}
        for (&n,&c) in &count {
            let len=crate::emit::lua_number(f64::from_bits(n)).len() as i64;
            *benefit.entry(n).or_default()+=((len-1)*c as i64-12).max(0);
        }
        counts.push(count);
    }
    let mut candidates:Vec<_>=benefit.into_iter().filter(|(n,b)|*b>crate::emit::lua_number(f64::from_bits(*n)).len() as i64+5).collect();
    candidates.sort_by_key(|&(n,b)|(std::cmp::Reverse(b),n));candidates.truncate(24);
    let slots:HashMap<u64,usize>=candidates.iter().enumerate().map(|(i,(n,_))|(*n,i+1)).collect();
    let mut alias_prefix="__RuntimeScalar".to_string();
    while canonical.contains(&alias_prefix) {alias_prefix.push('_');}
    for (index,item) in items.iter_mut().enumerate() {
        let Expr::Function(f)=item_value(item) else {continue};
        let receiver=f.params.first().cloned().unwrap_or_default();
        let mut aliases=HashMap::new();let mut decl=Vec::new();let mut values=Vec::new();
        for &(n,_) in &candidates {
            let c=counts[index].get(&n).copied().unwrap_or(0);
            let len=crate::emit::lua_number(f64::from_bits(n)).len();
            if (len-1)*c<=12 {continue;}
            let name=format!("{alias_prefix}{}",decl.len());
            values.push(Expr::Index(Box::new(Expr::Field(Box::new(Expr::Name(receiver.clone())),pool_name.clone())),Box::new(Expr::Num(slots[&n] as f64))));
            decl.push(name.clone());aliases.insert(n,name);
        }
        block(&mut f.body,&mut |e|if let Expr::Num(n)=e {if let Some(name)=aliases.get(&n.to_bits()) {*e=Expr::Name(name.clone());}});
        if !decl.is_empty() {f.body.insert(0,Stat::Local(decl,values));}
    }
    if !candidates.is_empty() {
        let mut pool_rng = crate::emit::Rng::new(seed ^ 0x4b91_e27d_603c_8f5a);
        let pool_expr = |bits: u64, rng: &mut crate::emit::Rng| -> Expr {
            let val = f64::from_bits(bits);
            if let Some((base, is_add, delta)) = crate::numeric::add_sub_mask(val, rng) {
                let op = if is_add { "+" } else { "-" };
                Expr::Binop(op.into(), Box::new(Expr::Num(base)), Box::new(Expr::Num(delta)))
            } else {
                Expr::Num(val)
            }
        };
        items.push(TableItem::Named(pool_name,Expr::Table(candidates.iter().map(|(n,_)|TableItem::Positional(pool_expr(*n, &mut pool_rng))).collect())));
    }
    // Cache frequently read captured library functions at method entry as well.
    // Hot cipher cores already use direct builtin aliases; preserve those.
    let libraries:HashSet<String>=items.iter().filter_map(|i|match i {
        TableItem::Named(n,Expr::Name(v)) if !v.starts_with(&payload_prefix)=>Some(n.clone()),
        TableItem::Named(n,Expr::Field(..))=>Some(n.clone()),
        _=>None,
    }).collect();
    let mut library_prefix="__RuntimeLibrary".to_string();
    while canonical.contains(&library_prefix) {library_prefix.push('_');}
    for item in items.iter_mut() {
        let Expr::Function(f)=item_value(item) else {continue};
        let Some(receiver)=f.params.first().cloned() else {continue};
        let mut counts=BTreeMap::<String,usize>::new();
        block(&mut f.body,&mut |e|if let Expr::Field(base,field)=e {
            if matches!(&**base,Expr::Name(n) if n==&receiver) && libraries.contains(field) {*counts.entry(field.clone()).or_default()+=1;}
        });
        let mut frequent:Vec<_>=counts.into_iter().filter(|(_,c)|*c>=4).collect();
        frequent.sort_by_key(|(n,c)|(std::cmp::Reverse(*c),n.clone()));frequent.truncate(12);
        let mut aliases=HashMap::new();let mut decl=Vec::new();let mut values=Vec::new();
        for (field,_) in frequent {
            let name=format!("{library_prefix}{}",decl.len());
            values.push(Expr::Field(Box::new(Expr::Name(receiver.clone())),field.clone()));
            decl.push(name.clone());aliases.insert(field,name);
        }
        block(&mut f.body,&mut |e|if let Expr::Field(base,field)=e {
            if matches!(&**base,Expr::Name(n) if n==&receiver) {if let Some(name)=aliases.get(field) {*e=Expr::Name(name.clone());}}
        });
        if !decl.is_empty() {f.body.insert(0,Stat::Local(decl,values));}
    }
    // Include newly lifted phase registries, helper methods and pools in the
    // constructor shuffle rather than leaving them together at its tail.
    crate::emit::Rng::new(seed^0x8a30_f7c1_5962_0b4d).shuffle(root_items(&mut tree)?.0);
    let phase_tables=phase_tables.iter().map(|key|fields[key].clone()).collect::<Vec<_>>();
    let boot=root_items(&mut tree)?.1.clone();
    crate::rootlayout::split_fields(&mut tree,&phase_tables,&boot,seed)?;
    // Generated names still have unambiguous lexical bindings here.
    group_block(&mut tree);
    // The printer supplies precedence parentheses for compound expressions.
    // Preserve explicit parentheses only where they adjust multiple results.
    block(&mut tree,&mut |e|if let Expr::Paren(inner)=e {if !inner.is_multi() {*e=(**inner).clone();}});
    let rendered=crate::pretty::render_block(&tree)?;
    // Preserve a readable multiline mode and its anti-format probe semantics.
    let(tokens,spans)=crate::lexer::lex_spanned(&rendered).map_err(|e|e.to_string())?;
    let mut out=String::new();let mut copied=0;
    for(token,span)in tokens.iter().zip(spans) {if token.is_sym(";") {out.push_str(&rendered[copied..span.end]);out.push('\n');copied=span.end;}}
    out.push_str(&rendered[copied..]);
    for(name,literal)in payloads {out=out.replace(&name,&literal);}
    let out=out.trim_end();
    let out=out.strip_suffix(';').unwrap_or(out).to_string();
    let out=if modern {
        // API provenance uses unique lexical names, including new boot helpers.
        let unique=crate::parser::unique_generated_locals(&out,seed^0x791c_3d82)?;
        crate::output_syntax::loops(&unique,seed,&mut syntax)?
    }else{out};
    Ok((out,syntax))
}

fn group_expr(e:&mut Expr) {
    match e {
        Expr::Function(f)=>group_block(&mut f.body),
        Expr::Index(a,b)|Expr::Binop(_,a,b)=>{group_expr(a);group_expr(b);},
        Expr::Field(a,_)|Expr::Unop(_,a)|Expr::Paren(a)=>group_expr(a),
        Expr::Call(a,args)|Expr::Method(a,_,args)=>{group_expr(a);for e in args {group_expr(e);}},
        Expr::Table(items)=>for i in items {match i {
            TableItem::Positional(v)|TableItem::Named(_,v)=>group_expr(v),
            TableItem::Keyed(k,v)=>{group_expr(k);group_expr(v);},
        }},
        Expr::IfElse{cond,then_,else_}|Expr::IfLet{value:cond,then_,else_,..}=>for e in [cond,then_,else_] {group_expr(e);},
        _=>{},
    }
}
fn group_block(b:&mut Block) {
    // Process nested blocks without changing expression evaluation order.
    for s in b.iter_mut() {match s {
        Stat::Local(_,v)|Stat::Return(v)=>for e in v {group_expr(e);},
        Stat::LocalFunction(_,f)|Stat::FunctionDecl{func:f,..}=>group_block(&mut f.body),
        Stat::Assign(a,b)=>for e in a.iter_mut().chain(b) {group_expr(e);},
        Stat::CompoundAssign{target,value,..}=>{group_expr(target);group_expr(value);},
        Stat::Call(e)=>group_expr(e),Stat::Do(b)=>group_block(b),
        Stat::If{arms,else_body}=>{for(e,b)in arms {group_expr(e);group_block(b);}if let Some(b)=else_body {group_block(b);}},
        Stat::While{cond,body}|Stat::Repeat{cond,body}=>{group_expr(cond);group_block(body);},
        Stat::NumericFor{start,end,step,body,..}=>{group_expr(start);group_expr(end);if let Some(e)=step {group_expr(e);}group_block(body);},
        Stat::GenericFor{exprs,body,..}=>{for e in exprs {group_expr(e);}group_block(body);},
        _=>{},
    }}
    let mut out=Vec::new();
    for mut s in std::mem::take(b) {
        if let (Some(Stat::Local(names,values)),Stat::Local(next,rhs))=(out.last_mut(),&mut s) {
            let eligible=|n:&Vec<String>,v:&Vec<Expr>|v.is_empty()||n.len()==v.len();
            let mut depends=false;
            for e in rhs.iter_mut() {expr(e,&mut |e|if matches!(e,Expr::Name(n) if names.contains(n)) {depends=true;});}
            if !depends && names.len()+next.len()<=16 && eligible(names,values) && eligible(next,rhs) {
                if values.is_empty() && rhs.is_empty() {names.append(next);continue;}
                if values.is_empty() {values.resize(names.len(),Expr::Nil);}
                if rhs.is_empty() {rhs.resize(next.len(),Expr::Nil);}
                // An earlier last call was previously truncated by its declaration.
                if let Some(last)=values.last_mut() {if last.is_multi() {*last=Expr::Paren(Box::new(last.clone()));}}
                names.append(next);values.append(rhs);continue;
            }
        }
        out.push(s);
    }
    *b=out;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_groups_preserve_capture_dependencies_and_multireturn() {
        let mut b=crate::parser::parse("local a=f();local b=g();local c=a;local d=function() return c end;local x,y=h();local z=j()").unwrap();
        group_block(&mut b);
        assert_eq!(b.len(),5);
        let Stat::Local(names,v)=&b[0] else {panic!()};
        assert_eq!(names,&["a","b"]);assert!(matches!(v[0],Expr::Paren(_)));
        assert!(matches!(&b[1],Stat::Local(n,_) if n==&["c"]));
        assert!(matches!(&b[3],Stat::Local(n,_) if n==&["x","y"]));
    }
    #[test]
    fn root_pool_shortens_methods_and_ignores_payload() {
        let src="return setmetatable({_sf=setfenv,_sm=setmetatable,longboot=function(s) local a=s.helper(s);local function entry() return (4294967296+4294967296+4294967296+4294967296+4294967296+4294967296)+a end;return entry end,helper=function(s) return s.payload end,payload='4294967296'},{}):longboot()()";
        let result=runtime(src,42).unwrap();
        let mut b=crate::parser::parse(&result).unwrap();let(items,boot)=root_items(&mut b).unwrap();
        assert_eq!(boot.len(),1);
        for item in items.iter() {if let TableItem::Named(n,Expr::Function(_))=item {assert_eq!(n.len(),1);}}
        assert_eq!(result.matches("4294967296").count(),1); // untouched payload only; pooled entry is +/- masked
        let has_masked_pool = items.iter().any(|item| match item {
            TableItem::Named(_, Expr::Table(elems)) => elems.iter().any(|el| match el {
                TableItem::Positional(Expr::Binop(op, a, b)) if op == "+" || op == "-" => {
                    if let (Expr::Num(x), Expr::Num(y)) = (&**a, &**b) {
                        let v = if op == "+" { x + y } else { x - y };
                        v.to_bits() == 4294967296.0_f64.to_bits()
                    } else { false }
                }
                _ => false,
            }),
            _ => false,
        });
        assert!(has_masked_pool, "pooled numeric literal should use exact +/- masking");
    }

    #[test]
    fn scoped_guards_preserve_shell_and_flat_native_captures() {
        let src="return setmetatable({sf=setfenv,sm=setmetatable,boot=function(s) local captured=s.sf;local Guard={};local b=buffer.create(8);local function entry() return b end;__LF_STAGE_ENV(entry,Guard);return entry end},{}):boot()()";
        let result=runtime(src,42).unwrap();
        assert!(result.starts_with("return setmetatable({"));
        assert_eq!(result.matches("buffer.create").count(),1,"buffer function only belongs in its root capture");
        assert!(!result.contains("__LF_STAGE_ENV") && !result.contains("__LF_NATIVE_ENV"));
        crate::parser::parse(&result).unwrap();
    }
}
