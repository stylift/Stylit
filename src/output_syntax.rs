//! Opt-in output spelling. Edits never remove runtime guard statements, decode
//! payload literals, or add native exemptions for application prototypes.
use crate::ast::{Block,Expr,Func,Stat,TableItem};
use crate::emit::Rng;
use std::collections::HashSet;

#[derive(Default,Clone,Debug)]
pub(crate) struct Stats {
    pub loop_bindings:usize,
    pub fused_loop_bindings:usize,
    pub const_loop_bindings:usize,
    pub native_attributes:usize,
    pub noinline_attributes:usize,
}

pub(crate) fn enabled(args:&[String])->Result<bool,String> {
    let on=args.iter().any(|s|s=="--modern-syntax");
    let off=args.iter().any(|s|s=="--no-modern-syntax");
    if on && off {return Err("use either --modern-syntax or --no-modern-syntax, not both".into());}
    Ok(on)
}

/// A false/nil initializer must never become an accidental exit condition.
/// Unknown initializers keep their original loop. The parser resolves writes by
/// declaration identity, including captures, and recognizes captured bit32 APIs.
pub(crate) fn loops(source:&str,seed:u64,stats:&mut Stats)->Result<String,String> {
    let(tokens,spans,sites)=crate::parser::output_sites(source)?;
    let _=seed;
    let mut edits=Vec::<(usize,usize,String)>::new();
    for (start,do_at,mut first) in sites.loops {
        while tokens[first].is_sym(";"){first+=1;}
        let declaration=sites.declarations.iter().find(|d|d.start==first && d.truthy);
        let (kind,name,value)=if let Some(d)=declaration {
            let kind=if sites.writes.contains(&d.id){"local"}else{"const"};
            let value=source[spans[d.value_start].start..spans[d.end-1].end].to_string();
            if value.contains(['\r','\n']){continue;}
            let mut end=spans[d.end-1].end;
            if tokens[d.end].is_sym(";"){end=spans[d.end].end;}
            let newlines=source[spans[d.start].start..end].chars().filter(|c|*c=='\r'||*c=='\n').collect();
            edits.push((spans[d.start].start,end,newlines));stats.fused_loop_bindings+=1;
            (kind,d.name.clone(),value)
        }else{continue};
        let old=&source[spans[start].start..spans[do_at].end];
        let newlines:String=old.chars().filter(|c|*c=='\r'||*c=='\n').collect();
        edits.push((spans[start].start,spans[do_at].end,format!("while {kind} {name}={value} do {newlines}")));
        stats.loop_bindings+=1;if kind=="const"{stats.const_loop_bindings+=1;}
    }
    edits.sort_by_key(|e|e.0);let mut out=String::with_capacity(source.len());let mut end=0;
    for (a,b,text) in edits {if a<end{return Err("overlapping modern loop edits".into());}out.push_str(&source[end..a]);out.push_str(&text);end=b;}
    out.push_str(&source[end..]);Ok(out)
}

fn value(i:&mut TableItem)->&mut Expr {match i {TableItem::Named(_,v)|TableItem::Keyed(_,v)|TableItem::Positional(v)=>v}}
fn path(e:&Expr)->Option<String> {match e {Expr::Name(n)=>Some(n.clone()),Expr::Field(b,n)=>Some(format!("{}.{n}",path(b)?)),_=>None}}
fn vm1(f:&Func)->bool {f.body.iter().any(|s|matches!(s,Stat::Call(Expr::Call(c,_)) if matches!(&**c,Expr::Name(n) if n==crate::bootflow::VM1_MARKER)))}

fn expr_functions(e:&mut Expr,visit:&mut impl FnMut(&mut Func)) {
    match e {
        Expr::Function(f)=>{visit(f);functions(&mut f.body,visit);},
        Expr::Index(a,b)|Expr::Binop(_,a,b)=>{expr_functions(a,visit);expr_functions(b,visit);},
        Expr::Field(a,_)|Expr::Unop(_,a)|Expr::Paren(a)=>expr_functions(a,visit),
        Expr::Call(a,v)|Expr::Method(a,_,v)=>{expr_functions(a,visit);for e in v{expr_functions(e,visit);}},
        Expr::Table(v)=>for i in v {expr_functions(value(i),visit);},
        Expr::IfElse{cond,then_,else_}|Expr::IfLet{value:cond,then_,else_,..}=>for e in [cond,then_,else_]{expr_functions(e,visit);},
        _=>{},
    }
}
fn functions(b:&mut Block,visit:&mut impl FnMut(&mut Func)) {
    for s in b {match s {
        Stat::LocalFunction(_,f)|Stat::FunctionDecl{func:f,..}=>{visit(f);functions(&mut f.body,visit);},
        Stat::Local(_,v)|Stat::Return(v)=>for e in v {expr_functions(e,visit);},
        Stat::Assign(a,b)=>for e in a.iter_mut().chain(b){expr_functions(e,visit);},
        Stat::CompoundAssign{target,value,..}=>{expr_functions(target,visit);expr_functions(value,visit);},
        Stat::Call(e)=>expr_functions(e,visit),Stat::Do(b)=>functions(b,visit),
        Stat::If{arms,else_body}=>{for(e,b)in arms{expr_functions(e,visit);functions(b,visit);}if let Some(b)=else_body{functions(b,visit);}},
        Stat::While{cond,body}|Stat::Repeat{cond,body}=>{expr_functions(cond,visit);functions(body,visit);},
        Stat::NumericFor{start,end,step,body,..}=>{for e in [start,end]{expr_functions(e,visit);}if let Some(e)=step{expr_functions(e,visit);}functions(body,visit);},
        Stat::GenericFor{exprs,body,..}=>{for e in exprs{expr_functions(e,visit);}functions(body,visit);},
        _=>{},
    }}
}

/// `start` excludes previously considered root members. Only root helpers and
/// their VM1 descendants are eligible. Main boot's nested VM2, VM3, wrappers and
/// guest/native packs are never visited for attribute selection.
pub(crate) fn helpers(items:&mut [TableItem],start:usize,seed:u64,stats:&mut Stats) {
    let mut primitives=HashSet::new();let mut info=HashSet::new();
    for item in items.iter() {if let TableItem::Named(key,v)=item {if let Some(p)=path(v) {
        if p.starts_with("bit32.")||p.starts_with("buffer."){primitives.insert(key.clone());}
        if p=="debug.info"{info.insert(key.clone());}
    }}}
    let mut arithmetic=Vec::new();let mut identity=Vec::new();let mut count=0;
    let inspect=|f:&mut Func,arithmetic:&mut Vec<usize>,identity:&mut Vec<usize>,count:&mut usize| {
        let id=*count;*count+=1;if f.native_hint||f.noinline{return;}
        let mut body=f.body.clone();let mut ops=0;let mut safe=!f.is_vararg;let mut stack=false;
        // Canonical generated locals are globally unique at this point. Bind
        // aliases only to captured primitive APIs; reject unresolved callbacks.
        let mut primitive_aliases=HashSet::new();let mut info_aliases=HashSet::new();
        fn aliases(b:&Block,p:&HashSet<String>,d:&HashSet<String>,pa:&mut HashSet<String>,da:&mut HashSet<String>) {
            for s in b {match s {
                Stat::Local(names,values)=>for(n,v)in names.iter().zip(values){if let Expr::Field(_,key)=v{if p.contains(key){pa.insert(n.clone());}if d.contains(key){da.insert(n.clone());}}},
                Stat::Do(b)|Stat::While{body:b,..}|Stat::Repeat{body:b,..}|Stat::NumericFor{body:b,..}|Stat::GenericFor{body:b,..}=>aliases(b,p,d,pa,da),
                Stat::If{arms,else_body}=>{for(_,b)in arms{aliases(b,p,d,pa,da);}if let Some(b)=else_body{aliases(b,p,d,pa,da);}},
                Stat::LocalFunction(..)|Stat::FunctionDecl{..}=>{},_=>{},
            }}
        }
        aliases(&body,&primitives,&info,&mut primitive_aliases,&mut info_aliases);
        let mut nested=false;functions(&mut body,&mut |_|nested=true);if nested{safe=false;}
        crate::compact::block(&mut body,&mut |e|match e {
            Expr::Binop(op,_,_) if matches!(op.as_str(),"+"|"-"|"*"|"/"|"//"|"%"|"^")=>ops+=1,
            Expr::Call(c,_)=>{
                let (primitive,debug)=match &**c {
                    Expr::Field(_,key)=>(primitives.contains(key),info.contains(key)),
                    Expr::Name(n)=>(primitive_aliases.contains(n),info_aliases.contains(n)),_ =>(false,false),
                };
                safe&=primitive;stack|=debug;
            },
            Expr::Method(..)|Expr::Vararg=>safe=false,_=>{},
        });
        if safe && ops>=3{arithmetic.push(id);}else if stack{identity.push(id);}
    };
    fn candidates(items:&mut [TableItem],start:usize,visit:&mut impl FnMut(&mut Func)) {
        for item in items.iter_mut().skip(start) {if let Expr::Function(f)=value(item) {
            let descend=vm1(f);visit(f);if descend{functions(&mut f.body,visit);}
        }}
    }
    candidates(items,start,&mut |f|inspect(f,&mut arithmetic,&mut identity,&mut count));
    let mut rng=Rng::new(seed^0x147e_690c_a2d5_b83f);rng.shuffle(&mut arithmetic);rng.shuffle(&mut identity);
    arithmetic.truncate(((arithmetic.len()+2)/3).min(8).min(count.saturating_sub(1)));
    // Do not alter inlining of the stack-sensitive anti-tamper call chain.
    // Authored @noinline is preserved, but only @native is added automatically.
    identity.clear();
    let native:HashSet<_>=arithmetic.into_iter().collect();let noinline:HashSet<_>=identity.into_iter().collect();let mut at=0;
    candidates(items,start,&mut |f|{
        if native.contains(&at){f.native_hint=true;stats.native_attributes+=1;}
        if noinline.contains(&at){f.noinline=true;stats.noinline_attributes+=1;}
        at+=1;
    });
}

#[cfg(test)]
mod tests {
    use crate::ast::{Stat,Expr};
    #[test]
    fn optional_studio_spelling_diagnostics() {
        if std::env::var_os("LUAFUR_MODERN_STUDIO_DIAGNOSTICS").is_none(){return;}
        std::fs::create_dir_all("target/modern-output").unwrap();
        let source=std::fs::read_to_string("new-luau-syntax.obfuscated.luau").unwrap();
        let source=crate::parser::const_scalar_declarations(&source).unwrap();
        std::fs::write("target/modern-output/studio-const-only.luau",source).unwrap();
        let source=std::fs::read_to_string("new-luau-syntax.modern.obfuscated.luau").unwrap();
        let(tokens,spans)=crate::lexer::lex_spanned(&source).unwrap();let mut out=String::new();let mut at=0;
        for i in 0..tokens.len().saturating_sub(1) {
            if tokens[i].is_sym("@") && (tokens[i+1].is_name("native")||tokens[i+1].is_name("noinline")) {
                out.push_str(&source[at..spans[i].start]);at=spans[i+1].end;
            }
        }
        out.push_str(&source[at..]);std::fs::write("target/modern-output/studio-loops-only.luau",out).unwrap();
        for (remove,name) in [("native","noinline-only"),("noinline","native-only")] {
            let mut out=String::new();let mut at=0;
            for i in 0..tokens.len().saturating_sub(1) {if tokens[i].is_sym("@")&&tokens[i+1].is_name(remove){out.push_str(&source[at..spans[i].start]);at=spans[i+1].end;}}
            out.push_str(&source[at..]);std::fs::write(format!("target/modern-output/studio-{name}.luau"),out).unwrap();
        }
    }
    #[test]
    fn syntax_flags_and_loop_semantics() {
        assert!(!super::enabled(&[]).unwrap());
        assert!(super::enabled(&["--modern-syntax".into()]).unwrap());
        assert!(super::enabled(&["--modern-syntax".into(),"--no-modern-syntax".into()]).is_err());
        for code in [
            "local n=0;while true do local v=false;n+=1;if n==2 then break end end;print(n)",
            "local n=0;while true do local v=nil;n+=1;if n==2 then break end end;print(n)",
            "local n=0;while true do local v=7;v+=n;n+=1;if n==2 then print(v);break end end",
            "local n=0;while true do local v=7;local function set()v=9 end;set();print(v);break end",
        ] {
            let mut stats=super::Stats::default();let out=super::loops(code,42,&mut stats).unwrap();
            assert_eq!(stats.loop_bindings,usize::from(!code.contains("v=false")&&!code.contains("v=nil")));assert!(out.contains("while "));
            let run=|s:&str|crate::vm_ref::run(&crate::lower::lower(&crate::parser::parse(s).unwrap()).unwrap()).unwrap();
            assert_eq!(run(code),run(&out),"{out}");
        }
    }
    #[test]
    fn attributes_never_descend_into_main_payload_functions() {
        let mut tree=crate::parser::parse("return {bits=bit32.bxor,info=debug.info,helper1=function(x)return (x*3+7)%11 end,helper2=function(x)return (x*7+3)%19 end,boot=function(r)__LF_BOOT_FLOW();local function RUN(x)return (x*2+3)%7 end;local guest=function()return 7 end;return RUN(guest())end}").unwrap();
        let crate::ast::Stat::Return(v)=&mut tree[0] else{panic!()};let crate::ast::Expr::Table(items)=&mut v[0] else{panic!()};
        let mut stats=super::Stats::default();super::helpers(items,0,42,&mut stats);assert!(stats.native_attributes>0);
        let crate::ast::TableItem::Named(_,crate::ast::Expr::Function(boot))=&items[4] else{panic!()};
        let crate::ast::Stat::LocalFunction(_,run)=&boot.body[1] else{panic!()};assert!(!run.native_hint && !run.noinline);
        let crate::ast::Stat::Local(_,v)=&boot.body[2] else{panic!()};let crate::ast::Expr::Function(guest)=&v[0] else{panic!()};assert!(!guest.native_hint && !guest.noinline);
    }
    #[test]
    fn selection_is_seeded_partial_and_loop_edits_preserve_lines_and_literals() {
        let source=format!("return {{{}}}",(0..12).map(|i|format!("h{i}=function(x)return (x*3+7)%11 end")).collect::<Vec<_>>().join(","));
        let selection=|seed|{
            let mut t=crate::parser::parse(&source).unwrap();let Stat::Return(v)=&mut t[0] else{panic!()};let Expr::Table(items)=&mut v[0] else{panic!()};
            let mut stats=super::Stats::default();super::helpers(items,0,seed,&mut stats);
            assert!(stats.native_attributes>0 && stats.native_attributes<items.len());
            items.iter_mut().map(|i|if let Expr::Function(f)=super::value(i){f.native_hint}else{false}).collect::<Vec<_>>()
        };
        assert_eq!(selection(42),selection(42));assert_ne!(selection(7),selection(42));
        let code="local marker=[==[while true do local x=false end]==]\nwhile true do\n local v=7\n print(v,marker);break\nend";
        let mut stats=super::Stats::default();let out=super::loops(code,42,&mut stats).unwrap();
        assert_eq!(code.matches('\n').count(),out.matches('\n').count());assert!(out.contains("[==[while true do local x=false end]==]"));
        let code="while true do local v=(1+\n2);print(v);break end";
        assert_eq!(super::loops(code,42,&mut super::Stats::default()).unwrap(),code);
    }
}
