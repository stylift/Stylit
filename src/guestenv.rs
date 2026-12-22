//! Adapt call sites, preserving the original C getfenv value for identity and
//! hook checks. The guard installer supplies a keyed, single-use real-env gate.
use crate::ast::{Expr,Stat};
pub(crate) const MARKER:&str="__LF_GUEST_ENV_CALLEE";

/// User globals and programs exposing the environment cannot use value
/// snapshots. Read-only builtin-only programs retain their existing fast path.
pub(crate) fn live_globals(root:&crate::ir::Proto)->bool {
    use crate::ir::{Insn,Const};
    for insn in &root.code {
        let key=match insn {Insn::SetGlobal{..}=>return true,Insn::GetGlobal{name,..}|Insn::GetGlobalField{name,..}=>*name as usize,_=>continue};
        let Some(Const::Str(name))=root.consts.get(key) else{return true};
        let Ok(name)=std::str::from_utf8(name) else{return true};
        if name=="getfenv"||!crate::core2::is_safe_std_global(name,true){return true;}
    }
    root.protos.iter().any(live_globals)
}

/// Hide each decoded name in a private reader closure, rather than collecting
/// plaintext names in a table. False and nil remain ordinary live results.
pub(crate) fn live_loader(source:String)->String {
    assert_eq!(source.matches("GTAB[j]=env[val]").count(),1,"global loader reader anchor changed");
    assert_eq!(source.matches("GTAB[j]=v;env[val]=v").count(),1,"global loader setter anchor changed");
    let source=source.replace("GTAB[j]=SlotSrc[val];SlotSrc[val]=nil","local Captured=SlotSrc[val];GTAB[j]=function()return Captured end;SlotSrc[val]=nil");
    let source=source.replace("GTAB[j]=env[val]","GTAB[j]=function()return env[val] end");
    source.replace("GTAB[j]=v;env[val]=v","env[val]=v")
}

fn pure(e:&Expr,native:bool)->bool {
    match e {
        Expr::Name(_)=>true,
        Expr::Field(base,_)=>matches!(&**base,Expr::Name(n) if n=="Sref") || (!native&&pure(base,native)),
        Expr::Index(base,key) if !native=>pure(base,native)&&pure(key,native),
        Expr::Num(_)=>true,
        Expr::Binop(_,a,b) if !native=>pure(a,native)&&pure(b,native),
        _=>false,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn mutable_globals_select_live_readers_without_changing_builtin_only_programs() {
        for (source,want) in [
            ("print(math.abs(-1))",false),
            ("getfenv().gen_zen=true;print(gen_zen)",true),
            ("gen_zen=false;print(gen_zen)",true),
            ("print(custom_value)",true),
            ("local f=function()return getfenv()end;return f",true),
        ] {
            let p=crate::lower::lower(&crate::parser::parse(source).unwrap()).unwrap();
            assert_eq!(super::live_globals(&p),want,"{source}");
        }
    }
    #[test]
    fn standalone_vm1_uses_scoped_bindings_for_guest_environment_calls() {
        let source="assert(getfenv()==EXPECTED_ENV);getfenv()['__lf__static__']=31;assert(getfenv()[LF_ENCSTR('__lf__static__')]==31);getfenv()[LF_ENCSTR('__lf__static__')]=nil;print('VM1_GUEST_ENV_OK')";
        let root=crate::lower::lower(&crate::parser::parse(source).unwrap()).unwrap();
        let keys=crate::crypto::BuildKeys::deterministic_test(42);
        let result=crate::core2::emit_bootstrap(&root,42,true,&keys);
        crate::parser::parse(&result).unwrap();
        assert!(!result.contains(super::MARKER));
        std::fs::create_dir_all("target/guest-environment").unwrap();
        std::fs::write("target/guest-environment/standalone.luau",format!("EXPECTED_ENV=getfenv(0);\n{result}")).unwrap();
    }
}
pub(crate) fn adapt(source:&str,native:bool,getter:Expr)->String {
    if source.is_empty(){return source.into();}
    let wrapped=if native{format!("return {{{source}}}")}else{source.into()};
    let mut tree=crate::parser::parse(&wrapped).expect("guest call sites parse");
    crate::compact::block(&mut tree,&mut |e| {
        let Expr::Call(f,args)=e else{return};
        let eligible=if native {
            args.is_empty()||matches!(&args[..],[Expr::Num(n)] if *n==1.0)
        }else{
            (args.is_empty()||args.len()==1)&&matches!(&**f,Expr::Name(n) if n=="fn"||n=="PH")
                || (args.is_empty()||args.len()==1)&&matches!(&**f,Expr::Index(..))
        };
        if !eligible{return;}
        let old=(**f).clone();
        let selected=Expr::Call(Box::new(Expr::Name(MARKER.into())),vec![old.clone()]);
        if pure(&old,native) {
            let mut cond=Expr::Binop("==".into(),Box::new(old.clone()),Box::new(getter.clone()));
            if !native&&args.len()==1 {
                let test=if let Expr::Call(unpack,values)=&args[0] {
                    if matches!(&**unpack,Expr::Name(n) if n=="unpack")&&values.len()==3 {
                        let count=values[2].clone();
                        let first=Expr::Index(Box::new(values[0].clone()),Box::new(values[1].clone()));
                        Expr::Binop("or".into(),Box::new(Expr::Binop("==".into(),Box::new(count.clone()),Box::new(Expr::Num(0.0)))),Box::new(Expr::Binop("and".into(),Box::new(Expr::Binop("==".into(),Box::new(count),Box::new(Expr::Num(1.0)))),Box::new(Expr::Binop("==".into(),Box::new(first),Box::new(Expr::Num(1.0)))))))
                    }else{return;}
                }else if pure(&args[0],false){Expr::Binop("==".into(),Box::new(args[0].clone()),Box::new(Expr::Num(1.0)))}else{return;};
                cond=Expr::Binop("and".into(),Box::new(cond),Box::new(test));
            }
            *f=Box::new(Expr::IfElse{cond:Box::new(cond),then_:Box::new(selected),else_:Box::new(old)});
        }else if native{*f=Box::new(selected);}
    });
    if native {
        let Stat::Return(v)=&tree[0] else{unreachable!()};let Expr::Table(v)=&v[0] else{unreachable!()};
        v.iter().map(|i|match i{crate::ast::TableItem::Positional(e)=>crate::pretty::render_expr(e).unwrap(),_=>unreachable!()}).collect::<Vec<_>>().join(",\n")
    }else{format!("{}\n",crate::pretty::render_block(&tree).expect("guest calls print"))}
}
