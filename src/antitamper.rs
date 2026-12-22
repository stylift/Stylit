//! VM1 compiles the supplied target checks unchanged apart from binding their
//! explicit failure/key placeholders and checkpoint calls.
use crate::ast::{Block,Expr,Func,Stat,TableItem};
use crate::{crypto::BuildKeys,ir::Proto};
#[cfg(test)]
use crate::emit;
use sha2::{Digest,Sha256};

pub const STAGE_MARKER:&str="[==[LF_VM1_STAGE]==]";
pub fn source(roblox:bool)->&'static str {if roblox {include_str!("antitampers/roblox.luau")} else {include_str!("antitampers/base.luau")}}
pub fn fallback_source()->&'static str {include_str!("antitampers/fallback.luau")}
pub fn digest_for(roblox:bool)->String {Sha256::digest(source(roblox).as_bytes()).iter().map(|b|format!("{b:02x}")).collect()}
pub fn fallback_digest()->String {Sha256::digest(fallback_source().as_bytes()).iter().map(|b|format!("{b:02x}")).collect()}

fn rename_expr(e:&mut Expr) {
    match e {
        Expr::Name(n) if matches!(n.as_str(),"LF_RUNTIME_CHECK_FLAG"|"LF_ANTI_TAMPER_FLAG")=>*n="Stage1Failure".into(),
        Expr::Call(f,args)|Expr::Method(f,_,args)=>{rename_expr(f);for a in args {rename_expr(a);}},
        Expr::Index(a,b)|Expr::Binop(_,a,b)=>{rename_expr(a);rename_expr(b);},
        Expr::Field(a,_)|Expr::Unop(_,a)|Expr::Paren(a)=>rename_expr(a),
        Expr::Function(f)=>rename_block(&mut f.body),
        Expr::IfElse{cond,then_,else_}|Expr::IfLet{value:cond,then_,else_,..}=>{rename_expr(cond);rename_expr(then_);rename_expr(else_);},
        Expr::Table(items)=>for item in items {match item {TableItem::Positional(v)|TableItem::Named(_,v)=>rename_expr(v),TableItem::Keyed(k,v)=>{rename_expr(k);rename_expr(v);}}},
        _=>{},
    }
}
fn rename_block(b:&mut Block) {
    for s in b {
        match s {
            Stat::Local(names,values)=>{for n in names {if matches!(n.as_str(),"LF_RUNTIME_CHECK_FLAG"|"LF_ANTI_TAMPER_FLAG") {*n="Stage1Failure".into();}}for e in values {rename_expr(e);}},
            Stat::Return(v)=>for e in v {rename_expr(e);},
            Stat::LocalFunction(_,f)|Stat::FunctionDecl{func:f,..}=>rename_block(&mut f.body),
            Stat::Assign(a,b)=>for e in a.iter_mut().chain(b) {rename_expr(e);},
            Stat::CompoundAssign{target,value,..}=>{rename_expr(target);rename_expr(value);},
            Stat::Call(e)=>rename_expr(e),Stat::Do(b)=>rename_block(b),
            Stat::If{arms,else_body}=>{for(e,b)in arms {rename_expr(e);rename_block(b);}if let Some(b)=else_body {rename_block(b);}},
            Stat::While{cond,body}|Stat::Repeat{body,cond}=>{rename_expr(cond);rename_block(body);},
            Stat::NumericFor{start,end,step,body,..}=>{rename_expr(start);rename_expr(end);if let Some(e)=step {rename_expr(e);}rename_block(body);},
            Stat::GenericFor{exprs,body,..}=>{for e in exprs {rename_expr(e);}rename_block(body);},
            Stat::Line(_)|Stat::Break|Stat::Continue=>{},
        }
    }
}
fn fresh_name(names:&mut std::collections::HashSet<String>,prefix:&str)->String {
    let mut index=0;
    loop {
        let candidate=format!("{prefix}{index}");
        if names.insert(candidate.clone()) {return candidate;}
        index+=1;
    }
}

/// Build a VM1 program that derives the 16-byte unlock key K1 incrementally
/// across check-stage witness checkpoints instead of storing K1 as a literal
/// constant. Skipping any checkpoint or latching a failure corrupts the state
/// and prevents K1 from being produced.
fn witness_program(checks:&str,fallback:&str,key:&[u8;16],seed:u64,vm3_slots:&[(u16,String)])->Result<Proto,String> {
    witness_program_hooks(checks,fallback,key,seed,vm3_slots,&crate::macros::BuildHooks::default())
}

fn witness_program_hooks(checks:&str,fallback:&str,key:&[u8;16],seed:u64,vm3_slots:&[(u16,String)],hooks:&crate::macros::BuildHooks)->Result<Proto,String> {
    witness_program_hooks_mode(checks, fallback, key, seed, vm3_slots, hooks, false)
}

fn witness_program_hooks_mode(checks:&str,fallback:&str,key:&[u8;16],seed:u64,vm3_slots:&[(u16,String)],hooks:&crate::macros::BuildHooks,count_only:bool)->Result<Proto,String> {
    let functions=hooks.checks.iter().chain(hooks.receiver.iter()).map(|f|crate::pretty::source_expr(&Expr::Function(f.clone()))).collect::<Result<Vec<_>,_>>()?;
    let mut names=std::collections::HashSet::new();
    for text in std::iter::once(checks).chain(std::iter::once(fallback)).chain(functions.iter().map(String::as_str)) {
        for token in crate::lexer::lex(text).map_err(|error|error.to_string())? {if let crate::token::Tok::Name(name)=token.tok {names.insert(name);}}
    }
    let invoke=fresh_name(&mut names,"Vm1Invoke");let value_type=fresh_name(&mut names,"Vm1ValueType");
    let info_fn=fresh_name(&mut names,"Vm1Info");let tag_c=fresh_name(&mut names,"Vm1TagC");
    let mut prelude=if functions.is_empty(){String::new()}else{format!("local {invoke},{value_type},{info_fn},{tag_c}=pcall,type,debug.info,string.char(91,67,93)\n")};
    let mut custom=String::new();let mut receiver=None;
    for (i,function) in functions.iter().enumerate() {
        let name=fresh_name(&mut names,"Vm1Callback");
        // Define outside all supplied-check locals. Only the failure callback is
        // deliberately captured; other free names keep their original globals.
        if i<hooks.checks.len() {
            prelude.push_str(&format!("local {name}=function(Stage1Failure) return ({function})() end\n"));
            custom.push_str(&format!("do if {info_fn}({invoke},\"s\")~={tag_c} then LF_ANTI_TAMPER_FLAG();return end;local Passed,Result={invoke}({name},LF_ANTI_TAMPER_FLAG);if not Passed or Result~=true then LF_ANTI_TAMPER_FLAG();return end;LF_ANTI_TAMPER_CHECKPOINT();\nend\n"));
        }else{
            prelude.push_str(&format!("local {name}=function(Stage1Failure) return ({function})() end\n"));
            receiver=Some(name);
        }
    }
    if !hooks.checks.is_empty() && checks.matches("--[[CUSTOM_ANTI_TAMPER]]").count()!=1 {return Err("custom anti-tamper requires exactly one --[[CUSTOM_ANTI_TAMPER]] marker in the target check source".into());}
    let checks=format!("{prelude}{}",checks.replace("--[[CUSTOM_ANTI_TAMPER]]",&custom));
    let checks=checks.as_str();
    let mut b=crate::parser::parse_located(checks)?;
    remove_checkpoint_declaration(&mut b)?;
    for text in [checks,fallback] {
        for token in crate::lexer::lex(text).map_err(|error|error.to_string())? {
            if let crate::token::Tok::Name(name)=token.tok {names.insert(name);}
        }
    }
    let detected=fresh_name(&mut names,"Vm1Det");
    let w0_name=fresh_name(&mut names,"Vm1Wa");
    let w1_name=fresh_name(&mut names,"Vm1Wb");
    let w2_name=fresh_name(&mut names,"Vm1Wc");
    let w3_name=fresh_name(&mut names,"Vm1Wd");
    let cnt_name=fresh_name(&mut names,"Vm1Cn");
    let diff_name=fresh_name(&mut names,"Vm1Diff");
    let Some(Stat::Return(values))=b.last_mut() else {return Err("VM1 source has no success-key return".into());};
    if values.len()!=1 || !matches!(&values[0],Expr::Name(n) if n=="LF_ANTI_TAMPER_KEY") {
        return Err("VM1 success return must be LF_ANTI_TAMPER_KEY".into());
    }
    // Remove the placeholder return; we append the witness-deriving return below.
    b.pop();
    rename_block(&mut b);

    let mut rng=crate::emit::Rng::new(seed^0x7b93_1d4e_a502_6c8f);
    let mut w:[u32;4]=std::array::from_fn(|_|(rng.next() as u32)|1);
    let init_w=w;
    let poison:[u32;4]=std::array::from_fn(|_|(rng.next() as u32)|1);

    let mut bound=0;
    for s in &mut b {
        if let Stat::Local(lnames,values)=s {
            if lnames==&["Stage1Failure"] && values.is_empty() {
                let mut body=crate::parser::parse(fallback)?;
                // Poison witness state AND latch failure before running fallback.
                let poison_src=format!(
                    "{detected}=true;{w0_name}=bit32.bxor({w0_name},{});{w1_name}=bit32.bxor({w1_name},{});{w2_name}=bit32.bxor({w2_name},{});{w3_name}=bit32.bxor({w3_name},{});{cnt_name}=-1",
                    poison[0],poison[1],poison[2],poison[3]
                );
                let mut prefix=crate::parser::parse(&poison_src)?;
                prefix.append(&mut body);
                values.push(Expr::Function(Func{debug_name:None,noinline:false,native_hint:false,params:vec![],is_vararg:false,body:prefix}));
                bound+=1;
            }
        }
    }
    if bound!=1 {return Err("VM1 source must declare exactly one failure placeholder".into());}

    // Helper: emit one order-independent abelian checkpoint fold into the 4-word
    // decrypt key `(w0, w1, w2, w3)` + `cnt`, updating Rust `w` in lockstep.
    // Skipping or repeating any `LF_ANTI_TAMPER_CHECKPOINT();` checkpoint silently
    // corrupts the final 128-bit decrypt key without requiring an instant flag.
    let mut checkpoints=0u32;
    let make_checkpoint=|w:&mut [u32;4],rng:&mut crate::emit::Rng,checkpoints:&mut u32| -> Result<Vec<Stat>,String> {
        let a0=(rng.next() as u32)|1;
        let x1=(rng.next() as u32)|1;
        let a2=(rng.next() as u32)|1;
        let x3=(rng.next() as u32)|1;
        w[0]=w[0].wrapping_add(a0);
        w[1]^=x1;
        w[2]=w[2].wrapping_add(a2);
        w[3]^=x3;
        *checkpoints+=1;
        let code=format!(
            "if not {detected} then \
             {w0_name}=({w0_name}+{a0})%4294967296;\
             {w1_name}=bit32.bxor({w1_name},{x1});\
             {w2_name}=({w2_name}+{a2})%4294967296;\
             {w3_name}=bit32.bxor({w3_name},{x3});\
             {cnt_name}={cnt_name}+1 end"
        );
        crate::parser::parse(&code)
    };

    // Concrete local integrity check on primitive bit32/string.pack/buffer/C-builtin identity used for key derivation.
    let probe_a=(rng.next() as u32)|0x1357_9bdf;
    let probe_b=(rng.next() as u32)|0x2468_ace1;
    let probe_x=probe_a ^ probe_b;
    let probe_rot=probe_a.rotate_left(7);
    let prim_check_src=format!(
        "do local _tc=string.char(91,67,93);if debug.info(bit32.bxor,\"s\")~=_tc or debug.info(bit32.lrotate,\"s\")~=_tc or debug.info(pcall,\"s\")~=_tc or debug.info(rawget,\"s\")~=_tc or debug.info(table.freeze,\"s\")~=_tc or debug.info(string.byte,\"s\")~=_tc or debug.info(buffer.readu8,\"s\")~=_tc or bit32.bxor({probe_a},{probe_b})~={probe_x} or bit32.lrotate({probe_a},7)~={probe_rot} or string.byte(string.pack('<I4',{probe_a}),1)~={} then Stage1Failure();return end;local _pb=buffer.create(4);buffer.writeu32(_pb,0,{probe_a});if buffer.readu32(_pb,0)~={probe_a} then Stage1Failure();return end;buffer.fill(_pb,0,0) end",
        probe_a & 255
    );
    let prim_check=crate::parser::parse(&prim_check_src)?;

    let mut out=crate::parser::parse(&format!(
        "local {detected},{w0_name},{w1_name},{w2_name},{w3_name},{cnt_name}=false,{},{},{},{},0",
        init_w[0],init_w[1],init_w[2],init_w[3]
    ))?;

    let mut inserted_prim=false;
    for st in b {
        let is_failure_decl=matches!(&st,Stat::Local(ln,_) if ln==&["Stage1Failure"]);
        let mut piece=vec![st];
        expand_key_checkpoints(&mut piece,&mut || make_checkpoint(&mut w,&mut rng,&mut checkpoints))?;
        out.extend(piece);
        if is_failure_decl && !inserted_prim {
            out.extend(prim_check.clone());
            out.extend(make_checkpoint(&mut w,&mut rng,&mut checkpoints)?);
            inserted_prim=true;
        }
    }
    // Always add one final checkpoint fold so even minimal VM1 stubs fold key state.
    out.extend(make_checkpoint(&mut w,&mut rng,&mut checkpoints)?);

    let target=BuildKeys::bytes_to_words(key);
    let delta:[u32;4]=[
        target[0].wrapping_sub(w[0]),
        target[1]^w[1],
        target[2].wrapping_sub(w[2]),
        target[3]^w[3],
    ];
    let p0=((rng.next() as u32)|1)%65521 + 17;
    let p2=((rng.next() as u32)|1)%65521 + 19;
    let p3=((rng.next() as u32)|1)%65521 + 23;
    let env_name=fresh_name(&mut names,"Vm1Env");
    let mut env_entries=String::new();
    for (sid,gname) in vm3_slots {
        env_entries.push_str(&format!("[{sid}]={gname},"));
    }
    let payload_name=fresh_name(&mut names,"Vm1Received");
    let (receive,extra)=if let Some(function)=receiver {
        let st_name=fresh_name(&mut names,"Vm1LSt");
        let ok_name=fresh_name(&mut names,"Vm1LOk");
        let xl_name=fresh_name(&mut names,"Vm1LXl");
        let xr_name=fresh_name(&mut names,"Vm1LXr");
        let mut lrng=crate::emit::Rng::new(seed^0x504c_8e2a_19f4_c37d);
        let mut lst:Vec<u32>=Vec::with_capacity(5);
        while lst.len()<5 {
            let v=((lrng.next()%800_000)+10_000) as u32;
            if !lst.contains(&v) {lst.push(v);}
        }
        let (s0,s1,s2,s3,sdone)=(lst[0],lst[1],lst[2],lst[3],lst[4]);
        let xc0=(lrng.next() as u32)|1;
        let xc1=(lrng.next() as u32)|1;
        (format!(
            "local {ok_name},{payload_name}\n\
             local {st_name},{xl_name},{xr_name}={s0},{xc0},{xc1}\n\
             while {st_name}~={sdone} do\n\
               {xl_name}=({xl_name}+bit32.bxor(bit32.lshift({xr_name},4)+{xr_name},bit32.rshift({xr_name},5)+{xc0}))%4294967296\n\
               {xr_name}=({xr_name}+bit32.bxor({xl_name},bit32.lshift({xl_name},3)+{xc1}))%4294967296\n\
               if {st_name}<{s1} then\n\
                 if {st_name}=={s0} then\n\
                   if {info_fn}({invoke},\"s\")~={tag_c} then Stage1Failure();return end\n\
                   {st_name}={s1}\n\
                 elseif {st_name}=={s2} then\n\
                   if not {ok_name} or {value_type}({payload_name})~=\"string\" or #{payload_name}<1 or #{payload_name}>67108864 then return end\n\
                   {st_name}={sdone}\n\
                 elseif {st_name}=={s3} then\n\
                   Stage1Failure();return\n\
                 else return end\n\
               else\n\
                 if {st_name}=={s1} then\n\
                   {ok_name},{payload_name}={invoke}({function},Stage1Failure)\n\
                   {st_name}={s2}\n\
                 elseif {st_name}=={s2} then\n\
                   if not {ok_name} or {value_type}({payload_name})~=\"string\" or #{payload_name}<1 or #{payload_name}>67108864 then return end\n\
                   {st_name}={sdone}\n\
                 elseif {st_name}=={s0} then\n\
                   if {info_fn}({invoke},\"s\")~={tag_c} then Stage1Failure();return end\n\
                   {st_name}={s1}\n\
                 else Stage1Failure();return end\n\
               end\n\
             end\n"
        ),format!(",{payload_name}"))
    }else{(String::new(),String::new())};
    let key_buf = fresh_name(&mut names, "Vm1Kb");
    let k0_name = fresh_name(&mut names, "Vm1K0");
    let k1_name = fresh_name(&mut names, "Vm1K1");
    let k2_name = fresh_name(&mut names, "Vm1K2");
    let k3_name = fresh_name(&mut names, "Vm1K3");
    // Explicit Stage1Failure still aborts; silently skipped `LF_ANTI_TAMPER_CHECKPOINT();`
    // checkpoints NEVER compare `if key == expected` — they directly construct the
    // 4-word decryption key via buffer + bit32 so skipping any check corrupts the
    // key passed to `decrypt(main_vm, k0, k1, k2, k3)` downstream.
    let finalize=format!(
        "if {detected} then return end\n\
         local {diff_name}=({cnt_name}-{checkpoints})%4294967296\n\
         local {key_buf}=buffer.create(16)\n\
         buffer.writeu32({key_buf},0,bit32.byteswap(({w0_name}+{}+({diff_name}*{p0})%4294967296)%4294967296))\n\
         buffer.writeu32({key_buf},4,bit32.byteswap(bit32.bxor({w1_name},{},{diff_name})))\n\
         buffer.writeu32({key_buf},8,bit32.byteswap(({w2_name}+{}+({diff_name}*{p2})%4294967296)%4294967296))\n\
         buffer.writeu32({key_buf},12,bit32.byteswap(bit32.bxor({w3_name},{},({diff_name}*{p3})%4294967296)))\n\
         local {k0_name}, {k1_name}, {k2_name}, {k3_name}=bit32.byteswap(buffer.readu32({key_buf},0)),bit32.byteswap(buffer.readu32({key_buf},4)),bit32.byteswap(buffer.readu32({key_buf},8)),bit32.byteswap(buffer.readu32({key_buf},12))\n\
         buffer.fill({key_buf},0,0)\n\
         local {env_name}={{{env_entries}}}\n\
         {receive}return {k0_name},{k1_name},{k2_name},{k3_name},{env_name}{extra}",
        delta[0],delta[1],delta[2],delta[3]
    );
    out.extend(crate::parser::parse(&finalize)?);
    rename_block(&mut out);
    crate::macros::protect_native_literals(&mut out)?;

    if count_only {
        return crate::lower::lower(&out);
    }

    // Preserve explicit LF_PROTECT_VIRTUALIZE declarations in supplied checks
    // and callbacks. A payload receiver itself is an ordinary main-VM function.
    crate::protect::harden_protected_ast(&mut out, seed ^ 0x504c_a192_7d3e_48b1);
    crate::protect::invert_branches(&mut out, seed ^ 0x31a9_5c02_77de_44b1);
    crate::protect::opaque_predicates(&mut out, seed ^ 0x82b4_7e19_10f3_a6c5);
    crate::protect::invert_branches(&mut out, seed ^ 0x6c42_9d17_5a08_f3e1);

    let mut p=crate::lower::lower(&out)?;
    crate::protect::encrypt_booleans(&mut p);
    crate::protect::fuse_custom_ops(&mut p);
    crate::lifetime::release_dead_scalars(&mut p);
    // Harden only explicitly marked functions. Ordinary receiver constants keep
    // the main VM's caching policy; LF_ENCSTR/LF_ENCNUM remain opt-in and uncached.
    if hooks.receiver.is_some() {
        crate::protect::harden_protected_protos(&mut p, seed ^ 0x504c_3b71_9a02_e64f);
        crate::protect::encrypt_macro_consts_in_bytecode(&mut p, seed ^ 0x504c_7e18_c295_3a0d);
        crate::protect::trampoline_cold_jmps(&mut p, seed ^ 0x504c_d462_1f83_9b71);
    }
    crate::reach::prune(&mut p);
    crate::package::preflight(&p)?;
    Ok(p)
}

fn is_success_marker(stat:&Stat)->bool {
    matches!(stat,Stat::Call(Expr::Call(f,args)) if matches!(&**f,Expr::Name(n) if n=="LF_ANTI_TAMPER_CHECKPOINT") && args.is_empty())
}

/// Checkpoints are compiler intrinsics, with an explicit local placeholder in
/// each supplied check source. The declaration must not reach macro lowering.
fn remove_checkpoint_declaration(block:&mut Block)->Result<(),String> {
    let mut declarations=0;
    let mut malformed=false;
    block.retain(|s| {
        if let Stat::Local(names,values)=s {
            if names.iter().any(|n|n=="LF_ANTI_TAMPER_CHECKPOINT") {
                declarations+=1;
                malformed|=names.len()!=1 || !values.is_empty();
                return false;
            }
        }
        true
    });
    if declarations!=1 || malformed {
        return Err("VM1 source must declare exactly one local LF_ANTI_TAMPER_CHECKPOINT without an initializer".into());
    }
    Ok(())
}

/// Replace every `LF_ANTI_TAMPER_CHECKPOINT();` checkpoint anywhere in the AST
/// (including inside helper functions and `if` branches without an `else` flag)
/// with an order-independent key-folding step.
fn expand_key_checkpoints(block:&mut Block,fold:&mut impl FnMut()->Result<Block,String>)->Result<(),String> {
    let mut output=Vec::new();
    for mut stat in std::mem::take(block) {
        if is_success_marker(&stat) {
            output.extend(fold()?);
            continue;
        }
        checkpoint_stat(&mut stat,fold)?;
        output.push(stat);
    }
    *block=output;
    Ok(())
}
fn checkpoint_expr(e:&mut Expr,f:&mut impl FnMut()->Result<Block,String>)->Result<(),String> {
    match e {
        Expr::Name(n) if n=="LF_ANTI_TAMPER_CHECKPOINT"=>return Err("LF_ANTI_TAMPER_CHECKPOINT must be a standalone call with no arguments".into()),
        Expr::Function(func)=>expand_key_checkpoints(&mut func.body,f)?,
        Expr::Index(a,b)|Expr::Binop(_,a,b)=>{checkpoint_expr(a,f)?;checkpoint_expr(b,f)?;},
        Expr::Field(a,_)|Expr::Unop(_,a)|Expr::Paren(a)=>checkpoint_expr(a,f)?,
        Expr::Call(a,args)|Expr::Method(a,_,args)=>{checkpoint_expr(a,f)?;for e in args {checkpoint_expr(e,f)?;}},
        Expr::IfElse{cond,then_,else_}|Expr::IfLet{value:cond,then_,else_,..}=>for e in [cond,then_,else_] {checkpoint_expr(e,f)?;},
        Expr::Table(items)=>for item in items {match item {TableItem::Positional(e)|TableItem::Named(_,e)=>checkpoint_expr(e,f)?,TableItem::Keyed(k,v)=>{checkpoint_expr(k,f)?;checkpoint_expr(v,f)?;}}},
        _=>{},
    }
    Ok(())
}
fn checkpoint_stat(s:&mut Stat,f:&mut impl FnMut()->Result<Block,String>)->Result<(),String> {
    match s {
        Stat::Local(_,v)|Stat::Return(v)=>for e in v {checkpoint_expr(e,f)?;},
        Stat::LocalFunction(_,func)|Stat::FunctionDecl{func,..}=>expand_key_checkpoints(&mut func.body,f)?,
        Stat::Assign(a,b)=>for e in a.iter_mut().chain(b) {checkpoint_expr(e,f)?;},
        Stat::CompoundAssign{target,value,..}=>{checkpoint_expr(target,f)?;checkpoint_expr(value,f)?;},
        Stat::Call(e)=>checkpoint_expr(e,f)?,Stat::Do(b)=>expand_key_checkpoints(b,f)?,
        Stat::If{arms,else_body}=>{for(e,b)in arms {checkpoint_expr(e,f)?;expand_key_checkpoints(b,f)?;}if let Some(b)=else_body {expand_key_checkpoints(b,f)?;}},
        Stat::While{cond,body}|Stat::Repeat{cond,body}=>{checkpoint_expr(cond,f)?;expand_key_checkpoints(body,f)?;},
        Stat::NumericFor{start,end,step,body,..}=>{checkpoint_expr(start,f)?;checkpoint_expr(end,f)?;if let Some(e)=step {checkpoint_expr(e,f)?;}expand_key_checkpoints(body,f)?;},
        Stat::GenericFor{exprs,body,..}=>{for e in exprs {checkpoint_expr(e,f)?;}expand_key_checkpoints(body,f)?;},
        _=>{},
    }
    Ok(())
}

#[cfg(test)]
mod numeric_marker_tests {
    use super::*;
    #[test]
    fn checkpoint_calls_are_ast_intrinsics_not_text_substitutions() {
        let checks="local LF_ANTI_TAMPER_CHECKPOINT;local literal='LF_ANTI_TAMPER_CHECKPOINT()';-- LF_ANTI_TAMPER_CHECKPOINT()\nlocal function f()if true then LF_ANTI_TAMPER_CHECKPOINT()end end;LF_ANTI_TAMPER_CHECKPOINT()";
        let mut body=crate::parser::parse(checks).unwrap();
        remove_checkpoint_declaration(&mut body).unwrap();
        let mut count=0;
        expand_key_checkpoints(&mut body,&mut ||{count+=1;Ok(Vec::new())}).unwrap();
        assert_eq!(count,2);
        assert_eq!(body[0],Stat::Local(vec!["literal".into()],vec![Expr::Str(b"LF_ANTI_TAMPER_CHECKPOINT()".to_vec())]));
        for declaration in ["", "local LF_ANTI_TAMPER_CHECKPOINT=1", "local LF_ANTI_TAMPER_CHECKPOINT,x", "local LF_ANTI_TAMPER_CHECKPOINT;local LF_ANTI_TAMPER_CHECKPOINT"] {
            assert!(remove_checkpoint_declaration(&mut crate::parser::parse(declaration).unwrap()).is_err());
        }
        for invalid in ["LF_ANTI_TAMPER_CHECKPOINT(1)","return LF_ANTI_TAMPER_CHECKPOINT()","local alias=LF_ANTI_TAMPER_CHECKPOINT"] {
            let mut body=crate::parser::parse(invalid).unwrap();
            assert!(expand_key_checkpoints(&mut body,&mut ||Ok(Vec::new())).is_err());
        }
    }
    #[test]
    fn bounded_studio_structure() {
        if std::env::var_os("LUAFUR_STRUCTURE_STUDIO_FIXTURES").is_none(){return;}
        let keys=BuildKeys::deterministic_test(42);
        let source="local t=os.clock();local x=0;for i=1,200 do x+=i end;assert(x==20100);assert(LF_ENCSTR('studio macro')=='studio macro');assert(LF_ENCNUM(-42.5)==-42.5);local function f(n)if n==0 then return 1 end;return n*f(n-1)end;assert(f(5)==120);return {value=x,elapsed=os.clock()-t}";
        let mut block=crate::parser::parse(source).unwrap();
        crate::protect::invert_branches(&mut block,42);crate::protect::opaque_predicates(&mut block,42);
        let mut p=crate::lower::lower(&block).unwrap();crate::protect::encrypt_booleans(&mut p);
        for _ in 0..3{crate::protect::fuse_custom_ops(&mut p);}
        crate::lifetime::release_dead_scalars(&mut p);crate::protect::insert_junk(&mut p,42);crate::reach::prune(&mut p);
        let gate=witness_program(super::source(true),"error('BOUNDED_STUDIO_DETECTION',0)",&keys.gate_key,42^0x2a71_8c03_9f44_d15e,&[]).unwrap();
        let stage=crate::core2::emit_bootstrap_stage_art(&gate,42^0x18ac_3705_f029_4d62,true,&keys.bootstrap_keys(),&[]);
        let directory=std::path::Path::new("target/intense-fixtures");std::fs::create_dir_all(directory).unwrap();
        for intense in [false,true] {
            let body=crate::core2::emit_structure_fixture(&p,42,&keys,&stage,b"\nSTUDIO_PRIVATE_ART_TABLE\n /\\_/\\\n",intense);
            let body=crate::parser::const_scalar_declarations(&crate::emit::minify(&body)).unwrap();
            std::fs::write(directory.join(format!("studio-{intense}.luau")),format!("-- TEST ONLY: bounded diagnostic failure sink\n{body}")).unwrap();
        }
    }
    #[test]
    fn receiver_uses_main_mode_and_preserves_explicit_protected_children() {
        let checks="local LF_ANTI_TAMPER_FLAG;local LF_ANTI_TAMPER_CHECKPOINT;--[[CUSTOM_ANTI_TAMPER]]\nreturn LF_ANTI_TAMPER_KEY";
        for marked in [false,true] {
            let callback=if marked {"LF_PAYLOAD_LOADER(function()local f=LF_PROTECT_VIRTUALIZE(function()return 'secret',73.25 end);return f()end)"}
                else {"LF_PAYLOAD_LOADER(function()local f=function()return 'ordinary receiver',73.25 end;return f()end)"};
            let mut body=crate::parser::parse(callback).unwrap();
            let hooks=crate::macros::extract_build_hooks(&mut body).unwrap();
            let p=witness_program_hooks(checks,"return",&[0;16],42,&[],&hooks).unwrap();
            let mut flat=vec![];crate::emit::flatten(&p,&mut flat);
            assert_eq!(flat.iter().any(|f|f.proto.hardened_layer),marked);
            if !marked {
                assert!(flat.iter().any(|f|f.proto.consts.iter().any(|c|matches!(c,crate::ir::Const::Num(n) if *n==73.25))));
                assert!(flat.iter().any(|f|f.proto.consts.iter().any(|c|matches!(c,crate::ir::Const::Str(s) if s==b"ordinary receiver"))));
            }
        }
    }
    #[test]
    fn custom_aes_receiver_fixture() {
        // This AES implementation is guest source inside the callback, not a
        // native exemption or the VM's own constant decoder. Compare against
        // the Rust AES oracle as well as round-tripping the actual payload.
        let helper=crate::crypto::aes128_ctr_luau("UserAes","X","L","R","A",""," ");
        let message=b"receiver AES vector\0binary\xff data";
        let key:[u8;16]=std::array::from_fn(|i|i as u8);
        let cipher=crate::crypto::aes128_ctr(message,&key,0x12345678);
        let words=key.chunks_exact(4).map(|b|u32::from_le_bytes(b.try_into().unwrap()).to_string()).collect::<Vec<_>>().join(",");
        let source=format!(r#"LF_PAYLOAD_LOADER(function()
local X,L,R,A=bit32.bxor,bit32.lshift,bit32.rshift,bit32.band
{helper}
local Rk=UserAes(nil,nil,{words})
assert(#Rk==176)
local function Crypt(Data)
 RECEIVER_MODE_PROBE()
 local Input=buffer.fromstring(Data);local Output=buffer.create(#Data);local Scratch={{}}
 for Block=0,#Data-1,16 do
  UserAes(305419896,Block//16,nil,nil,nil,nil,Rk,Scratch)
  for J=0,math.min(15,#Data-Block-1) do buffer.writeu8(Output,Block+J,X(buffer.readu8(Input,Block+J),Scratch[J+1])) end
 end
 return buffer.tostring(Output)
end
assert(Crypt({plain})=={cipher})
assert(Crypt({cipher})=={plain})
return Crypt(Crypt(FETCH_OWNED_PAYLOAD()))
end)
FINISHED()
print("CUSTOM_AES_RECEIVER_OK")
"#,plain=crate::emit::lua_string(message),cipher=crate::emit::lua_string(&cipher));
        crate::parser::parse(&source).unwrap();
        std::fs::create_dir_all("target/receiver-main").unwrap();
        std::fs::write("target/receiver-main/aes-source.luau",source).unwrap();
    }
    #[test]
    fn custom_callbacks_cannot_accidentally_capture_supplied_check_locals() {
        let mut body=crate::parser::parse("LF_RUNTIME_CHECK(function()return HOST_CHECK() end);LF_PAYLOAD_LOADER(function()return HOST_FETCH() end)").unwrap();
        let hooks=crate::macros::extract_build_hooks(&mut body).unwrap();
        assert!(body.is_empty());
        let checks="local LF_ANTI_TAMPER_FLAG;local LF_ANTI_TAMPER_CHECKPOINT;local HOST_CHECK,HOST_FETCH=false,false;--[[CUSTOM_ANTI_TAMPER]]\nreturn LF_ANTI_TAMPER_KEY";
        let p=witness_program_hooks(checks,"return",&[0;16],42,&[],&hooks).unwrap();
        let mut flat=vec![];crate::emit::flatten(&p,&mut flat);
        for name in [b"HOST_CHECK".as_slice(),b"HOST_FETCH".as_slice()] {
            assert!(flat.iter().any(|f|f.proto.code.iter().any(|i|matches!(i,crate::ir::Insn::GetGlobal{name:k,..} if matches!(&f.proto.consts[*k as usize],crate::ir::Const::Str(s) if s==name)))));
        }
    }
    #[test]
    fn bounded_studio_renderers() {
        if std::env::var_os("LUAFUR_DUAL_STUDIO_FIXTURES").is_none() {return;}
        let keys=BuildKeys::deterministic_test(42);
        for index in 1..=3 {
            let path=format!("target/dual-renderers/native-{index}.luau");
            let source=std::fs::read_to_string(path).unwrap();
            let mut block=crate::parser::parse(&source).unwrap();
            crate::protect::invert_branches(&mut block,42);
            crate::protect::opaque_predicates(&mut block,42);
            let mut p=crate::lower::lower(&block).unwrap();
            crate::protect::encrypt_booleans(&mut p);
            for _ in 0..3 {crate::protect::fuse_custom_ops(&mut p);}
            crate::lifetime::release_dead_scalars(&mut p);
            crate::protect::insert_junk(&mut p,42);
            crate::reach::prune(&mut p);
            crate::package::preflight(&p).unwrap();
            let profile=std::env::var_os("LUAFUR_PROFILE_OPS").is_some();
            let (slots,imports)=crate::core2::assign_std_slots_for_proto(&p,true,42^0x5d1e_a492_b073_c8f1);
            let gate=witness_program(super::source(true),"error('BOUNDED_STUDIO_DETECTION',0)",&keys.gate_key,42^0x2a71_8c03_9f44_d15e,&imports).unwrap();
            let stage=crate::core2::emit_bootstrap_stage_art(&gate,42^0x18ac_3705_f029_4d62,true,&keys.bootstrap_keys(),&[]);
            let body=if profile {crate::core2::emit_three_vm(&p,42,true,&keys,false,crate::config::Preset::Hardened).unwrap()} else {crate::core2::emit_v7_with_stage_art(&p,42,true,&keys,&stage,crate::config::Preset::Hardened,&slots,&[])};
            let body=crate::parser::const_scalar_declarations(&emit::minify(&body)).unwrap();
            let name=if profile {"op-profile"}else{"full-gate"};
            std::fs::write(format!("target/dual-renderers/{name}-{index}.luau"),format!("-- TEST ONLY: diagnostic fixture\n{body}")).unwrap();
        }
    }
    #[test]
    fn numeric_keys_depend_on_explicit_success_markers() {
        let checks="local LF_ANTI_TAMPER_FLAG;local LF_ANTI_TAMPER_CHECKPOINT; if true then LF_ANTI_TAMPER_CHECKPOINT(); end;return LF_ANTI_TAMPER_KEY";
        let mut body=crate::parser::parse(checks).unwrap();
        remove_checkpoint_declaration(&mut body).unwrap();
        let mut count=0;
        expand_key_checkpoints(&mut body,&mut ||{count+=1;crate::parser::parse("local checkpoint=true")}).unwrap();
        assert_eq!(count,1);
        let words=BuildKeys::bytes_to_words(&BuildKeys::deterministic_test(42).gate_key);
        if std::env::var_os("STYLIT_ROLE_FIXTURES").is_some() || std::env::var_os("LUAFUR_ROLE_FIXTURES").is_some() {
            let d=std::path::Path::new("target/role-fixtures");std::fs::create_dir_all(d).unwrap();
            for (name,source,mode) in [
                ("success",checks,"good"),
                ("skipped","local LF_ANTI_TAMPER_FLAG;local LF_ANTI_TAMPER_CHECKPOINT;for i=1,1 do if true then break end;LF_ANTI_TAMPER_CHECKPOINT(); end;return LF_ANTI_TAMPER_KEY","corrupt"),
                ("optional","local LF_ANTI_TAMPER_FLAG;local LF_ANTI_TAMPER_CHECKPOINT;if false then LF_ANTI_TAMPER_CHECKPOINT(); end;LF_ANTI_TAMPER_CHECKPOINT(); return LF_ANTI_TAMPER_KEY","corrupt"),
                ("repeated","local LF_ANTI_TAMPER_FLAG;local LF_ANTI_TAMPER_CHECKPOINT;for i=1,2 do LF_ANTI_TAMPER_CHECKPOINT() end;return LF_ANTI_TAMPER_KEY","corrupt"),
                ("caught","local LF_ANTI_TAMPER_FLAG;local LF_ANTI_TAMPER_CHECKPOINT;pcall(LF_ANTI_TAMPER_FLAG);LF_ANTI_TAMPER_CHECKPOINT(); return LF_ANTI_TAMPER_KEY","nil"),
            ] {
                let keys=BuildKeys::deterministic_test(42);
                let p=witness_program(source,"return",&keys.gate_key,42,&[]).unwrap();
                let code=crate::emit::minify(&crate::core2::emit_bootstrap(&p,42,false,&keys.bootstrap_keys()));
                let assertion=match mode {
                    "good"=>format!("assert(a=={} and b=={} and c=={} and d=={} and type(e)=='table')",words[0],words[1],words[2],words[3]),
                    "corrupt"=>format!("assert(type(a)=='number' and type(b)=='number' and type(c)=='number' and type(d)=='number' and not (a=={} and b=={} and c=={} and d=={}))",words[0],words[1],words[2],words[3]),
                    _=>"assert(a==nil and b==nil and c==nil and d==nil)".into(),
                };
                std::fs::write(d.join(format!("{name}.luau")),format!("local function run(...) {code} end;local a,b,c,d,e=run();{assertion};print('MARKER_OK')")).unwrap();
            }
        }
    }
}

#[allow(dead_code)]
fn program(checks:&str,fallback:&str,key:&[u8;16])->Result<Proto,String> {
    verdict_program(checks,fallback,Expr::Str(key.to_vec()))
}
#[allow(dead_code)]
fn verdict_program(checks:&str,fallback:&str,result:Expr)->Result<Proto,String> {
    let mut b=crate::parser::parse_located(checks)?;
    remove_checkpoint_declaration(&mut b)?;
    // The compatibility backend emits only a verdict, not a witness key.
    expand_key_checkpoints(&mut b,&mut ||Ok(Vec::new()))?;
    let mut names=std::collections::HashSet::new();
    for text in [checks,fallback] {
        for token in crate::lexer::lex(text).map_err(|error|error.to_string())? {
            if let crate::token::Tok::Name(name)=token.tok {names.insert(name);}
        }
    }
    let mut index=0;
    let detected=loop {
        let candidate=format!("Vm1Detected{index}");
        if !names.contains(&candidate) {break candidate;}
        index+=1;
    };
    let Some(Stat::Return(values))=b.last_mut() else {return Err("VM1 source has no success-key return".into());};
    if values.len()!=1 || !matches!(&values[0],Expr::Name(n) if n=="LF_ANTI_TAMPER_KEY") {return Err("VM1 success return must be LF_ANTI_TAMPER_KEY".into());}
    values[0]=result;
    rename_block(&mut b);
    let mut bound=0;
    for s in &mut b {if let Stat::Local(names,values)=s {if names==&["Stage1Failure"] && values.is_empty() {
        let mut body=crate::parser::parse(fallback)?;
        body.insert(0,Stat::Assign(vec![Expr::Name(detected.clone())],vec![Expr::Bool(true)]));
        values.push(Expr::Function(Func{debug_name:None,noinline:false,native_hint:false,params:vec![],is_vararg:false,body}));bound+=1;
    }}}
    if bound!=1 {return Err("VM1 source must declare exactly one failure placeholder".into());}
    b.insert(0,Stat::Local(vec![detected.clone()],vec![Expr::Bool(false)]));
    b.insert(b.len()-1,Stat::If{arms:vec![(Expr::Name(detected),vec![Stat::Return(vec![])])],else_body:None});
    let mut p=crate::lower::lower(&b)?;crate::lifetime::release_dead_scalars(&mut p);crate::package::preflight(&p)?;Ok(p)
}
pub fn native_factory_count_for(roblox:bool)->Result<usize,String> {
    Ok(witness_program_hooks_mode(source(roblox),fallback_source(),&[0;16],1,&[],&crate::macros::BuildHooks::default(),true)?.raw_packs.len())
}
pub fn native_factory_count_for_hooks(roblox:bool,enabled:bool,hooks:&crate::macros::BuildHooks)->Result<usize,String> {
    let stub="local LF_ANTI_TAMPER_FLAG;local LF_ANTI_TAMPER_CHECKPOINT;--[[CUSTOM_ANTI_TAMPER]]\nreturn LF_ANTI_TAMPER_KEY";
    Ok(witness_program_hooks_mode(if enabled{source(roblox)}else{stub},fallback_source(),&[0;16],1,&[],hooks,true)?.raw_packs.len())
}
#[allow(dead_code)]
pub fn stage1(keys:&BuildKeys,seed:u64,roblox:bool,enabled:bool)->Result<String,String> {
    stage1_v7(keys,seed,roblox,enabled,&[],&[])
}
pub fn stage1_v7(keys:&BuildKeys,seed:u64,roblox:bool,enabled:bool,vm3_slots:&[(u16,String)],art:&[u8])->Result<String,String> {
    stage1_v7_hooks(keys,seed,roblox,enabled,vm3_slots,art,&crate::macros::BuildHooks::default())
}
pub fn stage1_v7_hooks(keys:&BuildKeys,seed:u64,roblox:bool,enabled:bool,vm3_slots:&[(u16,String)],art:&[u8],hooks:&crate::macros::BuildHooks)->Result<String,String> {
    let stub="local LF_ANTI_TAMPER_FLAG;local LF_ANTI_TAMPER_CHECKPOINT;\n--[[CUSTOM_ANTI_TAMPER]]\nreturn LF_ANTI_TAMPER_KEY";
    let p=witness_program_hooks(if enabled {source(roblox)}else{stub},fallback_source(),&keys.gate_key,seed^0x2a71_8c03_9f44_d15e,vm3_slots,hooks)?;
    let bootstrap=keys.bootstrap_keys();
    if hooks.receiver.is_some() {
        return Ok(crate::core2::emit_receiver_stage(&p,seed^0x18ac_3705_f029_4d62,roblox,&bootstrap,art));
    }
    Ok(crate::core2::emit_bootstrap_stage_art(&p,seed^0x18ac_3705_f029_4d62,roblox,&bootstrap,art))
}
#[allow(dead_code)]
pub fn verified_stage(keys:&BuildKeys,seed:u64,roblox:bool,enabled:bool)->Result<String,String> {
    let p=if enabled {verdict_program(source(roblox),fallback_source(),Expr::Bool(true))?} else {
        crate::lower::lower(&vec![Stat::Return(vec![Expr::Bool(true)])])?
    };
    Ok(crate::core2::emit_bootstrap(&p,seed^0x18ac_3705_f029_4d62,roblox,&keys.bootstrap_keys()))
}
pub fn reserve_stage(stage:&str,reserved:&mut Vec<String>) {
    for t in crate::lexer::lex(stage).expect("VM1 output parses") {if let crate::token::Tok::Name(n)=t.tok {reserved.push(n);}}
}

#[cfg(test)]
#[test]
fn guest_env_checkpoint_diagnostic_fixture() {
    if std::env::var_os("LF_GUEST_VM1_DIAGNOSTIC").is_none(){return;}
    let roblox=std::env::var_os("STYLIT_SANDBOX_DIAGNOSTIC").is_none();
    let keys=BuildKeys::deterministic_test(9023744658744808297);
    let checks=source(roblox).lines().enumerate().map(|(i,line)| {
        line.replace("LF_ANTI_TAMPER_FLAG()",&format!("error('TEST_ONLY_FLAG_LINE_{}',0)",i+1)).replace("OnFlag()",&format!("error('TEST_ONLY_FLAG_LINE_{}',0)",i+1)).replace("LF_ANTI_TAMPER_CHECKPOINT();",&format!("script:SetAttribute('CP_{}',(script:GetAttribute('CP_{}') or 0)+1);LF_ANTI_TAMPER_CHECKPOINT();",i+1,i+1))
    }).collect::<Vec<_>>().join("\n");
    let gate=witness_program(&checks,"error('TEST_ONLY_VM1_REJECTION',0)",&keys.gate_key,9023744658744808297^0x2a71_8c03_9f44_d15e,&[]).unwrap();
    let stage=crate::core2::emit_bootstrap_stage_art(&gate,9023744658744808297^0x18ac_3705_f029_4d62,roblox,&keys.bootstrap_keys(),&[]);
    let root=crate::lower::lower(&crate::parser::parse("script:SetAttribute('DIAG_APPLICATION_OK',true)").unwrap()).unwrap();
    let body=crate::core2::emit_v7_with_stage_art(&root,9023744658744808297,roblox,&keys,&stage,crate::config::Preset::Hardened,&std::collections::HashMap::new(),&[]);
    let body=crate::parser::const_scalar_declarations(&crate::emit::minify(&body)).unwrap();
    let text=format!("-- TEST ONLY: checkpoint coverage diagnostic\nlocal function check(...) {body} end;local ok,why=pcall(check);script:SetAttribute('DIAG_OK',ok);if not ok then script:SetAttribute('DIAG_ERROR',tostring(why))end;print(ok,why)");
    std::fs::create_dir_all("target/guest-environment").unwrap();std::fs::write("target/guest-environment/checkpoints.luau",text).unwrap();
}
// AST adapter for isolated lowering regression tests.
#[cfg(test)]
pub fn prepend_runtime(block:&mut Block,source:&str)->Result<(),String> {block.insert(0,Stat::Do(crate::parser::parse(source)?));Ok(())}
#[cfg(test)]
fn fixture_checks(roblox:bool)->String {
    let checks=source(roblox).replace("local folder = Instance.new(\"Folder\",coregui);","local folder = Instance.new(\"Folder\",coregui);recordFolder(folder);");
    if !roblox || std::env::var_os("LUINFUSCATOR_STUDIO_DIAGNOSTIC").is_none() {return checks;}
    // Only test copies get line-labelled, harmless failure branches. Production
    // checks and the supplied destructive fallback remain byte-identical.
    checks.lines().enumerate().map(|(i,line)| {
        line.replace("OnFlag()",&format!("error('BOUNDED_ANTI_LINE_{}',0)",i+1))
            .replace("LF_ANTI_TAMPER_FLAG()",&format!("error('BOUNDED_ANTI_LINE_{}',0)",i+1))
    }).collect::<Vec<_>>().join("\n")
}
#[cfg(test)]
pub fn test_fixtures() {
    if std::env::var_os("LUINFUSCATOR_SECURITY_FIXTURES").is_none() {return;}
    let dir=std::path::Path::new("target/security-fixtures");std::fs::create_dir_all(dir).unwrap();
    let keys=BuildKeys::deterministic_test(42);
    for roblox in [false,true] {
        let checks=fixture_checks(roblox);
        let p=program(&checks,"error('BOUNDED_VM1_DETECTION',0)",&keys.gate_key).unwrap();
        let body=crate::core2::emit_bootstrap(&p,42,roblox,&keys.bootstrap_keys());
        let code=emit::minify(&body);
        let file=if roblox {"vm1-roblox.luau"}else{"vm1-sandbox.luau"};
        std::fs::write(dir.join(file),format!("require = nil\nlocal function check(...) {code} end\nlocal ok,value=pcall(check);print(ok,value=={} and 'VM1_KEY' or value)\n",emit::lua_string(&keys.gate_key))).unwrap();
        if roblox && std::env::var_os("LUINFUSCATOR_STUDIO_DIAGNOSTIC").is_some() {
            let native=checks.replace("local LF_ANTI_TAMPER_FLAG;","local LF_ANTI_TAMPER_FLAG=function()error('BOUNDED_NATIVE_DETECTION',0)end;");
            std::fs::write(dir.join("vm1-roblox-native.luau"),format!("local LF_OBFUSCATED=false;local LF_NO_VIRTUALIZE=function(f)return f end;local LF_ANTI_TAMPER_KEY='NATIVE_SUCCESS'\nlocal function check(...) {native} end\nlocal ok,value=pcall(check);print(ok,value)\n")).unwrap();
        }
        if !roblox {std::fs::write(dir.join("vm1-sandbox-formatted.luau"),format!("require = nil\nlocal function check(...)\n{body}\nend\nlocal ok,value=pcall(check);print(ok,tostring(value))\n")).unwrap();}
    }
    let p=crate::lower::lower(&crate::parser::parse("notify('THREE_VM_OK',1+2)").unwrap()).unwrap();
    for (label,roblox,legacy) in [("sandbox",false,false),("strings",true,false),("legacy",false,true),("roblox",true,false)] {
        let checks=fixture_checks(label=="roblox");
        let result=if legacy {Expr::Str(keys.gate_key.to_vec())} else {Expr::Bool(true)};
        let good=verdict_program(&checks,"error('BOUNDED_VM1_DETECTION',0)",result.clone()).unwrap();
        let stage=crate::core2::emit_bootstrap(&good,42,roblox,&keys.bootstrap_keys());
        let returning=verdict_program("local LF_ANTI_TAMPER_FLAG;local LF_ANTI_TAMPER_CHECKPOINT;LF_ANTI_TAMPER_FLAG();return LF_ANTI_TAMPER_KEY","return 'RECORDED_FAILURE'",result.clone()).unwrap();
        let caught=verdict_program("local LF_ANTI_TAMPER_FLAG;local LF_ANTI_TAMPER_CHECKPOINT;pcall(LF_ANTI_TAMPER_FLAG);return LF_ANTI_TAMPER_KEY","error('RECORDED_FAILURE',0)",result).unwrap();
        for (case,gate) in [("success",stage.clone()),("denied","return nil".into()),("wrong-key","return string.rep('!',16)".into()),("returning-failure",crate::core2::emit_bootstrap(&returning,42,roblox,&keys.bootstrap_keys())),("caught-failure",crate::core2::emit_bootstrap(&caught,42,roblox,&keys.bootstrap_keys())),("corrupt-vm2",stage)] {
            let mut body=if legacy {emit::emit_with_stage(&p,42,roblox,&keys,&gate)}else{crate::core2::emit_with_stage(&p,42,roblox,&keys,&gate)};
            if case=="corrupt-vm2" {
                let encoded=crate::constants::vm2_payload(&keys,42,&emit::payload_alphabet(42));
                assert_eq!(body.matches(&encoded).count(),1,"fixture VM2 ciphertext is ambiguous");
                let replacement=emit::payload_alphabet(42).into_iter().find(|&byte|byte!=encoded.as_bytes()[0]).unwrap() as char;
                body=body.replacen(&encoded,&format!("{replacement}{}",&encoded[1..]),1);
            }
            // Match the production CLI's complete styling pipeline, including
            // Roblox const emission. The failure callback alone is test-only.
            let body=emit::bloat_consts(&body,42);
            let body=emit::minify(&body);
            let body=emit::style_integer_literals(&body,42,!legacy);
            let code=if roblox {crate::parser::const_scalar_declarations(&body).unwrap()} else {body};
            let script=format!("require = nil\nnotify=function(...)print(...)end\nlocal function run(...) {code} end\nlocal ok,value=pcall(run);assert(ok,tostring(value));print('GATE_DONE')\n");
            std::fs::write(dir.join(format!("pipeline-{label}-{case}.luau")),script).unwrap();
        }
    }
    if std::env::var_os("LUINFUSCATOR_STUDIO_FIXTURES").is_some() {studio_fixtures(dir);}

}

#[cfg(test)]
fn studio_fixtures(dir:&std::path::Path) {
    let mut cases=vec![("engine".to_string(),include_str!("../tests/fixtures/roblox_engine.luau").to_string())];
    if let Some(path)=std::env::var_os("LUINFUSCATOR_STUDIO_SOURCE") {
        cases.push(("user".into(),std::fs::read_to_string(path).expect("Studio comparison source")));
    }
    let checks=fixture_checks(true);
    for (label,source) in cases {
        std::fs::write(dir.join(format!("studio-{label}-native.luau")),&source).unwrap();
        for (seed,flatten,legacy) in [(1,false,false),(42,false,false),(7,true,false),(42,false,true)] {
            let keys=BuildKeys::deterministic_test(seed);
            let mut block=crate::parser::parse(&source).unwrap();
            crate::protect::opaque_predicates(&mut block,seed);
            let mut p=crate::lower::lower(&block).unwrap();
            crate::lifetime::release_dead_scalars(&mut p);
            if flatten {crate::protect::flatten(&mut p,seed);}
            if !legacy {crate::protect::insert_junk(&mut p,seed);}
            crate::package::preflight(&p).unwrap();
            let gate=verdict_program(&checks,fallback_source(),Expr::Bool(true)).unwrap();
            let (combined,checker)=merge_fixture(&p,gate);
            let body=crate::core2::emit_combined_fixture(&combined,checker,seed,true,&keys);
            let body=emit::bloat_consts(&body,seed);
            let body=emit::minify(&body);
            let body=emit::style_integer_literals(&body,seed,!legacy);
            let body=crate::parser::const_scalar_declarations(&body).unwrap();
            let mode=if legacy {"legacy"}else if flatten {"flatten"}else{"core2"};
            std::fs::write(dir.join(format!("studio-{label}-{mode}-{seed}.luau")),format!("-- TEST ONLY: bounded Studio fixture, deterministic crypto\n{body}")).unwrap();
        }
    }
}

#[cfg(test)]
fn merge_fixture(root:&Proto,mut checker:Proto)->(Proto,usize) {
    let mut combined=root.clone();let offset=combined.raw_packs.len() as u32;
    fn shift(p:&mut Proto,offset:u32) {for i in &mut p.code {if let crate::ir::Insn::RawFunc{pack,..}=i {*pack+=offset;}}for child in &mut p.protos {shift(child,offset);}}
    shift(&mut checker,offset);combined.raw_packs.append(&mut checker.raw_packs);
    let index=combined.protos.len();combined.protos.push(checker);(combined,index)
}

/// One prototype tree and one runtime. User native packs retain their indices.
pub fn merge_program(root:&Proto,roblox:bool,enabled:bool)->Result<(Proto,usize),String> {
    let mut combined=root.clone();
    if !enabled {return Ok((combined,usize::MAX));}
    let mut checker=verdict_program(source(roblox),fallback_source(),Expr::Bool(true))?;
    let pack_base=combined.raw_packs.len() as u32;
    fn shift(p:&mut Proto,base:u32) {for insn in &mut p.code {if let crate::ir::Insn::RawFunc{pack,..}=insn {*pack+=base;}}for child in &mut p.protos {shift(child,base);}}
    shift(&mut checker,pack_base);
    combined.raw_packs.append(&mut checker.raw_packs);
    let index=combined.protos.len();combined.protos.push(checker);
    crate::package::preflight(&combined)?;
    Ok((combined,index))
}
