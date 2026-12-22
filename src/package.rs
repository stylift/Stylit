//! Versioned, bounded serialization. Validation is NOT authentication.
use crate::{crypto::BuildKeys, emit::{self, op, MaskScheme}, ir::{Const, Proto}};
use std::fmt::Write;

pub const MAX_PACKAGE: usize = 64 * 1024 * 1024;
pub const HEADER: usize = 35;
pub const VM3_FORMAT:u16=15;

#[cfg(test)]
mod routing_budget_tests {
    #[test]
    fn frozen_routing_operands_are_included_in_the_memory_budget() {
        let mut p=crate::ir::Proto::new();
        p.num_regs=1;p.code=vec![crate::ir::Insn::Move{dst:0,src:0};200_000];
        p.code.push(crate::ir::Insn::Return{start:0,count:0});
        assert!(super::preflight(&p).is_ok());
        assert!(super::preflight_intense(&p).unwrap_err().contains("metadata/cache budget"));
    }
}

pub fn preflight(root: &Proto) -> Result<(), String> {
    preflight_mode(root,false)
}
pub fn preflight_intense(root:&Proto)->Result<(),String> {
    preflight_mode(root,true)
}
fn preflight_mode(root:&Proto,intense:bool)->Result<(),String> {
    fn visit(p: &Proto, totals: &mut [usize; 5],intense:bool) -> Result<(), String> {
        totals[0] += 1;
        totals[1] += p.consts.len();
        totals[2] += p.upvals.len();
        let block_count=crate::codec::basic_blocks(p).len();
        let code_count=p.code.len()+block_count;
        totals[3] += 48 + p.upvals.len()*3 + p.protos.len()*4 + code_count*38;
        totals[4] += 768+p.upvals.len()*64+p.protos.len()*8+p.consts.len()*192+code_count*(if intense{320}else{256});
        // Private reached-capsule ownership, block receipts and mutation epoch.
        totals[4] += 128+block_count*128+p.code.iter().filter(|i|crate::codec::slot(i).is_some()).count()*32;
        if p.indirect_branches {totals[4]+=(if p.heavy_cff {512}else{128})+p.code.iter().filter(|i|matches!(i,crate::ir::Insn::Jmp{..}|crate::ir::Insn::TestJmp{..}|crate::ir::Insn::CmpJmp{..}|crate::ir::Insn::CmpJmpK{..}|crate::ir::Insn::ForPrep{..}|crate::ir::Insn::ForLoop{..}|crate::ir::Insn::TForLoop{..})).count()*128;}
        if totals[4]>MAX_PACKAGE {return Err("package exceeds the 64 MiB estimated VM metadata/cache budget".into());}
        if p.consts.len()>65535 || p.protos.len()>65535 || p.upvals.len()>65535 || p.num_params as u16>p.num_regs || code_count>1_000_000 {
            return Err("package metadata exceeds its supported field ranges".into());
        }
        for c in &p.consts {
            totals[3] += match c {
                Const::Nil=>25, Const::Bool(_)=>26, Const::Num(_)|Const::EncNum(_)=>33,
                // Count a possible host-global name copy conservatively too.
                Const::Str(s)|Const::EncStr(s)=>30+s.len()*3,
            };
        }
        if totals[0]>65535 || totals[1]>1_000_000 || totals[2]>1_000_000 || totals[3]>MAX_PACKAGE-HEADER-2 {
            return Err("package exceeds security resource limits (64 MiB; 65535 prototypes; 1000000 constants/captures)".into());
        }
        for child in &p.protos { visit(child,totals,intense)?; }
        Ok(())
    }
    // Global numeric access-key cache: at most 4096 records, each <=32 bytes
    // represented as numbers plus immutable binding metadata. Include generous
    // host-table overhead, as well as the frozen operands counted per instruction.
    visit(root,&mut [0,0,0,0,2*4096*1024],intense)?;
    let mut flat=Vec::new();emit::flatten(root,&mut flat);
    let mut globals=std::collections::HashSet::new();
    for fp in flat {
        for insn in &fp.proto.code {
            let k=match insn {
                crate::ir::Insn::GetGlobal{name,..}|crate::ir::Insn::SetGlobal{name,..}|crate::ir::Insn::GetGlobalField{name,..}=>*name as usize,
                _=>continue,
            };
            match fp.proto.consts.get(k) {
                Some(Const::Str(bytes))=>{ globals.insert(bytes); },
                _=>return Err("invalid global-name constant in compiler IR".into()),
            }
        }
    }
    if globals.len()>65535 { return Err("package has more than 65535 globals".into()); }
    Ok(())
}

pub fn wrap(body: Vec<u8>, keys: &BuildKeys, entry: usize, packs: usize, chain: bool) -> Vec<u8> {
    wrap_art(body, keys, entry, packs, chain, &[])
}

pub fn wrap_art(body: Vec<u8>, keys: &BuildKeys, entry: usize, packs: usize, chain: bool, art: &[u8]) -> Vec<u8> {
    assert!(art.len()+body.len()+HEADER<=MAX_PACKAGE,"preflight size bound must hold");
    let mut out=Vec::with_capacity(art.len()+body.len()+HEADER);
    out.extend_from_slice(art);
    out.extend_from_slice(&keys.magic);
    out.extend_from_slice(&5u16.to_le_bytes());
    out.push(u8::from(chain));
    out.extend_from_slice(&keys.build_id);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&(entry as u32).to_le_bytes());
    out.extend_from_slice(&(packs as u32).to_le_bytes());
    out.extend(body);
    out
}

/// Format 7 container: optional phase-1 decrypted ASCII art banner, per-build 4-byte
/// magic (no `LFV4`), version 7, scheme 2, plus trailing 8-byte XTEA-CBC-MAC under K3.
#[allow(dead_code)]
pub fn wrap_v7(body: Vec<u8>, keys: &BuildKeys, entry: usize, packs: usize, seed: u64) -> Vec<u8> {
    wrap_v7_art(body, keys, entry, packs, seed, &[])
}

pub fn wrap_v7_art(body: Vec<u8>, keys: &BuildKeys, entry: usize, packs: usize, seed: u64, art: &[u8]) -> Vec<u8> {
    assert!(art.len() + body.len() + HEADER + 8 <= MAX_PACKAGE, "preflight size bound must hold");
    let mut out = Vec::with_capacity(art.len() + body.len() + HEADER + 8);
    out.extend_from_slice(art);
    out.extend_from_slice(&keys.magic);
    out.extend_from_slice(&VM3_FORMAT.to_le_bytes());
    out.push(2u8);
    out.extend_from_slice(&keys.build_id);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&(entry as u32).to_le_bytes());
    out.extend_from_slice(&(packs as u32).to_le_bytes());
    out.extend(body);
    let mut comp = crate::lz4::compress(&out);
    let mut mac_rng = emit::Rng::new(seed ^ 0x9b54_e10c_73a2_68fd);
    let iv0 = mac_rng.next() as u32;
    let iv1 = mac_rng.next() as u32;
    let k3 = keys.vm3_cipher_key();
    let tag = emit::xtea_cbc_mac(&comp, &k3, iv0, iv1);
    comp.extend_from_slice(&tag);
    comp
}

#[allow(dead_code)]
pub fn loader(opnum: &[i64], scheme: &MaskScheme, keys: &BuildKeys, entry: usize, root: &Proto, pf: &[usize;18], roblox: bool, seed: u64) -> String {
    loader_inner(opnum,scheme,keys,entry,root,pf,roblox,seed,false,0)
}
pub fn loader_art(opnum: &[i64], scheme: &MaskScheme, keys: &BuildKeys, entry: usize, root: &Proto, pf: &[usize;18], roblox: bool, seed: u64, art_len: usize) -> String {
    loader_inner(opnum,scheme,keys,entry,root,pf,roblox,seed,false,art_len)
}
#[allow(dead_code)]
pub fn context_loader(opnum:&[i64],scheme:&MaskScheme,keys:&BuildKeys,entry:usize,root:&Proto,pf:&[usize;18],roblox:bool,seed:u64)->String {
    loader_inner(opnum,scheme,keys,entry,root,pf,roblox,seed,true,0)
}

/// Format 7 strict loader: verifies per-build magic, reads encrypted per-prototype
/// codec headers from inside the K3 payload, validates all polymorphic opcodes
/// with their per-opcode S_4 operand permutations and Bool/Num/Str key capsules,
/// and scrubs all metadata/art/key bytes from PAY.
#[allow(dead_code)]
pub fn v7_loader(
    isa: &crate::codec::IsaTable,
    keys: &BuildKeys,
    entry: usize,
    root: &Proto,
    pf: &[usize; 18],
    roblox: bool,
    seed: u64,
) -> String {
    v7_loader_art(isa, keys, entry, root, pf, roblox, seed, 0)
}

pub fn v7_loader_art(
    isa: &crate::codec::IsaTable,
    keys: &BuildKeys,
    entry: usize,
    root: &Proto,
    pf: &[usize; 18],
    roblox: bool,
    seed: u64,
    art_len: usize,
) -> String {
    const SOURCE: &str = include_str!("internal/PackageLoader.luau");
    static TEMPLATE: crate::native::Sealed<{ SOURCE.len() }> =
        crate::native::Sealed::new(SOURCE, 0x8173_a296_e4db_6f20);
    let mut out = TEMPLATE.reveal();
    let [kind, off, len, nonce, keyoff, kid] = crate::constants::slots(seed);
    out = out.replace(
        "@CONSTANT@",
        &format!("k[j]={{[{kind}]=tag,[{off}]=o+16,[{len}]=len,[{nonce}]=nonce,[{keyoff}]=o,[{kid}]=j-1}}"),
    );
    let magic_check = format!(
        "u8()~={} or u8()~={} or u8()~={} or u8()~={}",
        keys.magic[0], keys.magic[1], keys.magic[2], keys.magic[3]
    );
    let mut expected = String::new();
    for byte in keys.build_id {
        let _ = writeln!(expected, "  if u8()~={byte} then bad() end");
    }
    let code_header = "if not need(27) then return end\n    local Hst,Hinv,Hslt,Hprm,Hstr,Hpx=u32(),u8(),u8(),u8(),u8(),u16()\n    if Hinv%2==0 or Hprm>=24 or Hstr%2==0 then invalid=true;return end\n    local Hwk=readstr(b,o,16);o=o+16\n    local Hhl=u8();if Hhl>1 then invalid=true;return end\n    local CodeCount=u32();local clen=u32();local minc=CodeCount*6+(Hhl==1 and 8 or 0);local maxc=CodeCount*38+(Hhl==1 and 8 or 0);if CodeCount<1 or CodeCount>1000000 or clen<minc or clen>maxc then invalid=true;return end;if not need(clen) or not BudgetTake(CodeCount*128) then return end";
    let record = format!(
        "for kj=1,#k do local kd=k[kj];if kd then kd[{kind}]=bxor(kd[{kind}],Hpx);kd[{off}]=bxor(kd[{off}],Hpx);kd[{len}]=bxor(kd[{len}],Hpx);kd[{nonce}]=bxor(kd[{nonce}],Hpx);kd[{kid}]=bxor(kd[{kid}],Hpx);frz(kd) end end\n    local CodeMeta={{Hst,0,Hinv,Hslt,Hprm,Hwk,clen,nil,Hstr,Hpx,[25]=Hhl}};P[i]={{[{}]=np,[{}]=va,[{}]=nr,[{}]=u,[{}]=c,[{}]=k,[{}]=co,[{}]=CodeCount,[{}]=CodeMeta,[{}]=0,[{}]={{}},[{}]=i-1}}",
        pf[1], pf[2], pf[3], pf[4], pf[5], pf[6], pf[7], pf[8], pf[14], pf[15], pf[16], pf[17]
    );
    let _ = isa;
    let checks = "      do end".to_string();
    let validate = crate::codec::validation_v8();
    let scrub = if roblox {
        "local parts={};local cursor=0\n  for i=1,#keep do\n    local off,len=keep[i][1],keep[i][2]\n    if off>cursor then parts[#parts+1]=srep(schar(0),off-cursor) end\n    parts[#parts+1]=readstr(b,off,len);cursor=off+len\n  end\n  if cursor<n then parts[#parts+1]=srep(schar(0),n-cursor) end\n  return P,concat(parts)"
    } else {
        "local cursor=0\n  for i=1,#keep do\n    local off,len=keep[i][1],keep[i][2]\n    if off>cursor then bfill(b,cursor,0,off-cursor) end\n    cursor=off+len\n  end\n  if cursor<n then bfill(b,cursor,0,n-cursor) end\n  return P,b"
    };
    let taglen = "(tag<1 and len~=0) or ((tag>=1 and tag<=6 or (tag>=31 and tag<=35)) and len~=8) or ((tag>=7 and tag<=30 or tag==36) and len>33554432) or (tag==36 and len<=500) or ((tag==11 or tag==23) and len%2~=0)";
    for (from, to) in [
        ("@ARTOFF@", art_len.to_string()),
        ("@MAGIC@", magic_check),
        ("@TAGLEN@", taglen.to_string()),
        ("@MAXTAG@", "36".to_string()),
        ("@PARAMS@", ",ContextOpen,SlotSrc,NameDecode".to_string()),
        ("@NAMEREAD@", "local val=NameDecode(b,o,len,j)".to_string()),
        ("@VERSION@", VM3_FORMAT.to_string()),
        ("@CODEHEADER@", code_header.to_string()),
        ("@VALIDATE@", validate),
        ("@BUILD@", expected),
        ("@ENTRY@", entry.to_string()),
        ("@SCHEME@", "2".to_string()),
        ("@PACKS@", root.raw_packs.len().to_string()),
        ("@PACKARITIES@", root.raw_packs.iter().map(|p| p.params.len().to_string()).collect::<Vec<_>>().join(",")),
        ("@RECORD@", record),
        ("@CHECKS@", checks),
        ("@SCRUB@", scrub.to_string()),
    ] {
        out = out.replace(from, &to);
    }
    out = out.replace("bad()", "invalid=true;return");
    out
}
fn loader_inner(opnum:&[i64],scheme:&MaskScheme,keys:&BuildKeys,entry:usize,root:&Proto,pf:&[usize;18],roblox:bool,seed:u64,context:bool,art_len:usize)->String {
    const SOURCE: &str=include_str!("internal/PackageLoader.luau");
    static TEMPLATE: crate::native::Sealed<{SOURCE.len()}>=crate::native::Sealed::new(SOURCE,0x8173_a296_e4db_6f20);
    let mut out=TEMPLATE.reveal().replace("@NAMEREAD@", "local val=readstr(b,o,len)").replace("@MAXTAG@","17");
    let [kind,off,len,nonce,keyoff,kid]=crate::constants::slots(seed);
    out=out.replace("@CONSTANT@",&format!("k[j]={{[{kind}]=tag,[{off}]=o+16,[{len}]=len,[{nonce}]=nonce,[{keyoff}]=o,[{kid}]=j-1}}"));
    let mut expected=String::new();
    for byte in keys.build_id { let _=writeln!(expected,"  if u8()~={byte} then bad() end"); }
    let record=if context {format!("local CodeMeta={{CodeMetaFor(i-1)}};CodeMeta[7]=clen;P[i]={{[{}]=np,[{}]=va,[{}]=nr,[{}]=u,[{}]=c,[{}]=k,[{}]=co,[{}]=CodeCount,[{}]=CodeMeta,[{}]=0,[{}]={{}},[{}]=i-1}}",pf[1],pf[2],pf[3],pf[4],pf[5],pf[6],pf[7],pf[8],pf[14],pf[15],pf[16],pf[17])} else {format!("P[i]={{[{}]=np,[{}]=va,[{}]=nr,[{}]=u,[{}]=c,[{}]=k,[{}]=co,[{}]=clen//17,[{}]=i-1}}",pf[1],pf[2],pf[3],pf[4],pf[5],pf[6],pf[7],pf[8],pf[17])};
    let decode=match scheme {
        MaskScheme::Chain{seed}=>format!("{}\n      local st=CodeStart\n      for pc=1,proto[8] do\n        local base=proto[7]+(pc-1)*17\n        local q={{}}\n        for j=0,16 do\n          st=bxor(st,lshift(st,13));st=bxor(st,rshift(st,17));st=bxor(st,lshift(st,5))\n          local ct=readu8(b,base+j);q[j]=bxor(ct,band(st,255));st=bxor(st,ct)\n        end",emit::instruction_stream_start_luau(*seed,"proto[17]")),
        MaskScheme::Positional{m}=>format!("for pc=1,proto[8] do\n        local base=proto[7]+(pc-1)*17\n        local mi=(pc-1)*{}+{};local q={{}}\n        for j=0,16 do q[j]=bxor(readu8(b,base+j),(mi+j*{})%256) end",m[0],m[2],m[1]),
    };
    let mut branches=Vec::new();
    for id in 0..op::COUNT {
        let (arity,check)=match id {
            op::MOVE|op::GETUPVAL|op::SETUPVAL=> (2,match id {op::MOVE=>"reg(a);reg(b)",op::GETUPVAL=>"reg(a);if b>=#proto[4] then bad() end",_=>"reg(b);if a>=#proto[4] then bad() end"}),
            op::LOADNIL|op::NEWTABLE|op::CLEARONE=>(1,"reg(a)"),
            op::LOADBOOL=>(2,"reg(a);if b>=2 then bad() end"),
            op::LOADK|op::DEBUGINFO=>(2,"reg(a);konst(b)"),
            op::GETGLOBAL=>(2,"reg(a);if b<1 or b>ng then bad() end"),
            op::SETGLOBAL=>(2,"reg(b);if a<1 or a>ng or names[a][1]~=1 then bad() end"),
            op::GETINDEX|op::SETINDEX|op::ADD..=op::GE=>(3,"reg(a);reg(b);reg(c)"),
            op::NEG..=op::LEN=>(2,"reg(a);reg(b)"),
            op::GETFIELD | op::ADDK | op::SUBK | op::MULK | op::DIVK | op::SUBKL | op::MULKL | op::DIVKL | op::GETINDEXK=>(3,"reg(a);reg(b);konst(c)"),
            op::GETUPVALINDEXK=>(3,"reg(a);if b>=#proto[4] then bad() end;konst(c)"),
            op::GETGLOBALFIELD=>(3,"reg(a);if b<1 or b>ng then bad() end;konst(c)"),
            op::SELFCALL0=>(3,"reg(a);reg(b);konst(c)"),
            op::SELFCALL1R=>(4,"reg(a);reg(b);konst(c);reg(d)"),
            op::ADDFIELD=>(4,"reg(a);reg(b);reg(c);konst(d)"),
            op::ADDINDEX | op::MULINDEX=>(4,"reg(a);reg(b);reg(c);reg(d)"),
            op::LOADFLOW=>(2,"reg(a);if b>65535 then bad() end"),
            op::SETFIELD=>(3,"reg(a);konst(b);reg(c)"),
            op::SELF=>(3,"reg(a);reg(a+1);reg(b);konst(c)"),
            op::CONCAT=>(3,"reg(a);reg(b);reg(c);if b>c then bad() end"),
            op::SETLIST=>(4,"reg(a);span(b,c);if d<1 then bad() end"),
            op::JMP=>(1,"jump(a)"),
            op::TESTJMP=>(3,"reg(a);if b>=2 then bad() end;jump(c)"),
            op::CALL=>(3,"reg(a);span(a+1,b);span(a,c)"),
            op::RETURN|op::VARARG|op::CLEARSCALARS=>(2,"span(a,b)"),
            op::CLOSURE=>(2,"reg(a);if b>=#proto[5] then bad() end"),
            op::RAWFUNC=>(3,"reg(a);if b>=#proto[5] or c>=#pk then bad() end;local child=P[proto[5][b+1]+1];if #child[4]~=pk[c+1] then bad() end"),
            op::FORPREP|op::FORLOOP=>(2,"reg(a);reg(a+3);jump(b)"),
            op::TFORCALL=>(2,"reg(a);reg(a+2);span(a+3,b)"),
            op::TFORLOOP=>(2,"reg(a);reg(a+3);jump(b)"),
            op::CLOSEUP=>(1,"if a>nr then bad() end"),
            op::CRASH | op::NOP=>(0,""),
            op::UNLOCK=>(3,""),
            op::MOVE2 | op::FMA | op::FMS | op::FMAR | op::FMSR=>(4,"reg(a);reg(b);reg(c);reg(d)"),
            op::CALL0=>(1,"reg(a)"),
            op::CALL1=>(1,"reg(a);reg(a+1)"),
            op::CALL2=>(1,"reg(a);reg(a+2)"),
            op::CALL3=>(1,"reg(a);reg(a+3)"),
            op::CALL4=>(1,"reg(a);reg(a+4)"),
            op::CALL5=>(1,"reg(a);reg(a+5)"),
            op::CALL6=>(1,"reg(a);reg(a+6)"),
            op::CMPJMP=>(4,"reg(a);reg(b);jump(c);if d>=6 then bad() end"),
            op::CMPJMPK=>(4,"reg(a);konst(b);jump(c);if d>=10 then bad() end"),
            op::ADDUPK | op::SUBUPK | op::MULUPK | op::DIVUPK | op::MULUPKL=>(4,"reg(a);reg(b);if c>=#proto[4] then bad() end;konst(d)"),
            _=>unreachable!(),
        };
        let mut body=check.to_string();
        for operand in ["a","b","c","d"].iter().skip(arity) {
            if !body.is_empty() { body.push(';'); }
            let _=write!(body,"if {operand}>0 then bad() end");
        }
        branches.push((opnum[id],body));
    }
    let mut checks=String::new();
    crate::core2::build_range_dispatch(&mut checks,"op",&branches,"bad()",8,&mut emit::Rng::new(0x30e1_725a ^ u64::from(keys.outer_nonce)));
    let mut last=String::new();
    let terminal=vec![op::RETURN,op::JMP,op::FORPREP,op::CRASH].into_iter().map(|id|(opnum[id],"do end".to_string())).collect::<Vec<_>>();
    crate::core2::build_range_dispatch(&mut last,"q[0]",&terminal,"bad()",10,&mut emit::Rng::new(0x824b_9c37));
    let validate=if context {crate::codec::validation(opnum,kind,&last)} else {format!("{decode}\n        check(q[0],q[1]+q[2]*256+q[3]*65536+q[4]*16777216,\n          q[5]+q[6]*256+q[7]*65536+q[8]*16777216,\n          q[9]+q[10]*256+q[11]*65536+q[12]*16777216,\n          q[13]+q[14]*256+q[15]*65536+q[16]*16777216)\n        if invalid then return end\n        if pc>=proto[8] then\n{last}\n        end\n        for j=0,16 do q[j]=nil end\n      end")};
    let code_header=if context {"local CodeCount=u32();local clen=u32();if CodeCount<1 or CodeCount>1000000 or clen<CodeCount*6 or clen>CodeCount*38 then invalid=true;return end;if not need(clen) or not BudgetTake(CodeCount*128) then return end"} else {"local clen=u32();if clen<17 or clen>17000000 or clen%17~=0 then invalid=true;return end;if not need(clen) or not BudgetTake((clen//17)*128) then return end"};
    // Only encrypted constant bytes and masked code remain in the payload.
    // Buffer targets clear in place; immutable-string targets rebuild once.
    let scrub=if roblox {
        "local parts={};local cursor=0\n  for i=1,#keep do\n    local off,len=keep[i][1],keep[i][2]\n    if off>cursor then parts[#parts+1]=srep(schar(0),off-cursor) end\n    parts[#parts+1]=readstr(b,off,len);cursor=off+len\n  end\n  if cursor<n then parts[#parts+1]=srep(schar(0),n-cursor) end\n  return P,concat(parts)"
    } else {
        "local cursor=0\n  for i=1,#keep do\n    local off,len=keep[i][1],keep[i][2]\n    if off>cursor then bfill(b,cursor,0,off-cursor) end\n    cursor=off+len\n  end\n  if cursor<n then bfill(b,cursor,0,n-cursor) end\n  return P,b"
    };
    let magic_check = format!(
        "u8()~={} or u8()~={} or u8()~={} or u8()~={}",
        keys.magic[0], keys.magic[1], keys.magic[2], keys.magic[3]
    );
    let taglen = "(tag<1 and len~=0) or (tag>=1 and tag<2 and len~=1) or ((tag==2 or tag==17) and len~=8)";
    for (from,to) in [
        ("@ARTOFF@", art_len.to_string()),
        ("@MAGIC@", magic_check),
        ("@TAGLEN@", taglen.to_string()),
        ("@PARAMS@",if context {",ContextOpen,CodeMetaFor,SlotSrc"} else {",SlotSrc"}.to_string()),
        ("@VERSION@",if context {"6"} else {"5"}.to_string()),
        ("@CODEHEADER@",code_header.to_string()),("@VALIDATE@",validate),
        ("@BUILD@",expected), ("@ENTRY@",entry.to_string()),
        ("@SCHEME@",u8::from(matches!(scheme,MaskScheme::Chain{..})).to_string()),
        ("@PACKS@",root.raw_packs.len().to_string()),
        ("@PACKARITIES@",root.raw_packs.iter().map(|p|p.params.len().to_string()).collect::<Vec<_>>().join(",")),
        ("@RECORD@",record),("@CHECKS@",checks),("@SCRUB@",scrub.to_string()),
    ] { out=out.replace(from,&to); }
    out=out.replace("bad()","invalid=true;return");
    out
}

/// Explicit fixture export exists only in the unit-test executable. It does
/// not add a dump switch, environment backdoor or bypass to production builds.
#[cfg(test)]
pub fn test_fixtures() {
    if std::env::var_os("LUINFUSCATOR_SECURITY_FIXTURES").is_none() { return; }
    use crate::ir::{Insn,Upval};
    use std::collections::{HashMap,HashSet};
    let directory=std::path::Path::new("target/security-fixtures");
    std::fs::create_dir_all(directory).unwrap();
    crate::antitamper::test_fixtures();
    crate::constants::test_fixtures();
    let mut root=Proto::new();root.num_regs=3;
    root.consts=vec![Const::Str(b"print".to_vec()),Const::Num(42.0),Const::Bool(true),Const::Str(b"binary\0\xff".to_vec()),Const::Nil];
    root.code=vec![Insn::LoadK{dst:2,k:0},Insn::GetGlobal{dst:0,name:0},Insn::LoadK{dst:1,k:1},Insn::Call{func:0,nargs:1,nres:0},Insn::LoadK{dst:1,k:2},Insn::LoadK{dst:1,k:3},Insn::LoadK{dst:1,k:4},Insn::Return{start:0,count:0}];
    let mut child=Proto::new();child.upvals.push(Upval::ParentLocal(1));
    child.code.push(Insn::Return{start:0,count:0});root.protos.push(child);
    let mut flat=Vec::new();let entry=emit::flatten(&root,&mut flat);
    let opnum:Vec<_>=(126..126+op::COUNT as i64).collect();
    let keys=BuildKeys::deterministic_test(42);
    for (name,scheme,roblox) in [
        ("sandbox",MaskScheme::Chain{seed:0x12345679},false),
        ("roblox",MaskScheme::Chain{seed:0x12345679},true),
        ("legacy",MaskScheme::Positional{m:[117,53,227]},false),
    ] {
        let globals=vec!["print".to_string()];let gid=HashMap::from([("print".to_string(),1)]);
        let raw=emit::serialize_program(&flat,&opnum,&gid,&globals,&HashSet::new(),&scheme,&keys);
        let blob=wrap(raw,&keys,entry,0,matches!(scheme,MaskScheme::Chain{..}));
        std::fs::write(directory.join(format!("{name}.bin")),&blob).unwrap();
        let ct=emit::xtea_ctr(&blob,&keys.outer,keys.outer_nonce);
        let mut wrong_key=keys.outer;wrong_key[0]^=1;
        std::fs::write(directory.join(format!("{name}-wrong-key.bin")),emit::xtea_ctr(&ct,&wrong_key,keys.outer_nonce)).unwrap();
        let mut tampered=ct;tampered[0]^=1;
        std::fs::write(directory.join(format!("{name}-tampered.bin")),emit::xtea_ctr(&tampered,&keys.outer,keys.outer_nonce)).unwrap();
        let io=if roblox {
            "local readu8=function(b,o)return string.byte(b,o+1)end;local readu16=function(b,o)local a,c=string.byte(b,o+1,o+2);return a+c*256 end;local readu32=function(b,o)local a,c,d,e=string.byte(b,o+1,o+4);return a+c*256+d*65536+e*16777216 end;local readstr=function(b,o,n)return string.sub(b,o+1,o+n)end;local blen=function(b)return #b end;local input=function(s)return s end\n"
        } else {
            "local readu8,readu16,readu32,readstr,blen=buffer.readu8,buffer.readu16,buffer.readu32,buffer.readstring,buffer.len;local input=buffer.fromstring\n"
        };
        let driver=format!("require = nil\nlocal bxor,lshift,rshift,band=bit32.bxor,bit32.lshift,bit32.rshift,bit32.band\nlocal bfill,srep,schar,concat=buffer.fill,string.rep,string.char,table.concat\nlocal er,gfenv=error,getfenv;local GTAB,STAB={{}},{{}}\n{io}{}\n",loader(&opnum,&scheme,&keys,entry,&root,&std::array::from_fn(|i|i),roblox,42));
        std::fs::write(directory.join(format!("{name}.luau")),driver).unwrap();
    }
    // Encoding is tested separately from binary parsing.
    let alpha=emit::payload_alphabet(42);
    let decoder=format!("require = nil\nlocal sbyte,schar,concat,er=string.byte,string.char,table.concat,error\n{}\n",emit::b64dec_block(&alpha,None));
    std::fs::write(directory.join("encoding.luau"),decoder).unwrap();
    std::fs::write(directory.join("alphabet.bin"),alpha).unwrap();
}
