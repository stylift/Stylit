//! Luau back end: serialize the IR and emit a self-contained Luau chunk that
//! interprets it.
//!
//! The emitted VM delegates every *semantic* operation to native Luau
//! (`a + b`, `t[k]`, calls, metamethods, coercion), so behavior matches the
//! host exactly â€” including metatables the Rust `vm_ref` only partly models.
//! What the emitter owns is the dispatch, the register-cell model and the
//! multi-value/top handling, all mirrored from `vm_ref` so the two back ends
//! agree.
//!
//! This phase keeps the payload readable-ish (bytecode in data tables, strings
//! lightly XOR-encoded) so correctness can be confirmed first; the heavy crypto
//! and anti-deobf layers are added in a later phase as semantics-preserving
//! transforms.

use crate::ir::{BinOp, Const, Insn, Proto, UnOp, Upval, MULTI};
use std::collections::{HashMap, HashSet};
use std::fmt::Write;

pub(crate) struct Rng(u64);
impl Rng {
    pub(crate) fn new(seed: u64) -> Self {
        Rng(if seed == 0 { 0x9e3779b97f4a7c15 } else { seed })
    }
    pub(crate) fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub(crate) fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = (self.next() % (i as u64 + 1)) as usize;
            v.swap(i, j);
        }
    }
}

/// Internal opcode identifiers (stable; the emitted numbers are a seeded
/// permutation of these).
pub(crate) mod op {
    pub const MOVE: usize = 0;
    pub const LOADNIL: usize = 1;
    pub const LOADBOOL: usize = 2;
    pub const LOADK: usize = 3;
    pub const GETGLOBAL: usize = 4;
    pub const SETGLOBAL: usize = 5;
    pub const GETUPVAL: usize = 6;
    pub const SETUPVAL: usize = 7;
    pub const NEWTABLE: usize = 8;
    pub const GETINDEX: usize = 9;
    pub const SETINDEX: usize = 10;
    pub const GETFIELD: usize = 11;
    pub const SETFIELD: usize = 12;
    pub const SETLIST: usize = 13;
    pub const SELF: usize = 14;
    pub const CONCAT: usize = 15;
    pub const JMP: usize = 16;
    pub const TESTJMP: usize = 17;
    pub const CALL: usize = 18;
    pub const RETURN: usize = 19;
    pub const VARARG: usize = 20;
    pub const CLOSURE: usize = 21;
    pub const FORPREP: usize = 22;
    pub const FORLOOP: usize = 23;
    pub const TFORCALL: usize = 24;
    pub const TFORLOOP: usize = 25;
    pub const CLOSEUP: usize = 26;
    pub const CRASH: usize = 27;
    pub const RAWFUNC: usize = 28;
    // One opcode per binary/unary operation (no sub-opcode dispatch table).
    pub const ADD: usize = 29;
    pub const SUB: usize = 30;
    pub const MUL: usize = 31;
    pub const DIV: usize = 32;
    pub const IDIV: usize = 33;
    pub const MOD: usize = 34;
    pub const POW: usize = 35;
    pub const EQ: usize = 36;
    pub const NE: usize = 37;
    pub const LT: usize = 38;
    pub const LE: usize = 39;
    pub const GT: usize = 40;
    pub const GE: usize = 41;
    pub const NEG: usize = 42;
    pub const NOT: usize = 43;
    pub const LEN: usize = 44;
    pub const CLEARSCALARS: usize = 45;
    pub const MOVE2: usize = 46;
    pub const ADDK: usize = 47;
    pub const SUBK: usize = 48;
    pub const MULK: usize = 49;
    pub const DIVK: usize = 50;
    pub const GETINDEXK: usize = 51;
    pub const CALL0: usize = 52;
    pub const CALL1: usize = 53;
    pub const CALL2: usize = 54;
    pub const CALL3: usize = 55;
    pub const FMA: usize = 56;
    pub const FMS: usize = 57;
    pub const CMPJMP: usize = 58;
    pub const UNLOCK: usize = 59;
    pub const NOP: usize = 60;
    pub const GETUPVALINDEXK: usize = 61;
    pub const CLEARONE: usize = 62;
    pub const CALL4: usize = 63;
    pub const CALL5: usize = 64;
    pub const CALL6: usize = 65;
    pub const FMAR: usize = 66;
    pub const FMSR: usize = 67;
    pub const SUBKL: usize = 68;
    pub const MULKL: usize = 69;
    pub const DIVKL: usize = 70;
    pub const CMPJMPK: usize = 71;
    pub const ADDUPK: usize = 72;
    pub const SUBUPK: usize = 73;
    pub const MULUPK: usize = 74;
    pub const DIVUPK: usize = 75;
    pub const MULUPKL: usize = 76;
    pub const DEBUGINFO: usize = 77;
    pub const GETGLOBALFIELD: usize = 78;
    pub const SELFCALL0: usize = 79;
    pub const SELFCALL1R: usize = 80;
    pub const ADDFIELD: usize = 81;
    pub const ADDINDEX: usize = 82;
    pub const MULINDEX: usize = 83;
    pub const LOADFLOW: usize = 84;
    pub const COUNT: usize = 85;
}

pub(crate) fn binop_op(op: BinOp) -> usize {
    match op {
        BinOp::Add => op::ADD, BinOp::Sub => op::SUB, BinOp::Mul => op::MUL, BinOp::Div => op::DIV,
        BinOp::IDiv => op::IDIV, BinOp::Mod => op::MOD, BinOp::Pow => op::POW, BinOp::Eq => op::EQ,
        BinOp::Ne => op::NE, BinOp::Lt => op::LT, BinOp::Le => op::LE, BinOp::Gt => op::GT,
        BinOp::Ge => op::GE,
    }
}
pub(crate) fn unop_op(op: UnOp) -> usize {
    match op {
        UnOp::Neg => op::NEG, UnOp::Not => op::NOT, UnOp::Len => op::LEN,
    }
}

pub(crate) struct FlatProto<'a> {
    pub(crate) proto: &'a Proto,
    /// Global indices (into the flat list) of this proto's children.
    pub(crate) children: Vec<usize>,
}

pub(crate) fn flatten<'a>(root: &'a Proto, out: &mut Vec<FlatProto<'a>>) -> usize {
    let my_index = out.len();
    out.push(FlatProto { proto: root, children: Vec::new() });
    let mut children = Vec::with_capacity(root.protos.len());
    for child in &root.protos {
        children.push(flatten(child, out));
    }
    out[my_index].children = children;
    my_index
}

#[cfg(test)]
pub fn emit(root: &Proto, seed: u64, roblox: bool) -> String {
    emit_with_keys(root,seed,roblox,&crate::crypto::BuildKeys::deterministic_test(seed))
}

#[cfg(test)]
pub fn emit_with_keys(root:&Proto,seed:u64,roblox:bool,keys:&crate::crypto::BuildKeys)->String {
    let stage=crate::antitamper::stage1(keys,seed,roblox,false).expect("key-only VM1 compiles");
    emit_with_stage(root,seed,roblox,keys,&stage)
}
pub fn emit_with_stage(root:&Proto,seed:u64,roblox:bool,keys:&crate::crypto::BuildKeys,stage:&str)->String {emit_inner(root,seed,roblox,keys,false,Some(stage))}
fn emit_inner(root:&Proto,seed:u64,roblox:bool,keys:&crate::crypto::BuildKeys,bootstrap:bool,stage:Option<&str>)->String {
    let mut flat = Vec::new();
    let main_index = flatten(root, &mut flat);

    // Seeded opcode permutation: internal id -> emitted number.
    let mut rng = Rng::new(seed ^ 0x51d2_a9f3_6c84_01bd);
    let mut numbers: Vec<i64> = (1..=(op::COUNT as i64 * 3)).collect();
    rng.shuffle(&mut numbers);
    let opnum: Vec<i64> = numbers[..op::COUNT].to_vec();

    // Shuffle the physical proto order in the payload and remap all child/main
    // indices, so the calling path through protos is randomized per build.
    let mut ord_rng = Rng::new(seed ^ 0x3c6e_f35f_7a21_90cd);
    let mut order: Vec<usize> = (0..flat.len()).collect();
    ord_rng.shuffle(&mut order);
    let mut old2new = vec![0usize; flat.len()];
    for (newpos, &old) in order.iter().enumerate() {
        old2new[old] = newpos;
    }
    let flat: Vec<FlatProto> = order
        .iter()
        .map(|&old| FlatProto {
            proto: flat[old].proto,
            children: flat[old].children.iter().map(|&c| old2new[c]).collect(),
        })
        .collect();
    let main_index = old2new[main_index];

    // Collect referenced global names, and which are written (assigned). Each
    // global gets a numeric id so the output never carries its name as a key.
    let mut globals: Vec<String> = Vec::new();
    let mut written: HashSet<String> = HashSet::new();
    for fp in &flat {
        for insn in &fp.proto.code {
            let (k, is_write) = match insn {
                Insn::GetGlobal { name, .. } | Insn::GetGlobalField { name, .. } => (*name, false),
                Insn::SetGlobal { name, .. } => (*name, true),
                _ => continue,
            };
            if let Const::Str(s) = &fp.proto.consts[k as usize] {
                let name = String::from_utf8_lossy(s).into_owned();
                if !globals.contains(&name) {
                    globals.push(name.clone());
                }
                if is_write {
                    written.insert(name);
                }
            }
        }
    }
    // name -> 1-based id used by GETGLOBAL/SETGLOBAL.
    let gid: HashMap<String, usize> =
        globals.iter().enumerate().map(|(i, n)| (n.clone(), i + 1)).collect();

    // Seeded 128-bit XTEA key, emitted as the Luraph-style `W` constant array.
    let mut key_rng = Rng::new(seed ^ 0x7f4a_3c91_26de_01a5);
    let key = keys.outer;
    for _ in 0..4 { key_rng.next(); }
    // Per-instruction code mask (lazy decryption): each instruction's bytes are
    // XOR-masked at build and de-masked only when the VM fetches them, so the
    // code region is never plaintext at rest in the loaded buffer.
    let code_mask: [u32; 3] = [
        (key_rng.next() as u32) | 1,
        (key_rng.next() as u32) | 1,
        key_rng.next() as u32,
    ];

    let mut out = String::new();
    // Outer shell: a table invoked through a `__call` metamethod, matching the
    // target's `return setmetatable({...}, {...})(...)` shape.
    let payload_field=crate::transport::legacy_field(seed,stage.unwrap_or(""),&globals);
    if bootstrap {out.push_str("return (function(...)\n");} else {
        let _=writeln!(out,"return setmetatable({{{payload_field}={}}}, {{__call = function(self, ...)",crate::transport::ROOT_MARKER);
    }
    out.push_str(&prelude(roblox));
    out.push_str("local Guard={}\n");
    out.push_str(&seeded_xtea_helpers(seed));
    if bootstrap {let _=writeln!(out,"local W={}",xtea_schedule_literal(&key,seed));} else {
        let _=writeln!(out,"local RootKey=(function(...) local VmStageSource={}\n{} end)();if ty(RootKey)~=\"string\" or #RootKey~=16 then return end",crate::transport::STAGE_SLICE,crate::antitamper::STAGE_MARKER);
        let _=writeln!(out,"local W=xk(uk({},RootKey))",lua_string(&keys.outer_share()));
    }
    let payload_alpha = payload_alphabet(seed);
    out.push_str(&b64dec_block(&payload_alpha, None));
    if !bootstrap {out.push_str(&crate::constants::unlock_vm2(crate::transport::VM2_SLICE,keys,seed,"return"));}

    // Startup integrity checks are lowered into the encrypted program before
    // emission; no anti-tamper source is injected into this outer shell.

    // --- host globals by numeric id -------------------------------------
    // No global name appears in the output: the names live (encrypted) inside
    // the payload, and `LOAD` builds GTAB[id] = getfenv(0)[name] at load time,
    // with a setter STAB[id] for globals the script assigns.
    out.push_str("local GTAB = {}\n");
    out.push_str("local STAB = {}\n");

    // --- one encrypted payload for the whole program -------------------
    // The entire program (every proto's metadata, constants and bytecode, plus
    // the referenced global names) is serialized to a single blob, XTEA-CTR
    // encrypted once, byte-permuted, and deserialized at load by `LOAD`.
    let mut str_rng = Rng::new(seed ^ 0x2bd4_77e1_90ac_3f56);
    let blob = crate::package::wrap(serialize_program_mode(&flat, &opnum, &gid, &globals, &written, &MaskScheme::Positional { m: code_mask }, keys,bootstrap),keys,main_index,root.raw_packs.len(),false);
    str_rng.next();
    let nonce = keys.outer_nonce;
    let ct = xtea_ctr(&blob, &key, nonce);
    // Byte-permutation layer over the ciphertext (reversed by `unperm` at load).
    let pseed = (str_rng.next() as u32) | 1;
    let permuted = permute(&ct, pseed);
    let encoded=encode_b64(&permuted,&payload_alpha);
    let vm2_encoded=crate::constants::vm2_payload(keys,seed,&payload_alpha);
    let bundle=(!bootstrap).then(||crate::transport::Bundle::new(stage.unwrap_or(""),&encoded,&vm2_encoded,seed));
    // Payload as compact text in the per-build custom alphabet (no `\ddd`
    // escapes, no standard base64 signature), decoded by b64dec.
    let _ = writeln!(
        out,
        "local PAY=b64dec({});if not PAY then return end\nPAY=unperm(PAY,{});if not PAY then return end\nPAY=dx(PAY,{},W);if not PAY then return end\nPAY=bfs(PAY)",
        bundle.as_ref().map(|b|b.slice("self",&payload_field,false)).unwrap_or_else(||format!("[==[{encoded}]==]")),
        pseed,
        nonce
    );
    out.push_str(&crate::package::loader(&opnum,&MaskScheme::Positional{m:code_mask},keys,main_index,root,&std::array::from_fn(|i|i),roblox,seed));
    out.push_str("local PROTOS;PROTOS,PAY = LOAD(PAY)\nif not PROTOS then return end\n");
    out.push_str("for i=1,#W do W[i]=nil end\nW=nil\n");

    // --- raw-function packs (visible Luau, outside the VM payload) -------
    // Each pack is a wrapper taking one capture cell per captured enclosing
    // local and returning the exposed function that reads/writes those cells.
    out.push_str("local PACK = {}\n");
    let mut reserved_globals = globals;
    let packs = prepare_raw_packs(root, &mut out, &mut reserved_globals, seed);

    // --- interpreter -----------------------------------------------------
    let used:HashSet<i64>=flat.iter().flat_map(|fp|fp.proto.code.iter().map(|i|serialize(i,&opnum,&fp.proto.consts,&gid)[0])).collect();
    if !bootstrap {out.push_str(&crate::constants::schedule_bank());out.push_str(&crate::numeric::helpers(seed));}
    out.push_str(&emit_vm(&opnum, seed, &code_mask, keys, flat.len(),roblox,bootstrap,if bootstrap {Some(&used)}else{None}));

    let _ = writeln!(out, "return RUN(PROTOS[{}], {{}}, pack(...))", main_index + 1);
    out.push_str(if bootstrap {"end)(...)\n"} else {"end})(...)\n"});
    if let Some(stage)=stage {crate::antitamper::reserve_stage(stage,&mut reserved_globals);}
    let out=if let Some(b)=&bundle {out.replace(crate::transport::ROOT_MARKER,&b.literal(2)).replace(crate::transport::STAGE_SLICE,&b.slice("self",&payload_field,true)).replace(crate::transport::VM2_SLICE,&b.vm2_slice("self",&payload_field))} else {out};
    let out=randomize_identifiers(&out, seed, &reserved_globals).replace(RAW_PACKS_MARKER, &packs);
    let out=if let Some(b)=&bundle {b.install_stage(&out,stage.unwrap_or(""))} else {out};
    style_runtime_strings(&out,seed)
}

pub(crate) const RAW_PACKS_MARKER: &str = "[==[LF_RAW_PACK_FUNCTIONS]==]";

/// Stage raw functions outside the VM renamer. Reserving their identifiers
/// also prevents a generated enclosing local from capturing a user global.
pub(crate) fn prepare_raw_packs(
    root: &Proto,
    out: &mut String,
    reserved: &mut Vec<String>,
    seed: u64,
) -> String {
    prepare_raw_packs_slot(root, out, reserved, seed, 1)
}

pub(crate) fn prepare_raw_packs_slot(
    root: &Proto,
    out: &mut String,
    reserved: &mut Vec<String>,
    seed: u64,
    cell_slot: usize,
) -> String {
    prepare_raw_packs_impl(root,out,reserved,seed,cell_slot,false)
}

pub(crate) fn prepare_raw_packs_scoped(root:&Proto,out:&mut String,reserved:&mut Vec<String>,seed:u64,cell_slot:usize)->String {
    prepare_raw_packs_impl(root,out,reserved,seed,cell_slot,true)
}

fn prepare_raw_packs_impl(root:&Proto,out:&mut String,reserved:&mut Vec<String>,seed:u64,cell_slot:usize,guarded:bool)->String {
    if root.raw_packs.is_empty() {
        return String::new();
    }
    let mut targets = Vec::new();
    let mut values = Vec::new();
    for (index, pack) in root.raw_packs.iter().enumerate() {
        targets.push(format!("PACK[{}]", index + 1));
        let value = if cell_slot == 0 {
            let layout=crate::execution::CaptureLayout::derive(seed);
            crate::pretty::styled_pack_open_layout(
                pack,
                seed ^ (index as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15),
                layout.storage,layout.index,
            )
        } else {
            crate::pretty::styled_pack_slot(
                pack,
                seed ^ (index as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15),
                cell_slot,
            )
        };
        for token in crate::lexer::lex(&value).expect("generated raw pack is valid Luau") {
            if let crate::token::Tok::Name(name) = token.tok {
                reserved.push(name);
            }
        }
        values.push(if guarded {format!("{}({value},Guard)",crate::envguard::NATIVE_MARKER)} else {value});
    }
    let _ = writeln!(out, "{} = {RAW_PACKS_MARKER}", targets.join(", "));
    values.join(",\n")
}

/// Helper parameters and loop variables shared by the two generated VMs.
pub(crate) const LOCAL_NAMES: &[&str] = &[
    "nbd", "nbd2", "Nlo2", "Nhi2", "Bxor", "Brol", "Bror", "Blsh", "Brsh", "Bband", "Bsun", "Bspk", "Bru32", "Cd0", "Cd1", "KcPc", "KcOp", "KcId", "KcTk", "Kp", "Ko", "Kt",
    "xbd", "xcomb", "xmac", "dxd", "Ka", "Kb", "Md", "Vm2Ct", "Vm2Raw", "Vm2Head", "Vm2M0", "Vm2M1", "Vm2T0", "Vm2T1", "Vm2K2", "VmK12", "Vm3Body", "Vm3Tag", "Vm3M0", "Vm3M1", "Vm3T0", "Vm3T1",
    "k1a", "k1b", "k1c", "k1d", "k3a", "k3b", "k3c", "k3d", "km0", "km1", "km2", "km3", "a0", "a1", "a2", "a3", "b0", "b1", "b2", "b3", "w0", "w1", "w2", "w3", "h0", "h1", "u0", "u1", "iv0", "iv1", "rem", "bt",
    "FmtD", "Fmt1", "Fmt2", "Fmt4", "TyFn", "TyIt", "TySt", "TyNu", "TyBo", "TyTb", "SelN", "StrDec", "StrB", "StrK", "StrO",
    "CodeMap", "CodeRem", "CodeK", "CodeSw", "CodePerm", "Hst", "Hinv", "Hslt", "Hprm", "Hstr", "Hpx", "Hwk",
    "VmPcKey", "VmOpStride", "RawPc", "vpc", "Ccap", "Cwk", "Cc0", "Cc1", "Cc2", "Cc3", "Ck0", "Ck1", "Ck2", "Ck3", "Cu0", "Cu1", "Cu2", "Cu3", "Cw0", "Cw1", "Cidx", "ccap",
    "StageUnlocked", "CodeStart", "StageVerdict", "CodeMetaFor", "CodeKeyFor", "ContextOpen", "CodeData", "CodeBase", "CodeSize", "CodeInv", "CodeSalt", "CodeRot", "CodeState", "CodeOffset", "CodeInvalid", "CodeByte", "CodeCT", "CodeValue", "CodeQ", "CodeInitial", "CodePosition", "CodeKeep", "CodeLength", "CodeEnd", "CodeIndex", "CodeScale", "CodeCount", "CodePart", "CodeRemain", "CodeParts", "CodeMeta", "CodeNext", "CodeOK", "CodeKid", "CodeDesc", "CodeNeed",
    "VM2Tape", "VM2Unlock",
    "VmStageSource", "nk", "nb", "rol", "ror", "Nslots", "Na", "Nb", "Nc", "Nd", "Nlanes", "Nkeys", "Ni", "Nj", "Nv", "Nlo", "Nhi", "Nx", "Nl", "Nr", "GateSchedule", "GateOwner", "Xslots", "Xor", "Xleft", "Xright", "spack", "CipherBank", "NextDecode", "Cticket", "bfs", "sunpack", "RootKey", "OuterKey", "VM2", "uk", "Ctag", "Cnonce", "Cdata", "Cmask", "Craw", "Cschedule", "Cparts", "Cvalue", "Cok", "Cstart", "Cindex", "Coffset", "Cword", "Cleft", "Cright", "Ctemp", "Cprogram", "Cpc", "Cstate", "VM2Code", "Ccache", "Centry", "Cslot", "Cold",
    "Guard", "KValue", "invalid", "sum", "frz", "sel", "xk", "Qk", "Rk", "Kc", "KC", "KToken", "cap", "actual", "ActiveOp", "word",
    "Ak", "Hlib", "HM", "Verify", "expected", "diff",
    "bfill", "srep", "keep", "cursor",
    "blen", "readu16", "readu32", "readstr", "gfenv", "er", "bad", "need", "nproto", "nu", "nc", "nk", "nkall", "nuall", "nonces", "names", "pending", "seen", "head", "visited", "pi", "pk", "reg", "span", "konst", "jump", "check", "op", "ne",
    "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m",
    "n", "o", "p", "q", "r", "s", "t", "u", "v", "w", "x", "y", "z",
    "A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L", "M",
    "N", "O", "P", "Q", "R", "S", "T", "U", "V", "W", "X", "Y", "Z", "_",
    "Bq", "v0", "v1", "k0", "k1", "bstart", "nonce", "seed", "fr", "idx", "ki", "ks", "tr",
    "acc", "argc", "args", "bits", "ci", "clen", "cnt", "ct", "de", "env", "fi", "first",
    "fn", "im", "it", "kind", "len", "lim", "mi", "mt", "na", "name", "nv", "ob", "out",
    "pos", "res", "rp", "self", "st", "tag", "u8", "u16", "u32", "ud", "ups", "val", "wr",
];

/// Internal VM identifiers renamed per build to short, seeded names.
pub(crate) const INTERNAL_NAMES: &[&str] = &[
    "bxor", "lshift", "rshift", "band", "sbyte", "schar", "concat", "unpack", "pack", "MULTI",
    "W", "xb", "dx", "unperm", "PAY", "LOAD", "GTAB", "STAB", "PROTOS", "PACK", "RUN",
    "b64dec", "B64", "b64map",
    // VM-internal locals (all bare identifiers now that proto fields are
    // positional). Helper locals are listed in LOCAL_NAMES.
    "R", "K", "H", "RET", "pc", "op", "top", "ins", "base", "co", "upvals", "va2", "vn",
    "proto", "child", "np", "va", "nr", "getK", "PI", "ty", "Ck",
    "readu8", "readf64", "writeu8", "bcreate", "off", "parts", "tmp",
];

/// Rename VM locals while preserving literals and field names. Function
/// parameters receive fresh names; the final binding pass gives every local
/// declaration its own spelling, including repeated scratch/loop templates.
fn randomize_identifiers(body: &str, seed: u64, globals: &[String]) -> String {
    randomize_identifiers_with(body, seed, globals, INTERNAL_NAMES)
}

/// As `randomize_identifiers`, but with a caller-supplied set of internal names
/// to rename (the alternative VM core has its own locals to cover).
pub(crate) fn randomize_identifiers_with(
    body: &str,
    seed: u64,
    globals: &[String],
    internal_names: &[&str],
) -> String {
    let selected: HashSet<&str> = internal_names.iter().chain(LOCAL_NAMES).copied().collect();
    let mut used: HashSet<String> = crate::token::KEYWORDS.iter().map(|s| s.to_string()).collect();
    used.extend(globals.iter().cloned());
    // Any identifier outside the rename set keeps its spelling. Reserve it so
    // a generated local cannot capture a global or another untouched binding.
    for token in crate::lexer::lex(body).expect("generated VM is valid Luau") {
        if let crate::token::Tok::Name(name) = token.tok {
            if !selected.contains(name.as_str()) {
                used.insert(name);
            }
        }
    }
    let mut renamer = IdentifierRenamer {
        rng: Rng::new(seed ^ 0x6e1a_f00d_2bad_c0de),
        pool: NamePool::new(),
        used,
    };
    let mut names = HashMap::new();
    for &name in internal_names.iter().chain(LOCAL_NAMES) {
        if !names.contains_key(name) {
            names.insert(name.to_string(), renamer.fresh());
        }
    }
    let renamed = renamer.fragment(body, &names);
    crate::parser::rename_generated_locals(&renamed, seed, globals)
        .expect("generated VM bindings resolve")
}

/// Seeded short names, exhausting each width before moving to the next.
pub(crate) struct NamePool {
    width: usize,
    candidates: Vec<String>,
}

impl NamePool {
    pub(crate) fn new() -> Self {
        Self { width: 0, candidates: Vec::new() }
    }

    pub(crate) fn next(&mut self, rng: &mut Rng, used: &mut HashSet<String>) -> String {
        const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_";
        loop {
            while let Some(name) = self.candidates.pop() {
                if !crate::token::KEYWORDS.contains(&name.as_str())
                    && name != "continue"
                    && used.insert(name.clone())
                {
                    return name;
                }
            }
            self.width += 1;
            assert!(self.width <= 3, "all identifiers of one to three characters are occupied");
            for value in 0..LETTERS.len().pow(self.width as u32) {
                let mut digits = value;
                let mut name = vec![0; self.width];
                for byte in name.iter_mut().rev() {
                    *byte = LETTERS[digits % LETTERS.len()];
                    digits /= LETTERS.len();
                }
                self.candidates.push(String::from_utf8(name).expect("identifier is ASCII"));
            }
            rng.shuffle(&mut self.candidates);
        }
    }
}

struct IdentifierRenamer {
    rng: Rng,
    pool: NamePool,
    used: HashSet<String>,
}

impl IdentifierRenamer {
    fn fresh(&mut self) -> String {
        self.pool.next(&mut self.rng, &mut self.used)
    }

    fn parameters(&mut self, source: &str, names: &mut HashMap<String, String>) -> String {
        let bytes = source.as_bytes();
        let mut out = String::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let replacement = self.fresh();
                // Repeated parameters shadow earlier slots. Give every slot a
                // distinct spelling and bind body references to the final slot.
                names.insert(source[start..i].to_string(), replacement.clone());
                out.push_str(&replacement);
            } else {
                out.push(bytes[i] as char);
                i += 1;
            }
        }
        out
    }

    fn fragment(&mut self, source: &str, names: &HashMap<String, String>) -> String {
        let bytes = source.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        let mut prev = 0;
        let mut prev2 = 0;
        while i < bytes.len() {
            let c = bytes[i];
            if bytes[i..].starts_with(b"--") {
                let start = i;
                i += 2;
                if let Some(len) = long_bracket_len(bytes, i) {
                    i += len;
                } else {
                    while i < bytes.len() && bytes[i] != b'\n' {
                        i += 1;
                    }
                }
                out.extend_from_slice(&bytes[start..i]);
                continue;
            }
            if c == b'[' {
                if let Some(len) = long_bracket_len(bytes, i) {
                    out.extend_from_slice(&bytes[i..i + len]);
                    i += len;
                    prev2 = b'=';
                    prev = b']';
                    continue;
                }
            }
            if c == b'"' || c == b'\'' {
                let start = i;
                let quote = c;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                    } else {
                        let end = bytes[i] == quote;
                        i += 1;
                        if end {
                            break;
                        }
                    }
                }
                out.extend_from_slice(&bytes[start..i]);
                prev2 = prev;
                prev = quote;
                continue;
            }
            if c.is_ascii_alphabetic() || c == b'_' {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &source[start..i];
                if word == "function" {
                    let open = i + source[i..].find('(').expect("generated function has parameters");
                    let close = open + 1 + source[open + 1..].find(')').expect("parameters are closed");
                    let end = lua_block_end(bytes, start);
                    let mut function_names = names.clone();
                    out.extend_from_slice(b"function");
                    out.extend_from_slice(self.fragment(&source[i..open], names).as_bytes());
                    out.push(b'(');
                    out.extend_from_slice(self.parameters(&source[open + 1..close], &mut function_names).as_bytes());
                    out.push(b')');
                    out.extend_from_slice(self.fragment(&source[close + 1..end - 3], &function_names).as_bytes());
                    out.extend_from_slice(b"end");
                    i = end;
                    prev2 = b'n';
                    prev = b'd';
                    continue;
                }
                let is_field = (prev == b'.' && prev2 != b'.') || prev == b':';
                if let Some(replacement) = names.get(word).filter(|_| !is_field) {
                    out.extend_from_slice(replacement.as_bytes());
                } else {
                    out.extend_from_slice(word.as_bytes());
                }
                prev2 = if i - start >= 2 { bytes[i - 2] } else { prev };
                prev = bytes[i - 1];
                continue;
            }
            out.push(c);
            if !c.is_ascii_whitespace() {
                prev2 = prev;
                prev = c;
            }
            i += 1;
        }
        String::from_utf8(out).expect("VM source is UTF-8")
    }
}

/// Find the index just past the `end` that closes the Lua block opened by the
/// `function` keyword at `fpos`. Counts whole-word `function`/`if`/`do` as block
/// openers and `end` as a closer (a `for`/`while` loop's block is opened by its
/// `do`, and `repeat`/`until` need no `end`, so neither is counted); strings and
/// level>=1 long brackets are skipped so keywords in their text do not count.
pub(crate) fn lua_block_end(b: &[u8], fpos: usize) -> usize {
    let is_word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut i = fpos;
    let mut depth: i32 = 0;
    while i < b.len() {
        let c = b[i];
        if b[i..].starts_with(b"--") {
            i += 2;
            if let Some(len) = long_bracket_len(b, i) {
                i += len;
            } else {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            continue;
        }
        if c == b'[' {
            if let Some(len) = long_bracket_len(b, i) {
                i += len;
                continue;
            }
        }
        if c == b'"' || c == b'\'' {
            let q = c;
            i += 1;
            while i < b.len() {
                if b[i] == b'\\' {
                    i += 2;
                    continue;
                }
                let d = b[i];
                i += 1;
                if d == q {
                    break;
                }
            }
            continue;
        }
        if is_word(c) && (i == 0 || !is_word(b[i - 1])) {
            let s = i;
            while i < b.len() && is_word(b[i]) {
                i += 1;
            }
            match &b[s..i] {
                b"function" | b"if" | b"do" => depth += 1,
                b"end" => {
                    depth -= 1;
                    if depth == 0 {
                        return i;
                    }
                }
                _ => {}
            }
            continue;
        }
        i += 1;
    }
    b.len()
}

pub(crate) const PRELUDE: &str = "\
local dinfo = debug.info\n\
local ty = type
local frz = table.freeze
local sel = select
local readu8 = buffer.readu8
local readu16 = buffer.readu16
local readu32 = buffer.readu32
local readstr = buffer.readstring
local blen = buffer.len
local bfill = buffer.fill
local srep = string.rep
local ssub = string.sub
local gfenv = getfenv
local er = error
local readf64 = buffer.readf64
local writeu8 = buffer.writeu8
local bcreate = buffer.create
local bxor = bit32.bxor
local lshift = bit32.lshift
local rshift = bit32.rshift
local band = bit32.band
local sbyte = string.byte
local schar = string.char
local concat = table.concat
local unpack = table.unpack
local pack = table.pack
local MULTI = 4294967295
";

fn prelude(roblox:bool)->String {
    if !roblox {return format!("{PRELUDE}local bfs=buffer.fromstring\nlocal sunpack=string.unpack\nlocal spack=string.pack\nlocal rol,ror=bit32.lrotate,bit32.rrotate\n");}
    let mut out=PRELUDE.lines().filter(|line|!line.contains("buffer.")).map(|s|format!("{s}\n")).collect::<String>();
    out.push_str("local readu8=function(s,o)return string.byte(s,o+1)end\nlocal readu16=function(s,o)local a,b=string.byte(s,o+1,o+2);return a+b*256 end\nlocal readu32=function(s,o)local a,b,c,d=string.byte(s,o+1,o+4);return a+b*256+c*65536+d*16777216 end\nlocal readstr=function(s,o,n)return string.sub(s,o+1,o+n)end\nlocal blen=function(s)return #s end\nlocal bfs=function(s)return s end\nlocal sunpack=string.unpack\nlocal spack=string.pack\nlocal rol,ror=bit32.lrotate,bit32.rrotate\n");out
}

/// XTEA block cipher + CTR-mode string decryptor, emitted after the seeded `W`
/// key array. CTR is symmetric, so the same keystream the Rust side XORed in is
/// regenerated here and XORed back out. `xb` must match `xtea_encrypt` exactly.
pub(crate) fn xtea_helpers() -> String {
    static TEMPLATE: crate::native::Sealed<{ XTEA_HELPERS.len() }> =
        crate::native::Sealed::new(XTEA_HELPERS, 0x8a1f_b534_90d7_c26e);
    TEMPLATE.reveal()
}

fn schedule_slots(seed: u64) -> [usize; 64] {
    let mut slots=std::array::from_fn(|i|i+1);
    Rng::new(seed^0x32d8_014e_a67b_f953).shuffle(&mut slots);
    slots
}

/// Specialize the full 32-round cipher without changing its block function.
/// Schedule slots and equivalent expression forms vary independently per build.
/// Local builtin bindings avoid repeated constructor lookups in the hot rounds.
pub(crate) fn seeded_xtea_helpers(seed: u64) -> String {
    let slots=schedule_slots(seed);
    let source=xtea_helpers();
    let start=source.find("local function xk(").unwrap();
    let block=source.find("local function xb(").unwrap();
    let end=source.find("local function dx(").unwrap();
    let mut schedule=source[start..block].replace("out[i+1]","out[Xslots[i+1]]").replace("out[i]","out[Xslots[i]]");
    let declaration=format!("local Xslots={{{}}}\n  ",slots.iter().map(usize::to_string).collect::<Vec<_>>().join(","));
    schedule=schedule.replacen("local k={}",&format!("{declaration}local k={{}}"),1);
    let mut cipher=String::from("local function xb(v0,v1,key)\n  local Xor=bxor\n");
    let mut rng=Rng::new(seed^0x83a7_1ec6_549d_b20f);
    for (i,slot) in slots.iter().enumerate() {
        let (dst,src)=if i%2==0 {("v0","v1")} else {("v1","v0")};
        // bit32.bxor reduces its numeric operands modulo 2^32. The inner
        // addition is <2^33, so removing its redundant modulo is exact.
        // Inputs are u32. Scaling by 16 is exact below 2^36; bxor applies
        // the same u32 truncation as lshift. Floor division equals rshift(5).
        let mix=format!("Xor({src}*16,{src}//32)+{src}");
        let word=if rng.next()%2==0 {format!("Xor({mix},key[{slot}])")} else {format!("Xor(key[{slot}],{mix})")};
        let sum=if rng.next()%2==0 {format!("{dst}+{word}")} else {format!("{word}+{dst}")};
        let _=writeln!(cipher,"  {dst}=({sum})%4294967296");
    }
    cipher.push_str("  return v0,v1\nend\n");
    format!("{}{}{}{}",&source[..start],schedule,cipher,&source[end..])
}

const XTEA_HELPERS: &str = "\
local function uk(s,k)
  local parts={}
  for i=1,16 do parts[i]=schar(bxor(sbyte(s,i),sbyte(k,i))) end
  return concat(parts)
end
local function xk(s)
  local k={}
  for i=0,3 do local a,b,c,d=sbyte(s,i*4+1,i*4+4);k[i+1]=a+b*256+c*65536+d*16777216 end
  local out={};local sum=0
  for i=1,64,2 do out[i]=(sum+k[band(sum,3)+1])%4294967296;sum=(sum+2654435769)%4294967296;out[i+1]=(sum+k[band(rshift(sum,11),3)+1])%4294967296 end
  return out
end
local function xb(v0, v1, key)
  for i = 1, 64, 2 do
    v0 = (v0 + bxor((bxor(lshift(v1, 4), rshift(v1, 5)) + v1) % 4294967296, key[i])) % 4294967296
    v1 = (v1 + bxor((bxor(lshift(v0, 4), rshift(v0, 5)) + v0) % 4294967296, key[i + 1])) % 4294967296
  end
  return v0, v1
end
local function dx(s, nonce, key)
  if #s > 67108864 then return end
  local n = #s
  local src,out=buffer.fromstring(s),buffer.create(n)
  local read,write=buffer.readu32,buffer.writeu32
  local full=n-n%8
  for offset=0,full-1,8 do
    local k0,k1=xb(nonce,offset//8,key)
    write(out,offset,bxor(read(src,offset),k0));write(out,offset+4,bxor(read(src,offset+4),k1))
  end
  if full<n then
    local k0,k1=xb(nonce,full//8,key)
    for j=0,n-full-1 do local word=j<4 and k0 or k1;local byte=band(rshift(word,(j%4)*8),255);buffer.writeu8(out,full+j,bxor(buffer.readu8(src,full+j),byte)) end
  end
  return buffer.tostring(out)
end
local function unperm(s, seed)
  if #s > 67108896 then return end
  local n = #s
  local p = {}
  for i = 0, n - 1 do p[i] = i end
  local st = seed
  if st < 1 then st = 1 end
  for i = n - 1, 1, -1 do
    st = bxor(st, lshift(st, 13))
    st = bxor(st, rshift(st, 17))
    st = bxor(st, lshift(st, 5))
    local j = st % (i + 1)
    p[i], p[j] = p[j], p[i]
  end
  local C = {}
  for i = 0, n - 1 do C[p[i]] = sbyte(s, i + 1) end
  local out = {}
  for i = 0, n - 1 do out[i + 1] = schar(C[i]) end
  return concat(out)
end
";

// ---- XTEA (Rust side; mirrors `xb`) ---------------------------------------

/// Precompute key-only round terms, never plaintext or nonce-dependent pads.
/// The emitted cipher still evaluates all 32 rounds for every requested block.
fn xtea_round_keys(key: &[u32; 4]) -> [u32; 64] {
    let mut words = [0u32; 64];
    let mut sum = 0u32;
    for round in 0..32 {
        words[round * 2] = sum.wrapping_add(key[(sum & 3) as usize]);
        sum = sum.wrapping_add(0x9e37_79b9);
        words[round * 2 + 1] = sum.wrapping_add(key[((sum >> 11) & 3) as usize]);
    }
    words
}

pub(crate) fn xtea_schedule_literal(key: &[u32; 4],seed: u64) -> String {
    let mut words=[0u32;64];
    for (slot,word) in schedule_slots(seed).into_iter().zip(xtea_round_keys(key)) {words[slot-1]=word;}
    format!("{{{}}}", words.iter().map(u32::to_string).collect::<Vec<_>>().join(","))
}

/// One 32-round XTEA block encryption. Mirrored by `xb` and `xbd` in the emitted output.
pub(crate) fn xtea_encrypt_block(v0: u32, v1: u32, key: &[u32; 4]) -> (u32, u32) {
    xtea_encrypt(v0, v1, key)
}

/// 64-bit length-prefixed XTEA-CBC-MAC for concrete local integrity checks (no external hash lib).
pub(crate) fn xtea_cbc_mac(data: &[u8], key: &[u32; 4], iv0: u32, iv1: u32) -> [u8; 8] {
    let (mut h0, mut h1) = xtea_encrypt(iv0 ^ (data.len() as u32), iv1 ^ 0x5a3c_96e1, key);
    for chunk in data.chunks(8) {
        let mut buf = [0u8; 8];
        buf[..chunk.len()].copy_from_slice(chunk);
        let w0 = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        let w1 = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        (h0, h1) = xtea_encrypt(h0 ^ w0, h1 ^ w1, key);
    }
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&h0.to_le_bytes());
    out[4..8].copy_from_slice(&h1.to_le_bytes());
    out
}

/// Zero-cache, zero-allocation unrolled on-the-fly 32-round XTEA block cipher + key combiner + CBC-MAC.
/// Takes four 32-bit key words directly with compile-time round sums — zero key-schedule table!
pub(crate) fn direct_xtea_helpers(seed: u64) -> String {
    let mut rng = Rng::new(seed ^ 0x41f7_c839_2b0d_e561);
    let mut out = String::from("local function xbd(v0,v1,k0,k1,k2,k3)\n  local X=Bxor\n");
    let kvars = ["k0", "k1", "k2", "k3"];
    let mut sum = 0u32;
    for _ in 0..32 {
        let s0 = sum;
        let kv0 = kvars[(s0 & 3) as usize];
        let mix0 = "X(v1*16,v1//32)+v1";
        let term0 = if rng.next() % 2 == 0 {
            format!("{s0}+{kv0}")
        } else {
            format!("{kv0}+{s0}")
        };
        let x0 = if rng.next() % 2 == 0 {
            format!("X({mix0},{term0})")
        } else {
            format!("X({term0},{mix0})")
        };
        let add0 = if rng.next() % 2 == 0 {
            format!("v0+{x0}")
        } else {
            format!("{x0}+v0")
        };
        let _ = writeln!(out, "  v0=({add0})%4294967296");
        sum = sum.wrapping_add(0x9E37_79B9);
        let s1 = sum;
        let kv1 = kvars[((s1 >> 11) & 3) as usize];
        let mix1 = "X(v0*16,v0//32)+v0";
        let term1 = if rng.next() % 2 == 0 {
            format!("{s1}+{kv1}")
        } else {
            format!("{kv1}+{s1}")
        };
        let x1 = if rng.next() % 2 == 0 {
            format!("X({mix1},{term1})")
        } else {
            format!("X({term1},{mix1})")
        };
        let add1 = if rng.next() % 2 == 0 {
            format!("v1+{x1}")
        } else {
            format!("{x1}+v1")
        };
        let _ = writeln!(out, "  v1=({add1})%4294967296");
    }
    out.push_str("  return v0,v1\nend\n");
    // Key combiner: combines two 16-byte strings into 4 u32 words via 32-round XTEA.
    out.push_str(
        "local function xcomb(Ka,Kb)\n\
  local a0,a1,a2,a3=Bsun(Fmt4,Ka)\n\
  local b0,b1,b2,b3=Bsun(Fmt4,Kb)\n\
  local w0,w1=xbd(Bxor(a0,b0),Bxor(a1,b1),b0,b1,b2,b3)\n\
  local w2,w3=xbd(Bxor(a2,b2),Bxor(a3,b3),a0,a1,a2,a3)\n\
  return w0,w1,w2,w3\n\
end\n\
local function xmac(Md,k0,k1,k2,k3,iv0,iv1,mlen)\n\
  local isStr=Bty(Md)==TySt\n\
  local n=isStr and #Md or (mlen or Bln(Md))\n\
  local h0,h1=xbd(Bxor(iv0,n),Bxor(iv1,1513920225),k0,k1,k2,k3)\n\
  local X=Bxor\n\
  if isStr then\n\
    for i=1,n,8 do\n\
      local w0,w1=0,0\n\
      local rem=n-i+1\n\
      if rem>=8 then\n\
        w0,w1=Bsun(Fmt2,Md,i)\n\
      else\n\
        for j=0,rem-1 do\n\
          local bt=sbyte(Md,i+j)\n\
          if j<4 then w0=w0+bt*(256^j) else w1=w1+bt*(256^(j-4)) end\n\
        end\n\
      end\n\
      h0,h1=xbd(X(h0,w0),X(h1,w1),k0,k1,k2,k3)\n\
    end\n\
  else\n\
    local full=n-n%8\n\
    local ru32=Bru32\n\
    for i=0,full-1,8 do\n\
      h0,h1=xbd(X(h0,ru32(Md,i)),X(h1,ru32(Md,i+4)),k0,k1,k2,k3)\n\
    end\n\
    if full<n then\n\
      local w0,w1=0,0\n\
      for j=0,n-full-1 do\n\
        local bt=Bru8(Md,full+j)\n\
        if j<4 then w0=w0+bt*(256^j) else w1=w1+bt*(256^(j-4)) end\n\
      end\n\
      h0,h1=xbd(X(h0,w0),X(h1,w1),k0,k1,k2,k3)\n\
    end\n\
  end\n\
  return h0,h1\n\
end\n\
local function dxd(s,nonce,k0,k1,k2,k3)\n\
  local isStr=Bty(s)==TySt\n\
  local n=isStr and #s or Bln(s)\n\
  if n>67108864 then return end\n\
  local buf=isStr and bfs(s) or s\n\
  local read,write,X=Bru32,Bwu32,Bxor\n\
  local full=n-n%8\n\
  for offset=0,full-1,8 do\n\
    local u0,u1=xbd(nonce,offset//8,k0,k1,k2,k3)\n\
    write(buf,offset,X(read(buf,offset),u0));write(buf,offset+4,X(read(buf,offset+4),u1))\n\
  end\n\
  if full<n then\n\
    local u0,u1=xbd(nonce,full//8,k0,k1,k2,k3)\n\
    for j=0,n-full-1 do local word=j<4 and u0 or u1;local byte=Bband(Brsh(word,(j%4)*8),255);Bwu8(buf,full+j,X(Bru8(buf,full+j),byte)) end\n\
  end\n\
  if isStr then local res=Bts(buf);Bfl(buf,0,0);return res end\n\
  return buf\n\
end\n",
    );
    out
}

/// One 32-round XTEA block encryption. Mirrored by `xb` in the emitted output.
fn xtea_encrypt(mut v0: u32, mut v1: u32, key: &[u32; 4]) -> (u32, u32) {
    let delta = 0x9E37_79B9u32;
    let mut sum = 0u32;
    for _ in 0..32 {
        v0 = v0.wrapping_add(
            (((v1 << 4) ^ (v1 >> 5)).wrapping_add(v1)) ^ sum.wrapping_add(key[(sum & 3) as usize]),
        );
        sum = sum.wrapping_add(delta);
        v1 = v1.wrapping_add(
            (((v0 << 4) ^ (v0 >> 5)).wrapping_add(v0))
                ^ sum.wrapping_add(key[((sum >> 11) & 3) as usize]),
        );
    }
    (v0, v1)
}

/// 32-bit xorshift PRNG step, mirrored by the Luau `unperm`'s inline PRNG.
fn xorshift32(state: &mut u32) -> u32 {
    let mut v = *state;
    v ^= v << 13;
    v ^= v >> 17;
    v ^= v << 5;
    *state = v;
    v
}

/// Seeded Fisher-Yates permutation of `0..n`, reproduced byte-for-byte in Luau.
fn perm_indices(n: usize, seed: u32) -> Vec<usize> {
    let mut p: Vec<usize> = (0..n).collect();
    let mut st = if seed == 0 { 1 } else { seed };
    for i in (1..n).rev() {
        let r = xorshift32(&mut st) as usize;
        let j = r % (i + 1);
        p.swap(i, j);
    }
    p
}

/// Byte-permutation layer applied *after* XTEA-CTR: `out[i] = data[p[i]]`. The
/// Luau `unperm` rebuilds the same `p` and scatters the bytes back.
pub(crate) fn permute(data: &[u8], seed: u32) -> Vec<u8> {
    let p = perm_indices(data.len(), seed);
    let mut out = vec![0u8; data.len()];
    for i in 0..data.len() {
        out[i] = data[p[i]];
    }
    out
}

/// Undo the same byte permutation using reverse swaps rather than rebuilding
/// an identity permutation and scattering every byte into a second buffer.
/// Ciphertext, RNG order and seed interpretation are unchanged.
pub(crate) fn buffer_unperm() -> &'static str {
    r#"local function unperm(s,seed)
 local isStr=ty(s)=="string"
 local n=isStr and #s or blen(s)
 if n>67108896 then return end
 if n==0 then return isStr and "" or bcreate(0) end
 local swaps=bcreate(n*4)
 local ru32,wu32,ru8,wu8,X,L,R=readu32,writeu32,readu8,writeu8,bxor,lshift,rshift
 local st=seed;if st<1 then st=1 end
 for i=n-1,1,-1 do
  st=X(st,L(st,13));st=X(st,R(st,17));st=X(st,L(st,5))
  wu32(swaps,i*4,st%(i+1))
 end
 local out=isStr and bfs(s) or s
 for i=1,n-1 do
  local j=ru32(swaps,i*4);local a,b=ru8(out,i),ru8(out,j)
  wu8(out,i,b);wu8(out,j,a)
 end
 bfill(swaps,0,0)
 if isStr then local res=btostring(out);bfill(out,0,0);return res end
 return out
end
"#
}

#[cfg(test)]
mod startup_buffer_tests {
    #[test]
    fn byte_permutation_reverse_swaps_match_scatter() {
        let mut fixture=String::from("local ty,blen,bcreate,readu32,writeu32,readu8,writeu8,bxor,lshift,rshift,bfs,bfill,btostring=type,buffer.len,buffer.create,buffer.readu32,buffer.writeu32,buffer.readu8,buffer.writeu8,bit32.bxor,bit32.lshift,bit32.rshift,buffer.fromstring,buffer.fill,buffer.tostring\n");
        fixture.push_str(super::buffer_unperm());
        for seed in [0,1,42,u32::MAX] {
            for n in [0,1,2,3,7,8,13,257,4097] {
                let data=(0..n).map(|i|(i*73+19)as u8).collect::<Vec<_>>();
                let encoded=super::permute(&data,seed);
                // Independently undo the generated shuffle, including seed=0.
                let mut swaps=vec![0; n];let mut st=seed.max(1);
                for i in (1..n).rev(){st^=st<<13;st^=st>>17;st^=st<<5;swaps[i]=st as usize%(i+1);}
                let mut restored=encoded.clone();for i in 1..n{restored.swap(i,swaps[i]);}
                assert_eq!(restored,data);
                fixture.push_str(&format!("do local s={};local expected={};assert(unperm(s,{seed})==expected);local b=bfs(s);local out=unperm(b,{seed});assert(btostring(out)==expected and (#s==0 or out==b)) end\n",super::lua_string(&encoded),super::lua_string(&data)));
            }
        }
        fixture.push_str("print('BYTE_UNPERM_OK')\n");
        crate::parser::parse(&fixture).unwrap();
        std::fs::create_dir_all("target/dex-fast").unwrap();
        std::fs::write("target/dex-fast/unperm.luau",fixture).unwrap();
    }
}

/// XTEA in CTR mode over `data` with a per-constant `nonce`. Symmetric, so this
/// is used to encrypt in Rust and the identical keystream decrypts in Luau.
pub(crate) fn xtea_ctr(data: &[u8], key: &[u32; 4], nonce: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut bi = 0u32;
    let mut i = 0;
    while i < data.len() {
        let (k0, k1) = xtea_encrypt(nonce, bi, key);
        let ks = [
            (k0 & 0xff) as u8, ((k0 >> 8) & 0xff) as u8, ((k0 >> 16) & 0xff) as u8, ((k0 >> 24) & 0xff) as u8,
            (k1 & 0xff) as u8, ((k1 >> 8) & 0xff) as u8, ((k1 >> 16) & 0xff) as u8, ((k1 >> 24) & 0xff) as u8,
        ];
        for &k in &ks {
            if i >= data.len() {
                break;
            }
            out.push(data[i] ^ k);
            i += 1;
        }
        bi += 1;
    }
    out
}

pub(crate) struct PayloadEnvelope {
    pub(crate) text: String,
    /// Active ranges in logical order, using zero-based exclusive endpoints.
    pub(crate) spans: Vec<(usize, usize)>,
}

/// Interleave encoded program chunks with encrypted bait. Only the active
/// spans are reconstructed at runtime, so bait adds no crypto decode work.
pub(crate) fn weave_payload(encoded: &str, alphabet: &[u8; 64], seed: u64) -> PayloadEnvelope {
    const CHUNK: usize = 16384;
    // Keep padding bounded independently of the active chunk size.
    const BAIT_BYTES: usize = 128;
    assert!(encoded.is_ascii());
    let mut rng = Rng::new(seed ^ 0x67d2_09b8_4a15_f3ce);
    let active = encoded.len().div_ceil(CHUNK);
    let bait_count = active.clamp(2, 6);
    let key = std::array::from_fn(|_| rng.next() as u32);
    let mut bait = Vec::with_capacity(bait_count);
    for _ in 0..bait_count {
        let mut bytes = Vec::with_capacity(BAIT_BYTES);
        for _ in 0..BAIT_BYTES / 4 {
            bytes.extend_from_slice(&(rng.next() as u32).to_le_bytes());
        }
        let encrypted = xtea_ctr(&bytes, &key, rng.next() as u32);
        bait.push(encode_b64(&encrypted, alphabet).into_bytes());
    }
    let mut chunks: Vec<(Option<usize>, &[u8])> = encoded
        .as_bytes()
        .chunks(CHUNK)
        .enumerate()
        .map(|(index, bytes)| (Some(index), bytes))
        .chain(bait.iter().map(|bytes| (None, bytes.as_slice())))
        .collect();
    rng.shuffle(&mut chunks);
    let mut text = Vec::with_capacity(encoded.len() + bait_count * CHUNK);
    let mut spans = vec![(0, 0); active];
    for (logical, bytes) in chunks {
        let start = text.len();
        text.extend_from_slice(bytes);
        if let Some(index) = logical {
            spans[index] = (start, text.len());
        }
    }
    PayloadEnvelope { text: String::from_utf8(text).expect("encoded payload is ASCII"), spans }
}

/// Serialize the whole program to one binary blob (little-endian), matching the
/// `LOAD` deserializer: a proto count, then per proto its np/va/nr, upvalue
/// descriptors, child indices, typed constants, and its fixed-stride code bytes.
/// How a proto's code bytes are masked in the payload. `Positional` is the
/// default emitter's per-byte formula mask; `Chain` is the alternative core's
/// self-synchronizing running keystream (decoded on the fly as the VM advances).
pub(crate) enum MaskScheme {
    Positional { m: [u32; 3] },
    Chain { seed: u32 },
}

/// Proto IDs are bounded to 16 bits by preflight. The odd master keeps the
/// low bit set while the ID occupies the upper half; xorshift is bijective.
/// Thus every prototype has a distinct, nonzero initial masking state.
pub(crate) fn instruction_stream_start(master:u32,proto:u32)->u32 {
    let mut state=(master|1)^(proto<<16);
    xorshift32(&mut state)
}

pub(crate) fn instruction_stream_start_luau(master:u32,proto:&str)->String {
    format!("local CodeStart=bxor({},lshift({proto},16));CodeStart=bxor(CodeStart,lshift(CodeStart,13));CodeStart=bxor(CodeStart,rshift(CodeStart,17));CodeStart=bxor(CodeStart,lshift(CodeStart,5))",master|1)
}

#[cfg(test)]
pub(crate) fn serialize_program(flat:&[FlatProto],opnum:&[i64],gid:&HashMap<String,usize>,globals:&[String],written:&HashSet<String>,scheme:&MaskScheme,keys:&crate::crypto::BuildKeys)->Vec<u8> {serialize_program_mode(flat,opnum,gid,globals,written,scheme,keys,false)}

pub(crate) fn serialize_program_mode(
    flat: &[FlatProto],
    opnum: &[i64],
    gid: &HashMap<String, usize>,
    globals: &[String],
    written: &HashSet<String>,
    scheme: &MaskScheme,
    keys: &crate::crypto::BuildKeys,
    bootstrap: bool,
) -> Vec<u8> {
    serialize_program_inner(flat,opnum,gid,globals,written,scheme,keys,bootstrap,false,None)
}
pub(crate) fn serialize_program_slotted(
    flat: &[FlatProto],
    opnum: &[i64],
    gid: &HashMap<String, usize>,
    globals: &[String],
    written: &HashSet<String>,
    scheme: &MaskScheme,
    keys: &crate::crypto::BuildKeys,
    bootstrap: bool,
    slot_map: &HashMap<String, u16>,
) -> Vec<u8> {
    serialize_program_inner(flat,opnum,gid,globals,written,scheme,keys,bootstrap,false,Some(slot_map))
}
/// Per-build randomized domain salts for `LF_PROTECT_VIRTUALIZE` lazy per-prototype encryption
/// so no static magic constants exist across builds.
pub(crate) fn pv_domain_salts(seed: u64) -> [u32; 4] {
    let mut r = Rng::new(seed ^ 0x5056_a7e1_9c34_d28b);
    [
        (r.next() as u32) | 1,
        (r.next() as u32) | 1,
        (r.next() as u32) | 1,
        (r.next() as u32) | 1,
    ]
}

pub(crate) fn serialize_v7_program(
    flat: &[FlatProto],
    isas: &[&crate::codec::IsaTable],
    synths: &[&crate::synth::SynthTable],
    flow_plans: &[crate::codec::FlowPlan],
    gid: &HashMap<String, usize>,
    globals: &[String],
    written: &HashSet<String>,
    keys: &crate::crypto::BuildKeys,
    seed: u64,
    slot_map: Option<&HashMap<String, u16>>,
    reg_bias: u16,
    expected_salt: u32,
) -> Vec<u8> {
    let mut b = Vec::new();
    let mut constant_ordinal = 0u32;
    b.extend_from_slice(&(flat.len() as u32).to_le_bytes());
    for (pi, fp) in flat.iter().enumerate() {
        let p = fp.proto;
        b.push(p.num_params);
        b.push(if p.is_vararg { 1 } else { 0 });
        b.extend_from_slice(&p.num_regs.to_le_bytes());
        b.extend_from_slice(&(p.upvals.len() as u16).to_le_bytes());
        for uv in &p.upvals {
            match uv {
                Upval::ParentLocal(r) => {
                    b.push(0);
                    b.extend_from_slice(&r.to_le_bytes());
                }
                Upval::ParentUpval(k) => {
                    b.push(1);
                    b.extend_from_slice(&k.to_le_bytes());
                }
            }
        }
        b.extend_from_slice(&(fp.children.len() as u16).to_le_bytes());
        for ci in &fp.children {
            b.extend_from_slice(&(*ci as u32).to_le_bytes());
        }
        b.extend_from_slice(&(p.consts.len() as u16).to_le_bytes());
        let used = crate::constants::used(p);
        for (kid, c) in p.consts.iter().enumerate() {
            if !used.contains(&(kid as u32)) {
                b.push(4);
                continue;
            }
            let nonce = constant_ordinal ^ keys.constant_nonce_mask;
            constant_ordinal = constant_ordinal
                .checked_add(1)
                .expect("constant nonce space exhausted");
            if p.hardened_layer {crate::constants::write_context_protected(&mut b,c,keys,pi as u32,kid as u32,nonce,seed);}else{crate::constants::write_context_seeded(&mut b, c, keys, pi as u32, kid as u32, nonce, seed);}
        }
        // Per-prototype 27-byte codec header (26 bytes + 1 hardened_layer flag) inside VM3's K3 payload.
        let hdr = crate::codec::ProtoCodecHeader::derive(keys, pi as u32);
        hdr.write_to(&mut b);
        b.push(u8::from(p.hardened_layer));
        let (code_count, code) = crate::codec::encode_v10_worlds(
            p,
            isas,
            synths,
            &flow_plans[pi],
            gid,
            keys,
            pi as u32,
            seed,
            reg_bias,
            expected_salt,
        );
        let stored_code = if p.hardened_layer {
            // Lazy per-prototype encryption for LF_PROTECT_VIRTUALIZE:
            // stays XTEA-CTR encrypted inside PAY until this exact prototype is first called,
            // with a unique key derived from the source-bound prototype wrapping
            // key plus pi, Hpx and VmSmcKey (outer K3 alone is insufficient)
            // plus a 64-bit XTEA-CBC-MAC tag to prevent cross-lifting or bytecode tampering.
            let k3 = keys.vm3_cipher_key();
            let smc = k3[0] ^ k3[1] ^ k3[2] ^ k3[3];
            let [e,f,g,h]=keys.proto_capsule_key(pi as u32);
            let pi32 = pi as u32;
            let hpx = u32::from(hdr.pc_xor_key);
            let [d_k1, d_k2, d_iv0, d_iv1] = pv_domain_salts(seed);
            let (pk0, pk1) = xtea_encrypt_block(
                e ^ pi32.wrapping_mul(40503),
                f ^ hpx ^ d_k1,
                &[e, f, g, h],
            );
            let (pk2, pk3) = xtea_encrypt_block(
                g ^ smc,
                h ^ pi32 ^ d_k2,
                &[e, f, g, h],
            );
            let pv_key = [pk0, pk1, pk2, pk3];
            let pv_nonce = pi32.wrapping_mul(51853)
                ^ hpx
                ^ ((u32::from(hdr.op_inv) << 16)
                    | (u32::from(hdr.op_salt) << 8)
                    | u32::from(hdr.proto_perm));
            let pv_iv0 = smc ^ pi32.wrapping_mul(36293) ^ d_iv0;
            let pv_iv1 = hpx ^ (u32::from(hdr.op_pc_stride).wrapping_mul(257).wrapping_add(pi32)) ^ d_iv1;
            let mac = xtea_cbc_mac(&code, &pv_key, pv_iv0, pv_iv1);
            let mut enc = xtea_ctr(&code, &pv_key, pv_nonce);
            enc.extend_from_slice(&mac);
            enc
        } else {
            code
        };
        b.extend_from_slice(&(code_count as u32).to_le_bytes());
        b.extend_from_slice(&(stored_code.len() as u32).to_le_bytes());
        b.extend_from_slice(&stored_code);
    }
    b.extend_from_slice(&(globals.len() as u16).to_le_bytes());
    for (name_id,name) in globals.iter().enumerate() {
        if !written.contains(name) {
            if let Some(&sid) = slot_map.and_then(|m| m.get(name)) {
                b.push(2);
                b.extend_from_slice(&sid.to_le_bytes());
                continue;
            }
        }
        b.push(if written.contains(name) { 1 } else { 0 });
        b.extend_from_slice(&(name.len() as u32).to_le_bytes());
        b.extend_from_slice(&xtea_ctr(name.as_bytes(), &keys.environment_key(name_id as u32 + 1), name_id as u32 + 1));
    }
    b
}

pub(crate) fn serialize_context_program(flat:&[FlatProto],opnum:&[i64],gid:&HashMap<String,usize>,globals:&[String],written:&HashSet<String>,scheme:&MaskScheme,keys:&crate::crypto::BuildKeys)->Vec<u8> {
    serialize_program_inner(flat,opnum,gid,globals,written,scheme,keys,false,true,None)
}
fn serialize_program_inner(flat:&[FlatProto],opnum:&[i64],gid:&HashMap<String,usize>,globals:&[String],written:&HashSet<String>,scheme:&MaskScheme,keys:&crate::crypto::BuildKeys,bootstrap:bool,context:bool,slot_map:Option<&HashMap<String,u16>>)->Vec<u8> {
    let mut b = Vec::new();
    let mut constant_ordinal=0u32;
    b.extend_from_slice(&(flat.len() as u32).to_le_bytes());
    for (pi,fp) in flat.iter().enumerate() {
        let p = fp.proto;
        b.push(p.num_params);
        b.push(if p.is_vararg { 1 } else { 0 });
        b.extend_from_slice(&p.num_regs.to_le_bytes());
        // upvalue descriptors
        b.extend_from_slice(&(p.upvals.len() as u16).to_le_bytes());
        for uv in &p.upvals {
            match uv {
                Upval::ParentLocal(r) => {
                    b.push(0);
                    b.extend_from_slice(&r.to_le_bytes());
                }
                Upval::ParentUpval(k) => {
                    b.push(1);
                    b.extend_from_slice(&k.to_le_bytes());
                }
            }
        }
        // child proto indices (global flat indices, 0-based)
        b.extend_from_slice(&(fp.children.len() as u16).to_le_bytes());
        for ci in &fp.children {
            b.extend_from_slice(&(*ci as u32).to_le_bytes());
        }
        // Both cores retain encrypted scalar bytes. Tags, offsets and lengths
        // are descriptors only; decoding never populates a plaintext pool.
        b.extend_from_slice(&(p.consts.len() as u16).to_le_bytes());
        let used=crate::constants::used(p);
        for (kid,c) in p.consts.iter().enumerate() {
            if !used.contains(&(kid as u32)) {b.push(4);continue;}
            let nonce=constant_ordinal^keys.constant_nonce_mask;
            constant_ordinal=constant_ordinal.checked_add(1).expect("constant nonce space exhausted");
            if context {crate::constants::write_context(&mut b,c,keys,pi as u32,kid as u32,nonce);} else {crate::constants::write_mode(&mut b,c,keys,pi as u32,kid as u32,nonce,bootstrap);}
        }
        // code
        let proto_scheme=match scheme {
            MaskScheme::Chain{seed}=>MaskScheme::Chain{seed:instruction_stream_start(*seed,pi as u32)},
            MaskScheme::Positional{m}=>MaskScheme::Positional{m:*m},
        };
        let code = if context {crate::codec::encode(p,opnum,gid,keys,pi as u32)} else {serialize_code(p, opnum, gid, &proto_scheme)};
        if context {b.extend_from_slice(&(p.code.len() as u32).to_le_bytes());}
        b.extend_from_slice(&(code.len() as u32).to_le_bytes());
        b.extend_from_slice(&code);
    }
    // host globals, in id order (id = index + 1): written flag + name bytes
    let _ = gid;
    b.extend_from_slice(&(globals.len() as u16).to_le_bytes());
    for (name_id,name) in globals.iter().enumerate() {
        if !written.contains(name) {
            if let Some(&sid) = slot_map.and_then(|m| m.get(name)) {
                b.push(2);
                b.extend_from_slice(&sid.to_le_bytes());
                continue;
            }
        }
        b.push(if written.contains(name) { 1 } else { 0 });
        b.extend_from_slice(&(name.len() as u32).to_le_bytes());
        if bootstrap && slot_map.is_some() {
            let id=name_id as u32+1;
            b.extend_from_slice(&xtea_ctr(name.as_bytes(),&keys.bootstrap_import_key(id),id));
        } else {b.extend_from_slice(name.as_bytes());}
    }
    b
}

/// Bytes per emitted instruction: 1 (opcode) + 4 operands * 4 bytes.
const STRIDE: usize = 1 + 4 * 4;

/// Serialize a proto's instruction stream to the fixed-stride binary blob.
fn serialize_code(p: &Proto, opnum: &[i64], gid: &HashMap<String, usize>, scheme: &MaskScheme) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(p.code.len() * STRIDE);
    // `Chain` keeps a running keystream state, reset per proto (the VM resets it
    // on entry to each proto's code region).
    let mut chain = if let MaskScheme::Chain { seed } = scheme { *seed } else { 0 };
    for (i, insn) in p.code.iter().enumerate() {
        let row = serialize(insn, opnum, &p.consts, gid);
        // Build the 17 plaintext bytes, then mask them so the stored code is
        // never plaintext (de-masked only when the VM fetches the instruction).
        let mut rec = [0u8; STRIDE];
        rec[0] = row[0] as u8; // opcode (<= 93, fits u8)
        for j in 0..4 {
            let v = row.get(j + 1).copied().unwrap_or(0);
            let u = v as i64 as u32; // -1 (MULTI) -> 0xFFFFFFFF
            rec[1 + j * 4..1 + j * 4 + 4].copy_from_slice(&u.to_le_bytes());
        }
        match scheme {
            MaskScheme::Positional { m } => {
                for (k, b) in rec.iter_mut().enumerate() {
                    *b ^= code_byte_mask(m, i, k);
                }
            }
            // Self-synchronizing chain (CFB-style): keystream byte from the
            // xorshift state, then fold the ciphertext byte back in, so each
            // byte's key depends on every ciphertext byte before it.
            MaskScheme::Chain { .. } => {
                for b in rec.iter_mut() {
                    let ks = (xorshift32(&mut chain) & 0xFF) as u8;
                    let ct = *b ^ ks;
                    *b = ct;
                    chain ^= ct as u32;
                }
            }
        }
        bytes.extend_from_slice(&rec);
    }
    bytes
}

/// Per-instruction, per-byte mask: `(i*m0 + k*m1 + m2) & 0xFF`. Mirrored by the
/// VM's fetch (`(i*M0 + k*M1 + M2) % 256`).
fn code_byte_mask(m: &[u32; 3], i: usize, k: usize) -> u8 {
    ((i as u64 * m[0] as u64 + k as u64 * m[1] as u64 + m[2] as u64) & 0xFF) as u8
}

/// Serialize one instruction to `{op, operands...}`. Jump targets are stored
/// 1-based so the VM assigns `pc` directly.
pub(crate) fn serialize(insn: &Insn, opnum: &[i64], consts: &[Const], gid: &HashMap<String, usize>) -> Vec<i64> {
    let o = |id: usize| opnum[id];
    let m = |c: u16| -> i64 {
        if c == MULTI { -1 } else { c as i64 }
    };
    // Resolve a global-name constant index to its numeric id.
    let g = |name_k: u32| -> i64 {
        if let Const::Str(s) = &consts[name_k as usize] {
            let name = String::from_utf8_lossy(s);
            return *gid.get(name.as_ref()).expect("global id") as i64;
        }
        panic!("global name constant is not a string");
    };
    match insn {
        Insn::Move { dst, src } => vec![o(op::MOVE), *dst as i64, *src as i64],
        Insn::LoadNil { dst } => vec![o(op::LOADNIL), *dst as i64],
        Insn::LoadBool { dst, val } => vec![o(op::LOADBOOL), *dst as i64, *val as i64],
        Insn::LoadK { dst, k } => vec![o(op::LOADK), *dst as i64, *k as i64],
        Insn::DebugInfo{dst,name}=>vec![o(op::DEBUGINFO),*dst as i64,*name as i64],
        Insn::GetGlobal { dst, name } => vec![o(op::GETGLOBAL), *dst as i64, g(*name)],
        Insn::SetGlobal { name, src } => vec![o(op::SETGLOBAL), g(*name), *src as i64],
        Insn::GetUpval { dst, up } => vec![o(op::GETUPVAL), *dst as i64, *up as i64],
        Insn::SetUpval { up, src } => vec![o(op::SETUPVAL), *up as i64, *src as i64],
        Insn::NewTable { dst } => vec![o(op::NEWTABLE), *dst as i64],
        Insn::GetIndex { dst, tbl, key } => vec![o(op::GETINDEX), *dst as i64, *tbl as i64, *key as i64],
        Insn::SetIndex { tbl, key, val } => vec![o(op::SETINDEX), *tbl as i64, *key as i64, *val as i64],
        Insn::GetField { dst, tbl, name } => vec![o(op::GETFIELD), *dst as i64, *tbl as i64, *name as i64],
        Insn::SetField { tbl, name, val } => vec![o(op::SETFIELD), *tbl as i64, *name as i64, *val as i64],
        Insn::SetList { tbl, start, count, first_index } => {
            vec![o(op::SETLIST), *tbl as i64, *start as i64, m(*count), *first_index as i64]
        }
        Insn::SelfOp { dst, obj, name } => vec![o(op::SELF), *dst as i64, *obj as i64, *name as i64],
        Insn::Binop { op: b, dst, lhs, rhs } => {
            vec![o(binop_op(*b)), *dst as i64, *lhs as i64, *rhs as i64]
        }
        Insn::Unop { op: u, dst, src } => vec![o(unop_op(*u)), *dst as i64, *src as i64],
        Insn::Concat { dst, start, end } => vec![o(op::CONCAT), *dst as i64, *start as i64, *end as i64],
        Insn::Jmp { target } => vec![o(op::JMP), *target as i64 + 1],
        Insn::TestJmp { src, want, target } => {
            vec![o(op::TESTJMP), *src as i64, *want as i64, *target as i64 + 1]
        }
        Insn::Call { func, nargs, nres } => vec![o(op::CALL), *func as i64, m(*nargs), m(*nres)],
        Insn::Return { start, count } => vec![o(op::RETURN), *start as i64, m(*count)],
        Insn::Vararg { dst, want } => vec![o(op::VARARG), *dst as i64, m(*want)],
        Insn::Closure { dst, idx } => vec![o(op::CLOSURE), *dst as i64, *idx as i64],
        Insn::ForPrep { base, target } => vec![o(op::FORPREP), *base as i64, *target as i64 + 1],
        Insn::ForLoop { base, target } => vec![o(op::FORLOOP), *base as i64, *target as i64 + 1],
        Insn::TForCall { base, nvars } => vec![o(op::TFORCALL), *base as i64, *nvars as i64],
        Insn::TForLoop { base, target } => vec![o(op::TFORLOOP), *base as i64, *target as i64 + 1],
        Insn::CloseUpvals { from } => vec![o(op::CLOSEUP), *from as i64],
        Insn::ClearScalars { start, count:1 } => vec![o(op::CLEARONE), *start as i64],
        Insn::ClearScalars { start, count } => vec![o(op::CLEARSCALARS), *start as i64, *count as i64],
        Insn::RawFunc { dst, idx, pack } => {
            vec![o(op::RAWFUNC), *dst as i64, *idx as i64, *pack as i64]
        }
        Insn::Crash => vec![o(op::CRASH)],
        Insn::Move2 { dst1, src1, dst2, src2 } => {
            vec![o(op::MOVE2), *dst1 as i64, *src1 as i64, *dst2 as i64, *src2 as i64]
        }
        Insn::BinopK { op: b, dst, lhs, k } => {
            let id = match b {
                BinOp::Add => op::ADDK,
                BinOp::Sub => op::SUBK,
                BinOp::Mul => op::MULK,
                BinOp::Div => op::DIVK,
                _ => unreachable!("BinopK only supports Add/Sub/Mul/Div"),
            };
            vec![o(id), *dst as i64, *lhs as i64, *k as i64]
        }
        Insn::GetIndexK { dst, tbl, k } => vec![o(op::GETINDEXK), *dst as i64, *tbl as i64, *k as i64],
        Insn::GetUpvalIndexK { dst, up, k } => vec![o(op::GETUPVALINDEXK), *dst as i64, *up as i64, *k as i64],
        Insn::Call0 { func } => vec![o(op::CALL0), *func as i64],
        Insn::Call1 { func } => vec![o(op::CALL1), *func as i64],
        Insn::Call2 { func } => vec![o(op::CALL2), *func as i64],
        Insn::Call3 { func } => vec![o(op::CALL3), *func as i64],
        Insn::Call4 { func } => vec![o(op::CALL4), *func as i64],
        Insn::Call5 { func } => vec![o(op::CALL5), *func as i64],
        Insn::Call6 { func } => vec![o(op::CALL6), *func as i64],
        Insn::Fma { dst, a, b, c } => vec![o(op::FMA), *dst as i64, *a as i64, *b as i64, *c as i64],
        Insn::Fms { dst, a, b, c } => vec![o(op::FMS), *dst as i64, *a as i64, *b as i64, *c as i64],
        Insn::FmaR { dst, a, b, c } => vec![o(op::FMAR), *dst as i64, *a as i64, *b as i64, *c as i64],
        Insn::FmsR { dst, a, b, c } => vec![o(op::FMSR), *dst as i64, *a as i64, *b as i64, *c as i64],
        Insn::BinopKL { op: b, dst, k, rhs } => {
            let id = match b {
                BinOp::Sub => op::SUBKL,
                BinOp::Mul => op::MULKL,
                BinOp::Div => op::DIVKL,
                _ => unreachable!("BinopKL only supports Sub/Mul/Div"),
            };
            vec![o(id), *dst as i64, *rhs as i64, *k as i64]
        }
        Insn::CmpJmp { lhs, rhs, target, mode } => {
            vec![o(op::CMPJMP), *lhs as i64, *rhs as i64, *target as i64 + 1, *mode as i64]
        }
        Insn::CmpJmpK { lhs, k, target, mode } => {
            vec![o(op::CMPJMPK), *lhs as i64, *k as i64, *target as i64 + 1, *mode as i64]
        }
        Insn::BinopUpvalK { op: b, dst, lhs, up, k, rhs_upval } => {
            let id = match (b, *rhs_upval) {
                (BinOp::Add, true) => op::ADDUPK,
                (BinOp::Sub, true) => op::SUBUPK,
                (BinOp::Mul, true) => op::MULUPK,
                (BinOp::Div, true) => op::DIVUPK,
                (BinOp::Mul, false) => op::MULUPKL,
                _ => unreachable!("unsupported BinopUpvalK op"),
            };
            vec![o(id), *dst as i64, *lhs as i64, *up as i64, *k as i64]
        }
        Insn::GetGlobalField { dst, name, field } => {
            vec![o(op::GETGLOBALFIELD), *dst as i64, g(*name), *field as i64]
        }
        Insn::SelfCall0 { func, obj, field } => {
            vec![o(op::SELFCALL0), *func as i64, *obj as i64, *field as i64]
        }
        Insn::SelfCall1R { func, obj, field, arg } => {
            vec![o(op::SELFCALL1R), *func as i64, *obj as i64, *field as i64, *arg as i64]
        }
        Insn::AddField { dst, lhs, tbl, field } => {
            vec![o(op::ADDFIELD), *dst as i64, *lhs as i64, *tbl as i64, *field as i64]
        }
        Insn::AddIndex { dst, lhs, tbl, key } => {
            vec![o(op::ADDINDEX), *dst as i64, *lhs as i64, *tbl as i64, *key as i64]
        }
        Insn::MulIndex { dst, lhs, tbl, key } => {
            vec![o(op::MULINDEX), *dst as i64, *lhs as i64, *tbl as i64, *key as i64]
        }
        Insn::LoadFlow { dst, mask } => vec![o(op::LOADFLOW), *dst as i64, (*mask & 0xFFFF) as i64],
    }
}

fn emit_vm(opnum: &[i64], seed: u64, code_mask: &[u32; 3], keys: &crate::crypto::BuildKeys, proto_count: usize,roblox:bool,bootstrap:bool,used:Option<&HashSet<i64>>) -> String {
    let o = |id: usize| opnum[id];
    // Each handler is Luau that reads the current `ins` row and mutates frame
    // state, mirroring vm_ref. `ins[1]` is the opcode; operands start at [2].
    let handlers: Vec<(i64, &str)> = vec![
        (o(op::MOVE), "R[ins[2]][1]=R[ins[3]][1]"),
        (o(op::LOADNIL), "R[ins[2]][1]=nil"),
        (o(op::LOADBOOL), "R[ins[2]][1]=(ins[3]>=1 and ins[3]<2)"),
        (o(op::LOADK), "R[ins[2]][1]=getK()"),
        (o(op::DEBUGINFO), "do local F,N=R[ins[2]][1],getK();if F==dinfo then W(ins[2],function(Q,O,...)if Q==1 and O=='n' then return N end;if ty(Q)=='number' then Q=Q+1 end;return F(Q,O,...) end) end end"),
        (o(op::GETGLOBAL), "W(ins[2],GTAB[ins[3]])"),
        (o(op::SETGLOBAL), "STAB[ins[2]](R[ins[3]][1])"),
        (o(op::GETUPVAL), "W(ins[2],upvals[ins[3]+1][1])"),
        (o(op::SETUPVAL), "upvals[ins[2]+1][1]=R[ins[3]][1]"),
        (o(op::NEWTABLE), "R[ins[2]][1]={}"),
        (o(op::GETINDEX), "W(ins[2],R[ins[3]][1][R[ins[4]][1]])"),
        (o(op::SETINDEX), "R[ins[2]][1][R[ins[3]][1]]=R[ins[4]][1]"),
        (o(op::GETFIELD), "W(ins[2],R[ins[3]][1][getK()])"),
        (o(op::SETFIELD), "R[ins[2]][1][getK()]=R[ins[4]][1]"),
        (o(op::SETLIST), "do local t=R[ins[2]][1];local s=ins[3];local cnt=ins[4];local fi=ins[5];local e=(cnt>=MULTI) and top or (s+cnt);for i=s,e-1 do t[fi+i-s]=R[i][1] end end"),
        (o(op::SELF), "do local ob=R[ins[3]][1];W(ins[2]+1,ob);W(ins[2],ob[getK()]) end"),
        (o(op::ADD), "W(ins[2],R[ins[3]][1]+R[ins[4]][1])"),
        (o(op::SUB), "W(ins[2],R[ins[3]][1]-R[ins[4]][1])"),
        (o(op::MUL), "W(ins[2],R[ins[3]][1]*R[ins[4]][1])"),
        (o(op::DIV), "W(ins[2],R[ins[3]][1]/R[ins[4]][1])"),
        (o(op::IDIV), "W(ins[2],R[ins[3]][1]//R[ins[4]][1])"),
        (o(op::MOD), "W(ins[2],R[ins[3]][1]%R[ins[4]][1])"),
        (o(op::POW), "W(ins[2],R[ins[3]][1]^R[ins[4]][1])"),
        (o(op::EQ), "W(ins[2],(R[ins[3]][1]==R[ins[4]][1]))"),
        (o(op::NE), "W(ins[2],(R[ins[3]][1]~=R[ins[4]][1]))"),
        (o(op::LT), "W(ins[2],(R[ins[3]][1]<R[ins[4]][1]))"),
        (o(op::LE), "W(ins[2],(R[ins[3]][1]<=R[ins[4]][1]))"),
        (o(op::GT), "W(ins[2],(R[ins[3]][1]>R[ins[4]][1]))"),
        (o(op::GE), "W(ins[2],(R[ins[3]][1]>=R[ins[4]][1]))"),
        (o(op::NEG), "W(ins[2],-R[ins[3]][1])"),
        (o(op::NOT), "W(ins[2],not R[ins[3]][1])"),
        (o(op::LEN), "W(ins[2],#R[ins[3]][1])"),
        (o(op::CONCAT), "do local acc=R[ins[4]][1];for i=ins[4]-1,ins[3],-1 do acc=R[i][1]..acc end W(ins[2],acc) end"),
        (o(op::JMP), "pc=ins[2]"),
        (o(op::TESTJMP), "do local v=R[ins[2]][1];local tr=(v~=nil and v~=false);if tr==(ins[3]>=1 and ins[3]<2) then pc=ins[4] end end"),
        (o(op::CALL), "do local f=ins[2];local na=ins[3];local nr=ins[4];local fn=R[f][1];local argc=(na>=MULTI) and (top-f-1) or na;local args={};for i=1,argc do args[i]=R[f+i][1] end;local res=pack(fn(unpack(args,1,argc)));if nr>=MULTI then for i=1,res.n do W(f+i-1,res[i]) end;top=f+res.n else for i=0,nr-1 do W(f+i,res[i+1]) end end end"),
        (o(op::RETURN), "local s=ins[2];local c=ins[3];local e=(c>=MULTI) and top or (s+c);local out={};local n=0;for i=s,e-1 do n=n+1;out[n]=R[i][1] end;return pc,top,pack(unpack(out,1,n))"),
        (o(op::VARARG), "do local d=ins[2];local w=ins[3];if w>=MULTI then for i=1,vn do W(d+i-1,va2[i]) end;top=d+vn else for i=0,w-1 do W(d+i,va2[i+1]) end end end"),
        (o(op::CLOSURE), "do local d=ins[2];local ci=proto[5][ins[3]+1];local child=PROTOS[ci+1];local ups={};local ud=child[4];for i=1,#ud do local de=ud[i];if de[1]<1 then ups[i]=R[de[2]] else ups[i]=upvals[de[2]+1] end end;W(d,function(...) return RUN(child,ups,pack(...)) end) end"),
        (o(op::FORPREP), "do local b=ins[2];R[b][1]=R[b][1]-R[b+2][1];pc=ins[3] end"),
        (o(op::FORLOOP), "do local b=ins[2];local v=R[b][1]+R[b+2][1];local lim=R[b+1][1];local st=R[b+2][1];if (st>=0 and v<=lim) or (st<0 and v>=lim) then R[b][1]=v;R[b+3][1]=v;pc=ins[3] end end"),
        (o(op::TFORCALL), "do local b=ins[2];local nv=ins[3];local it=R[b][1];if type(it)~=\"function\" then local mt=getmetatable(it);local im=mt and rawget(mt,\"__iter\");if im then local a,c,d=im(it);R[b][1]=a;R[b+1][1]=c;R[b+2][1]=d else R[b][1]=next;R[b+1][1]=it;R[b+2][1]=nil end;it=R[b][1] end;local st=R[b+1][1];local ct=R[b+2][1];local res=pack(it(st,ct));for i=0,nv-1 do W(b+3+i,res[i+1]) end end"),
        (o(op::TFORLOOP), "do local b=ins[2];local first=R[b+3][1];if first~=nil then R[b+2][1]=first;pc=ins[3] end end"),
        (o(op::CLOSEUP), "do for i=ins[2],proto[3]-1 do local c=R[i];if c then R[i]={c[1]} end end end"),
        (o(op::CLEARSCALARS), "do for i=ins[2],ins[2]+ins[3]-1 do local c=R[i];if c then local tag=ty(c[1]);if tag==\"string\" or tag==\"number\" or tag==\"boolean\" then c[1]=nil end end end end"),
        (o(op::CLEARONE), "do local c=R[ins[2]];if c and ty(c[1])==\"string\" then c[1]=nil end end"),
        (o(op::RAWFUNC), "do local d=ins[2];local ci=proto[5][ins[3]+1];local child=PROTOS[ci+1];local ups={};local ud=child[4];for i=1,#ud do local de=ud[i];if de[1]<1 then ups[i]=R[de[2]] else ups[i]=upvals[de[2]+1] end end;W(d,PACK[ins[4]+1](unpack(ups,1,#ud))) end"),
        (o(op::CRASH), "error(ins)"),
        (o(op::MOVE2), "R[ins[2]][1]=R[ins[3]][1];R[ins[4]][1]=R[ins[5]][1]"),
        (o(op::ADDK), "W(ins[2],R[ins[3]][1]+getK())"),
        (o(op::SUBK), "W(ins[2],R[ins[3]][1]-getK())"),
        (o(op::MULK), "W(ins[2],R[ins[3]][1]*getK())"),
        (o(op::DIVK), "W(ins[2],R[ins[3]][1]/getK())"),
        (o(op::GETINDEXK), "W(ins[2],R[ins[3]][1][getK()])"),
        (o(op::GETUPVALINDEXK), "W(ins[2],upvals[ins[3]+1][1][getK()])"),
        (o(op::CALL0), "W(ins[2],R[ins[2]][1]())"),
        (o(op::CALL1), "W(ins[2],R[ins[2]][1](R[ins[2]+1][1]))"),
        (o(op::CALL2), "W(ins[2],R[ins[2]][1](R[ins[2]+1][1],R[ins[2]+2][1]))"),
        (o(op::CALL3), "W(ins[2],R[ins[2]][1](R[ins[2]+1][1],R[ins[2]+2][1],R[ins[2]+3][1]))"),
        (o(op::CALL4), "W(ins[2],R[ins[2]][1](R[ins[2]+1][1],R[ins[2]+2][1],R[ins[2]+3][1],R[ins[2]+4][1]))"),
        (o(op::CALL5), "W(ins[2],R[ins[2]][1](R[ins[2]+1][1],R[ins[2]+2][1],R[ins[2]+3][1],R[ins[2]+4][1],R[ins[2]+5][1]))"),
        (o(op::CALL6), "W(ins[2],R[ins[2]][1](R[ins[2]+1][1],R[ins[2]+2][1],R[ins[2]+3][1],R[ins[2]+4][1],R[ins[2]+5][1],R[ins[2]+6][1]))"),
        (o(op::FMA), "W(ins[2],R[ins[3]][1]*R[ins[4]][1]+R[ins[5]][1])"),
        (o(op::FMS), "W(ins[2],R[ins[3]][1]*R[ins[4]][1]-R[ins[5]][1])"),
        (o(op::FMAR), "W(ins[2],R[ins[5]][1]+R[ins[3]][1]*R[ins[4]][1])"),
        (o(op::FMSR), "W(ins[2],R[ins[5]][1]-R[ins[3]][1]*R[ins[4]][1])"),
        (o(op::SUBKL), "W(ins[2],getK()-R[ins[3]][1])"),
        (o(op::MULKL), "W(ins[2],getK()*R[ins[3]][1])"),
        (o(op::DIVKL), "W(ins[2],getK()/R[ins[3]][1])"),
        (o(op::CMPJMP), "do local m=ins[5];local a,b=R[ins[2]][1],R[ins[3]][1];if (m==0 and a<b) or (m==1 and not(a<b)) or (m==2 and a<=b) or (m==3 and not(a<=b)) or (m==4 and a==b) or (m==5 and a~=b) then pc=ins[4] end end"),
        (o(op::CMPJMPK), "do local m=ins[5];local a,b=R[ins[2]][1],getK();if (m==0 and a<b) or (m==1 and not(a<b)) or (m==2 and a<=b) or (m==3 and not(a<=b)) or (m==4 and a==b) or (m==5 and a~=b) or (m==6 and b<a) or (m==7 and not(b<a)) or (m==8 and b<=a) or (m==9 and not(b<=a)) then pc=ins[4] end end"),
        (o(op::ADDUPK), "W(ins[2],R[ins[3]][1]+upvals[ins[4]+1][1][getK()])"),
        (o(op::SUBUPK), "W(ins[2],R[ins[3]][1]-upvals[ins[4]+1][1][getK()])"),
        (o(op::MULUPK), "W(ins[2],R[ins[3]][1]*upvals[ins[4]+1][1][getK()])"),
        (o(op::DIVUPK), "W(ins[2],R[ins[3]][1]/upvals[ins[4]+1][1][getK()])"),
        (o(op::MULUPKL), "W(ins[2],upvals[ins[4]+1][1][getK()]*R[ins[3]][1])"),
        (o(op::GETGLOBALFIELD), "W(ins[2],GTAB[ins[3]][getK()])"),
        (o(op::SELFCALL0), "do local ob=R[ins[3]][1];W(ins[2],ob[getK()](ob)) end"),
        (o(op::SELFCALL1R), "do local ob=R[ins[3]][1];W(ins[2],ob[getK()](ob,R[ins[5]][1])) end"),
        (o(op::ADDFIELD), "W(ins[2],R[ins[3]][1]+R[ins[4]][1][getK()])"),
        (o(op::ADDINDEX), "W(ins[2],R[ins[3]][1]+R[ins[4]][1][R[ins[5]][1]])"),
        (o(op::MULINDEX), "W(ins[2],R[ins[3]][1]*R[ins[4]][1][R[ins[5]][1]])"),
        (o(op::LOADFLOW), "W(ins[2],band(ins[3],65535))"),
        (o(op::UNLOCK), "do end"),
        (o(op::NOP), "do end"),
    ];

    let mut vm = String::new();
    vm.push_str("local RUN\n");
    vm.push_str("RUN = function(proto, upvals, va)\n  if Guard[1] then return end\n");
    vm.push_str("  local co = proto[7]\n");
    vm.push_str("  local K = proto[6]\n");
    vm.push_str("  local PI = proto[17]\n");
    vm.push_str("  local pc;local ActiveOp\n");
    if bootstrap {
        vm.push_str(&crate::constants::bootstrap_frame_keys(keys,proto_count,seed));
        vm.push_str(&crate::constants::bootstrap_decoder(roblox,"\"<d\"",keys,&crate::constants::slots(seed),"ActiveOp"));
    } else {
        vm.push_str(&crate::constants::frame_keys(keys,proto_count,seed));
        vm.push_str(&crate::constants::vm2(roblox,"\"<d\"",seed));
        vm.push_str(&crate::constants::decoder(roblox,"\"<d\"",keys,&crate::constants::slots(seed),"ActiveOp"));
    }
    vm.push_str("  local R = {}\n");
    vm.push_str("  for i = 0, proto[3] - 1 do R[i] = {} end\n");
    vm.push_str("  local np = proto[1]\n");
    vm.push_str("  for i = 0, np - 1 do R[i][1] = va[i + 1] end\n");
    vm.push_str("  local va2 = {}\n");
    vm.push_str("  local vn = 0\n");
    vm.push_str("  if proto[2]>=1 and proto[2]<2 then\n");
    vm.push_str("    vn = (va.n or #va) - np\n");
    vm.push_str("    if vn < 0 then vn = 0 end\n");
    vm.push_str("    for i = 1, vn do va2[i] = va[np + i] end\n");
    vm.push_str("  end\n");
    // Clear redundant scalar argument copies only after parameters/varargs
    // have been copied. Keep objects in the pack to preserve GC behavior.
    vm.push_str(&crate::native::sealed!("  for i=1,va.n or #va do local tag=ty(va[i]);if tag==\"string\" or tag==\"number\" or tag==\"boolean\" then va[i]=nil end end\n"));
    vm.push_str("  local function W(i, v) local c = R[i]; if not c then c = {}; R[i] = c end; c[1] = v end\n");
    vm.push_str("  pc = 1\n");
    vm.push_str("  local top = 0\n");
    // CPS tuple-threaded dispatch: each opcode is a handler function in `H`
    // taking the live control state (ins, pc, top) and *returning* the next
    // `(pc, top)`; RETURN returns a third value (the result pack), which ends
    // the loop. The register file `R` stays a shared table; only the control
    // state is threaded, so the next state is carried by return values rather
    // than mutated in place.
    let ret_num = o(op::RETURN);
    vm.push_str("  local H = {}\n");
    // Shuffle the emission order of the handler table (keyed by opcode, so order
    // is irrelevant to behavior) for per-build layout randomization.
    let mut horder: Vec<usize> = (0..handlers.len()).collect();
    Rng::new(seed ^ 0x9b7e_1c33_55aa_d20f).shuffle(&mut horder);
    for &hi in &horder {
        let (num, original) = &handlers[hi];
        if used.is_some_and(|set|!set.contains(num)) {continue;}
        let kid=if *num==o(op::LOADK) || *num==o(op::DEBUGINFO) || *num==o(op::SETFIELD) || *num==o(op::CMPJMPK) {Some("ins[3]")} else if *num==o(op::GETFIELD) || *num==o(op::SELF) || *num==o(op::ADDK) || *num==o(op::SUBK) || *num==o(op::MULK) || *num==o(op::DIVK) || *num==o(op::SUBKL) || *num==o(op::MULKL) || *num==o(op::DIVKL) || *num==o(op::GETINDEXK) || *num==o(op::GETUPVALINDEXK) || *num==o(op::GETGLOBALFIELD) || *num==o(op::SELFCALL0) || *num==o(op::SELFCALL1R) {Some("ins[4]")} else if *num==o(op::ADDUPK) || *num==o(op::SUBUPK) || *num==o(op::MULUPK) || *num==o(op::DIVUPK) || *num==o(op::MULUPKL) || *num==o(op::ADDFIELD) {Some("ins[5]")} else {None};
        let body=if let Some(kid)=kid {format!("KC={{pc-1,ins[1],{kid},KToken}};local KValue=getK();if Guard[1] then return end;{}",original.replace("getK()","KValue"))} else {original.to_string()};
        if *num == ret_num {
            let _ = write!(vm, "  H[{num}] = function(ins, pc, top) {body} end\n");
        } else {
            let _ = write!(vm, "  H[{num}] = function(ins, pc, top) {body} return pc, top end\n");
        }
    }
    // Fetch: de-mask the 17 stored bytes of the instruction at `pc` (the code
    // is masked at rest; `mi + k*M1` is the per-byte key) and reassemble the
    // opcode + four u32 operands.
    let (m0, m1, m2) = (code_mask[0], code_mask[1], code_mask[2]);
    vm.push_str("  while true do\n");
    vm.push_str("    local i = pc - 1; local base = co + i * 17; pc = pc + 1\n");
    let _ = write!(vm, "    local mi = i * {m0} + {m2}\n");
    vm.push_str("    local P = {}\n");
    let _ = write!(vm, "    for k = 0, 16 do P[k] = bxor(readu8(PAY, base + k), (mi + k * {m1}) % 256) end\n");
    vm.push_str("    local ins = {P[0], P[1]+P[2]*256+P[3]*65536+P[4]*16777216, P[5]+P[6]*256+P[7]*65536+P[8]*16777216, P[9]+P[10]*256+P[11]*65536+P[12]*16777216, P[13]+P[14]*256+P[15]*65536+P[16]*16777216}\n");
    vm.push_str("    ActiveOp=ins[1]\n    local h = H[ins[1]]\n");
    vm.push_str("    if not h then Guard[1]=true;return end\n");
    vm.push_str("    local a, b, rp = h(ins, pc, top)\n    if Guard[1] then return end\n");
    vm.push_str("    if rp then return unpack(rp, 1, rp.n) end\n");
    vm.push_str("    pc = a; top = b\n");
    vm.push_str("  end\n");
    vm.push_str("end\n");
    vm
}

// ---- Lua literal helpers --------------------------------------------------

/// Remove comments and optional whitespace while preserving literal bytes and
/// lexical boundaries. In particular, never create a comment, long bracket,
/// compound operator, joined identifier or numeric suffix by concatenation.
pub(crate) fn minify(src: &str) -> String {
    use crate::token::Tok;
    let (tokens,spans)=crate::lexer::lex_spanned(src).expect("generated source lexes");
    let mut out=String::with_capacity(src.len());
    let mut previous:Option<usize>=None;
    for (index,(token,span)) in tokens.iter().zip(&spans).enumerate() {
        if matches!(token.tok,Tok::Eof) {break;}
        if let Some(index)=previous {
            let old:&crate::token::Token=&tokens[index];
            let left=&src[spans[index].clone()];let right=&src[span.clone()];
            let a=*left.as_bytes().last().unwrap();let b=right.as_bytes()[0];
            let word=|c:u8|c.is_ascii_alphanumeric() || c==b'_';
            let merge=word(a)&&word(b)
                || matches!(&old.tok,Tok::Num(_)) && b==b'.'
                || a==b'.' && (b.is_ascii_digit() || b==b'.')
                || a==b'[' && matches!(b,b'['|b'=')
                || matches!((a,b),(b'-',b'-')|(b'-',b'>')|(b'/',b'/')|(b':',b':'))
                || b==b'=' && matches!(a,b'='|b'~'|b'<'|b'>'|b'+'|b'-'|b'*'|b'/'|b'%'|b'^'|b'.');
            if merge {out.push(' ');}
        }
        out.push_str(&src[span.clone()]);previous=Some(index);
    }
    out
}

/// Selectively eliminate spaces after Luau keywords while keeping output compact:
/// - Zero-net-byte rewrites (`if x then` -> `if(x)then`, `elseif x then` -> `elseif(x)then`,
///   `while x do` -> `while(x)do`) remove 2 spaces and add 2 parens everywhere.
/// - Seeded partial (~30%) parenthesization of prefix-expression roots after `then`/`else`/`do`/`return`
///   (`then fn(args)` -> `then(fn)(args)`, `else t[k]=v` -> `else(t)[k]=v`, `return f(x)` -> `return(f)(x)`),
///   preserving multi-return semantics and avoiding unnecessary file-size growth.
pub(crate) fn compact_spaces(src: &str, seed: u64) -> String {
    use crate::token::Tok;
    let (tokens, spans) = crate::lexer::lex_spanned(src).expect("minified source lexes");
    let n = tokens.len();
    let mut wrap_token = vec![false; n];
    let mut rng = Rng::new(seed ^ 0x5c3e_8a17_d420_9b6f);

    for i in 0..n {
        if matches!(tokens[i].tok, Tok::Eof) {
            break;
        }
        // 1. Zero-byte-cost: `if <atom> then`, `elseif <atom> then`, `while <atom> do`
        if i + 2 < n {
            let is_atom = matches!(
                &tokens[i + 1].tok,
                Tok::Name(n) if n != "continue"
            ) || matches!(
                tokens[i + 1].tok,
                Tok::Kw("true" | "false" | "nil") | Tok::Num(_)
            );
            let zero_cost = is_atom
                && ((matches!(tokens[i].tok, Tok::Kw("if" | "elseif"))
                    && matches!(tokens[i + 2].tok, Tok::Kw("then")))
                    || (matches!(tokens[i].tok, Tok::Kw("while"))
                        && matches!(tokens[i + 2].tok, Tok::Kw("do"))));
            if zero_cost {
                wrap_token[i + 1] = true;
                continue;
            }
        }
        // 2. Selective (~30%) `then(fn)(args)`, `else(t)[k]=v`, `do(obj):m()`, `return(fn)(args)`
        // (skip i==0 to preserve top-level `return setmetatable({` envelope contract).
        if i > 0
            && i + 2 < n
            && matches!(tokens[i].tok, Tok::Kw("then" | "else" | "do" | "return"))
            && matches!(&tokens[i + 1].tok, Tok::Name(n) if n != "continue")
            && matches!(tokens[i + 2].tok, Tok::Sym("(" | ":" | "." | "["))
        {
            if rng.next() % 10 < 3 {
                wrap_token[i + 1] = true;
            }
        }
    }

    let mut out = String::with_capacity(src.len() + 256);
    let mut prev_byte: Option<u8> = None;
    let mut prev_tok: Option<&Tok> = None;
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';

    for (i, (token, span)) in tokens.iter().zip(&spans).enumerate() {
        if matches!(token.tok, Tok::Eof) {
            break;
        }
        let text = &src[span.clone()];
        let first = if wrap_token[i] { b'(' } else { text.as_bytes()[0] };
        let last = if wrap_token[i] { b')' } else { *text.as_bytes().last().unwrap() };
        if let (Some(a), Some(pt)) = (prev_byte, prev_tok) {
            let b = first;
            let merge = word(a) && word(b)
                || matches!(pt, Tok::Num(_)) && b == b'.'
                || a == b'.' && (b.is_ascii_digit() || b == b'.')
                || a == b'[' && matches!(b, b'[' | b'=')
                || matches!((a, b), (b'-', b'-') | (b'-', b'>') | (b'/', b'/') | (b':', b':'))
                || b == b'='
                    && matches!(
                        a,
                        b'=' | b'~' | b'<' | b'>' | b'+' | b'-' | b'*' | b'/' | b'%' | b'^' | b'.'
                    );
            if merge {
                out.push(' ');
            }
        }
        if wrap_token[i] {
            out.push('(');
            out.push_str(text);
            out.push(')');
        } else {
            out.push_str(text);
        }
        prev_byte = Some(last);
        prev_tok = Some(&token.tok);
    }
    out
}

fn is_standalone_decimal(bytes: &[u8], start: usize, end: usize) -> bool {
    let identish = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'.';
    let before_ok = start == 0 || !identish(bytes[start - 1]);
    let after_ok = end == bytes.len() || !identish(bytes[end]);
    // An exponent sign can otherwise make the suffix of a float look like
    // a separate integer, as in 1e-12 or 1.E+12.
    let signed_exponent = start >= 3
        && matches!(bytes[start - 1], b'+' | b'-')
        && matches!(bytes[start - 2], b'e' | b'E' | b'p' | b'P')
        && (bytes[start - 3].is_ascii_hexdigit()
            || matches!(bytes[start - 3], b'.' | b'_'));
    before_ok && after_ok && !signed_exponent
}

/// Insert 0-2 Luau digit separators (`_`) into a hex/binary digit string at
/// random valid positions (after the prefix, between digits, or trailing;
/// consecutive allowed). ~2/3 of literals get at least one. Standard Lua rejects
/// every `_`-bearing numeric literal, so this breaks non-Luau tooling.
fn with_underscores(digits: &str, rng: &mut Rng) -> String {
    let k = match rng.next() % 3 {
        0 => 0,
        1 => 1,
        _ => 2,
    };
    if k == 0 {
        return digits.to_string();
    }
    let mut chars: Vec<char> = digits.chars().collect();
    for _ in 0..k {
        let pos = (rng.next() as usize) % (chars.len() + 1);
        chars.insert(pos, '_');
    }
    chars.into_iter().collect()
}

/// Expand standalone non-negative integer literals into equivalent arithmetic
/// expressions (`N` -> `(A+B)` / `(A-B)` / `(A+B-C)`), to bloat the chunk and
/// bury every constant the way the samples' dense arithmetic does. Strongly
/// behavior-neutral: it uses ONLY `+`/`-` on integers `< 2^52`, so every double
/// intermediate stays `< 2^53` and is therefore exact, and each expression
/// evaluates to exactly the original integer. Strings and level>=1 long brackets
/// (the payload) are copied verbatim, and a digit that is part of an identifier,
/// a float or an existing hex/binary literal is left alone. Run before integer
/// styling so the decimals it introduces can also be re-encoded.
pub(crate) fn bloat_consts(src: &str, seed: u64) -> String {
    let b = src.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len() * 2);
    let mut rng = Rng::new(seed ^ 0x4bf0_12ac_77de_9015);
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'[' {
            if let Some(len) = long_bracket_len(b, i) {
                out.extend_from_slice(&b[i..i + len]);
                i += len;
                continue;
            }
        }
        if c == b'"' || c == b'\'' {
            let q = c;
            out.push(q);
            i += 1;
            while i < b.len() {
                if b[i] == b'\\' && i + 1 < b.len() {
                    out.push(b[i]);
                    out.push(b[i + 1]);
                    i += 2;
                    continue;
                }
                let d = b[i];
                out.push(d);
                i += 1;
                if d == q {
                    break;
                }
            }
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            if is_standalone_decimal(b, start, i) {
                if let Ok(n) = src[start..i].parse::<i64>() {
                    if (0..(1i64 << 52)).contains(&n) && rng.next() % 4 != 0 {
                        out.extend_from_slice(bloat_expr(n, 1, &mut rng).as_bytes());
                        continue;
                    }
                }
            }
            out.extend_from_slice(&b[start..i]);
            continue;
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8(out).expect("source is ASCII")
}

/// Split `n` (in `[0, 2^52)`) into a `+`/`-` expression equal to it, recursing
/// up to `depth` levels so each constant becomes a small arithmetic tree. Only
/// addition/subtraction of integers `< 2^53` is used, so no step loses
/// precision and the whole tree evaluates to exactly `n`.
fn bloat_expr(n: i64, depth: u32, rng: &mut Rng) -> String {
    // Leaf at depth 0, or stop early ~1/3 of the time below the top level so the
    // trees are irregular rather than uniform.
    if depth == 0 || (depth < 2 && rng.next() % 3 == 0) {
        return n.to_string();
    }
    let split = if n == 0 { 0 } else { (rng.next() % (n as u64 + 1)) as i64 };
    let k = (rng.next() % 4096 + 1) as i64;
    match rng.next() % 3 {
        0 => format!(
            "({}+{})",
            bloat_expr(split, depth - 1, rng),
            bloat_expr(n - split, depth - 1, rng)
        ),
        1 => format!(
            "({}-{})",
            bloat_expr(n + k, depth - 1, rng),
            bloat_expr(k, depth - 1, rng)
        ),
        _ => format!(
            "({}+{}-{})",
            bloat_expr(split, depth - 1, rng),
            bloat_expr((n - split) + k, depth - 1, rng),
            bloat_expr(k, depth - 1, rng)
        ),
    }
}

/// Spell standalone decimal integers in hexadecimal or binary. Core2 also
/// emits some as parenthesized products of exact integers.
pub(crate) fn style_integer_literals(src: &str, seed: u64, core2_style: bool) -> String {
    let b = src.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut rng = Rng::new(seed ^ 0x44f1_9a37_c2e8_5b06);
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        // Long-bracket string (the payload): copy verbatim so its digits are not
        // rewritten to hex/binary.
        if c == b'[' {
            if let Some(len) = long_bracket_len(b, i) {
                out.extend_from_slice(&b[i..i + len]);
                i += len;
                continue;
            }
        }
        if c == b'"' || c == b'\'' {
            let q = c;
            out.push(q);
            i += 1;
            while i < b.len() {
                if b[i] == b'\\' && i + 1 < b.len() {
                    out.push(b[i]);
                    out.push(b[i + 1]);
                    i += 2;
                    continue;
                }
                let d = b[i];
                out.push(d);
                i += 1;
                if d == q {
                    break;
                }
            }
            continue;
        }
        if b[i..].starts_with(b"--") {
            let start = i;
            i += 2;
            if let Some(len) = long_bracket_len(b, i) {
                i += len;
            } else {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            out.extend_from_slice(&b[start..i]);
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            if is_standalone_decimal(b, start, i) {
                if let Ok(v) = src[start..i].parse::<u64>() {
                    if core2_style && v >= 1 << 53 {
                        out.extend_from_slice(&b[start..i]);
                        continue;
                    }
                    // Keep both factors and their product exactly representable.
                    // Use a nontrivial factor only when it divides the literal.
                    let factor = (core2_style && rng.next() % 8 == 0).then(|| {
                        let candidate = [2, 3, 5][(rng.next() % 3) as usize];
                        if v % candidate == 0 { candidate } else { 1 }
                    });
                    let v = v / factor.unwrap_or(1);
                    let binary_rate = if core2_style { 3 } else { 2 };
                    let binary = v < 256 && rng.next() % binary_rate == 0;
                    let uppercase = if core2_style { rng.next() % 4 != 0 } else { rng.next() % 2 != 0 };
                    let (prefix, mut digits) = match (binary, uppercase) {
                        (true, false) => (b"0b", format!("{v:b}")),
                        (true, true) => (b"0B", format!("{v:b}")),
                        (false, false) => (b"0x", format!("{v:x}")),
                        (false, true) => (b"0X", format!("{v:x}")),
                    };
                    if core2_style && !binary {
                        digits = digits
                            .chars()
                            .map(|digit| {
                                if digit.is_ascii_lowercase() && rng.next() % 3 == 0 {
                                    digit.to_ascii_uppercase()
                                } else {
                                    digit
                                }
                            })
                            .collect();
                        if rng.next() % 12 == 0 {
                            digits.insert(0, '0');
                        }
                    }
                    if !core2_style || rng.next() % 4 == 0 {
                        digits = with_underscores(&digits, &mut rng);
                    }
                    if factor.is_some() {
                        out.push(b'(');
                    }
                    out.extend_from_slice(prefix);
                    out.extend_from_slice(digits.as_bytes());
                    if let Some(factor) = factor {
                        let suffix = if rng.next() % 2 == 0 {
                            format!("*0X__{factor:X})")
                        } else {
                            format!("*0B{factor:b}__)")
                        };
                        out.extend_from_slice(suffix.as_bytes());
                    }
                    continue;
                }
            }
            out.extend_from_slice(&b[start..i]);
            continue;
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8(out).expect("emitted source is ASCII")
}

/// A per-build 64-symbol alphabet for the payload text encoding. Seeded, so it
/// differs every build, and drawn from a far wider printable pool than base64's
/// fixed `[A-Za-z0-9+/]` -- so the emitted payload neither decodes with a
/// standard base64 tool nor matches the base64 charset signature that
/// deobfuscators key on. Excludes `"` and `\` (double-quoted-string literal
/// hazards) and whitespace. The chosen 64 symbols and their order are the decode key,
/// embedded once as the alphabet string; neither is a fixed constant.
pub(crate) fn payload_alphabet(seed: u64) -> [u8; 64] {
    // Printable ASCII 0x23..=0x7e (space 0x20 and `"` 0x22 are below 0x23),
    // minus `\` (string-literal hazard) and minus `[`, `]`, `=` -- so the payload
    // text can never contain a long-bracket close `]=+]`, and can be embedded raw
    // in a `[==[ ... ]==]` block. That leaves 88 candidates; a seeded shuffle
    // picks 64.
    let mut pool: Vec<u8> = (0x23u8..=0x7e)
        .filter(|&c| c != b'\\' && c != b'[' && c != b']' && c != b'=')
        .collect();
    Rng::new(seed ^ 0x2f5b_9d14_7ac3_6e82).shuffle(&mut pool);
    let mut a = [0u8; 64];
    a.copy_from_slice(&pool[..64]);
    a
}

/// If `b[i..]` opens a Luau long-bracket string `[=+[ ... ]=+]` (level >= 1, i.e.
/// at least one `=`), return the byte length of the whole block (open delimiter +
/// content + matching close). Only level >= 1 is recognized, so ordinary `[[` /
/// `]]` index nesting and `[expr]` are never matched -- and our generated code
/// never emits `[=+[` except for the payload, so this fires only on the payload.
/// Every text pass (minify/hexify/randomize/inline) calls this and copies the
/// block verbatim, so the opaque payload is never rescanned as code. Returns None
/// if `i` is not such an open (or the block is unterminated, which cannot happen
/// for our emitted payload).
pub(crate) fn long_bracket_len(b: &[u8], i: usize) -> Option<usize> {
    if b.get(i) != Some(&b'[') {
        return None;
    }
    let mut j = i + 1;
    let mut eqs = 0usize;
    while b.get(j) == Some(&b'=') {
        eqs += 1;
        j += 1;
    }
    if eqs == 0 || b.get(j) != Some(&b'[') {
        return None;
    }
    let mut k = j + 1;
    while k < b.len() {
        if b[k] == b']' {
            let mut m = k + 1;
            let mut e = 0usize;
            while e < eqs && b.get(m) == Some(&b'=') {
                e += 1;
                m += 1;
            }
            if e == eqs && b.get(m) == Some(&b']') {
                return Some(m + 1 - i);
            }
        }
        k += 1;
    }
    None
}

/// The payload text decoder, emitted into the chunk, parameterized by the
/// per-build alphabet so no standard base64 table appears. Uses the PRELUDE
/// aliases sbyte/schar/concat; arithmetic stays small and exact. The decoder
/// rejects bytes outside the alphabet and noncanonical trailing bits, and
/// reconstructs bytes purely from the running bit count. Shared by both back
/// ends. `alphabet` must contain no `"`/`\` (guaranteed by `payload_alphabet`).
pub(crate) fn b64dec_block_buf(alphabet: &[u8; 64], style_rng: Option<&mut Rng>) -> String {
    let alpha = if let Some(rng) = style_rng {
        let text = std::str::from_utf8(alphabet).expect("payload alphabet is ASCII");
        styled_lua_string(text, rng)
    } else {
        lua_string(alphabet)
    };
    format!(
        "local B64 = {alpha}
local b64map = {{}}
for i = 1, 64 do b64map[sbyte(B64, i)] = i - 1 end
local function b64dec(s)
  local n = #s
  if n > 89478528 or n % 4 == 1 then return end
  local rem = n % 4
  local out = bcreate((n // 4) * 3 + (rem == 2 and 1 or rem == 3 and 2 or 0))
  local map, sb, wu8 = b64map, sbyte, writeu8
  local full = n - rem
  local o = 0
  for i = 1, full, 4 do
    local a, b, c, d = sb(s, i, i + 3)
    a, b, c, d = map[a], map[b], map[c], map[d]
    if not (a and b and c and d) then return end
    wu8(out, o, a * 4 + b // 16)
    wu8(out, o + 1, (b % 16) * 16 + c // 4)
    wu8(out, o + 2, (c % 4) * 64 + d)
    o = o + 3
  end
  if rem == 2 then
    local a, b = sb(s, full + 1, full + 2)
    a, b = map[a], map[b]
    if not (a and b) or b % 16 ~= 0 then return end
    wu8(out, o, a * 4 + b // 16)
  elseif rem == 3 then
    local a, b, c = sb(s, full + 1, full + 3)
    a, b, c = map[a], map[b], map[c]
    if not (a and b and c) or c % 4 ~= 0 then return end
    wu8(out, o, a * 4 + b // 16)
    wu8(out, o + 1, (b % 16) * 16 + c // 4)
  end
  return btostring(out)
end
"
    )
}

pub(crate) fn b64dec_block(alphabet: &[u8; 64], style_rng: Option<&mut Rng>) -> String {
    let alpha = if let Some(rng) = style_rng {
        let text = std::str::from_utf8(alphabet).expect("payload alphabet is ASCII");
        styled_lua_string(text, rng)
    } else {
        lua_string(alphabet)
    };
    format!(
        "local B64 = {alpha}
local b64map = {{}}
for i = 1, 64 do b64map[sbyte(B64, i)] = i - 1 end
local function b64dec(s)
  if #s > 89478528 or #s % 4 == 1 then return end
  local out = {{}}
  local o = 0
  local acc = 0
  local bits = 0
  for i = 1, #s do
    local v = b64map[sbyte(s, i)]
    if v then
      acc = acc * 64 + v
      bits = bits + 6
      if bits >= 8 then
        bits = bits - 8
        local p = 2 ^ bits
        o = o + 1
        out[o] = schar((acc - acc % p) / p % 256)
        acc = acc % p
      end
    else return end
  end
  if acc > 0 then return end
  return concat(out)
end
"
    )
}

/// Encode a dense binary blob as compact text (~1.33 chars/byte) using a custom
/// per-build `alphabet` (from `payload_alphabet`) instead of the standard base64
/// table. No `=` padding is written: the final 1 or 2 symbols carry exactly the
/// residual bits, which `b64dec_block` drops when fewer than 8 remain. The
/// output contains only alphabet symbols, so it needs no string escaping.
pub(crate) fn encode_b64(data: &[u8], alphabet: &[u8; 64]) -> String {
    let mut s = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        s.push(alphabet[((n >> 18) & 63) as usize] as char);
        s.push(alphabet[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            s.push(alphabet[((n >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            s.push(alphabet[(n & 63) as usize] as char);
        }
    }
    s
}

/// Exclusive upper bound (`2^64`) for exact `u64` hex formatting.
const HEX_INT_MAX_EXCLUSIVE: f64 = 18_446_744_073_709_551_616.0;
/// IEEE-754 `f64` consecutive integer ceiling (`2^53`).
const MAX_CONSECUTIVE_INT: f64 = 9_007_199_254_740_992.0;

pub(crate) fn lua_number(n: f64) -> String {
    if n.is_nan() {
        return "(0/0)".into();
    }
    if n.is_infinite() {
        return if n > 0.0 { "(1/0)".into() } else { "(-1/0)".into() };
    }
    if n == 0.0 {
        return if n.is_sign_negative() { "(-0.0)".into() } else { "0".into() };
    }
    let mag = n.abs();
    let sign = if n.is_sign_negative() { "-" } else { "" };
    if mag.fract() == 0.0 && mag < HEX_INT_MAX_EXCLUSIVE {
        let u = mag as u64;
        if (u as f64) == mag {
            let dec = format!("{sign}{u}");
            let hex = format!("{sign}0x{u:X}");
            let best = if hex.len() < dec.len() { hex } else { dec };
            if mag <= MAX_CONSECUTIVE_INT {
                return best;
            }
            let sci = format!("{n:e}");
            return if sci.len() < best.len() { sci } else { best };
        }
    }
    let dec = format!("{n}");
    let sci = format!("{n:e}");
    let s = if sci.len() < dec.len() { sci } else { dec };
    if s.contains('.') || s.contains('e') || s.contains('E') {
        s
    } else {
        format!("{s}.0")
    }
}


/// Style every quoted runtime literal without touching comments or payload blocks.
/// Decode with the real lexer first: escaping UTF-8 bytes as codepoints corrupts
/// binary data, so only ASCII bytes use Unicode escapes.
pub(crate) fn style_runtime_strings(source: &str, seed: u64) -> String {
    let bytes=source.as_bytes();let mut out=Vec::with_capacity(source.len());
    let mut rng=Rng::new(seed^0x561c_1ca7_a065_3bd9);let mut i=0;
    while i<bytes.len() {
        if bytes[i..].starts_with(b"--") {
            let start=i;i+=2;
            if let Some(len)=long_bracket_len(bytes,i) {i+=len;} else if bytes[i..].starts_with(b"[[") {i+=2;while i+1<bytes.len() && !bytes[i..].starts_with(b"]]") {i+=1;}i=(i+2).min(bytes.len());} else {while i<bytes.len() && bytes[i]!=b'\n' {i+=1;}}
            out.extend_from_slice(&bytes[start..i]);continue;
        }
        if let Some(len)=long_bracket_len(bytes,i) {out.extend_from_slice(&bytes[i..i+len]);i+=len;continue;}
        if matches!(bytes[i],b'\''|b'"') {
            let start=i;let quote=bytes[i];i+=1;
            while i<bytes.len() {if bytes[i]==b'\\' {i+=2;} else {let end=bytes[i]==quote;i+=1;if end {break;}}}
            let tokens=crate::lexer::lex(&source[start..i]).expect("generated literal is valid Luau");
            let crate::token::Tok::Str(value)=&tokens[0].tok else {unreachable!("quoted literal is a byte string")};
            let mut styled=String::from("\"");
            for &byte in value {
                if !byte.is_ascii_whitespace() && rng.next()%5==0 {styled.push_str("\\z ");}
                match rng.next()%3 {
                    0 if byte.is_ascii()=>{let _=write!(styled,"\\u{{{byte:X}}}");},
                    1=>{let _=write!(styled,"\\x{byte:02X}");},
                    _=>{let _=write!(styled,"\\{byte:03}");},
                }
            }
            styled.push('"');out.extend_from_slice(styled.as_bytes());continue;
        }
        out.push(bytes[i]);i+=1;
    }
    String::from_utf8(out).expect("styling preserves source encoding")
}

/// Emit a byte string as a Lua double-quoted literal using `\ddd` escapes for
/// anything not a printable ASCII (keeps arbitrary bytes intact and safe).
pub(crate) fn lua_string(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() + 2);
    s.push('"');
    for &b in bytes {
        write_lua_byte(&mut s, b);
    }
    s.push('"');
    s
}

fn write_lua_byte(s: &mut String, b: u8) {
    match b {
        b'"' => s.push_str("\\\""),
        b'\\' => s.push_str("\\\\"),
        0x20..=0x7e => s.push(b as char),
        _ => {
            let _ = write!(s, "\\{b:03}");
        }
    }
}

/// Spell a generated UTF-8 string with seeded escapes that decode to the
/// original bytes. Whitespace elision only precedes non-whitespace characters.
pub(crate) fn styled_lua_string(value: &str, rng: &mut Rng) -> String {
    let mut s = String::from("\"");
    for ch in value.chars() {
        if !ch.is_whitespace() && rng.next() % 5 == 0 {
            s.push_str(r"\z");
            if rng.next() % 2 == 0 {
                s.push(' ');
            }
        }
        if !ch.is_ascii() || rng.next() % 4 == 0 {
            let _ = write!(s, "\\u{{{:X}}}", ch as u32);
        } else {
            write_lua_byte(&mut s, ch as u8);
        }
    }
    s.push('"');
    s
}

#[cfg(test)]
pub(crate) fn assert_short_parameters(source: &str) {
    for name in crate::parser::binding_spellings(source) {
        assert!((1..=3).contains(&name.len()),"long generated binding {name}");
    }
    let tokens = crate::lexer::lex(source).unwrap();
    for (index, token) in tokens.iter().enumerate() {
        if !token.is_kw("function") {
            continue;
        }
        let mut parameter = index + 1;
        while !tokens[parameter].is_sym("(") {
            parameter += 1;
        }
        parameter += 1;
        while !tokens[parameter].is_sym(")") {
            if let crate::token::Tok::Name(name) = &tokens[parameter].tok {
                assert!((1..=3).contains(&name.len()), "unexpected long parameter {name}");
            }
            parameter += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{lower, parser};

    fn emit_src(src: &str) -> String {
        let ast = parser::parse(src).unwrap();
        let proto = lower::lower(&ast).unwrap();
        emit(&proto, 42, false)
    }

    #[test]
    fn protected_cipher_fixtures() {
        if std::env::var_os("LUAFUR_HELPER_FIXTURES").is_none() {return;}
        let dir=std::path::Path::new("target/helper-fixtures");std::fs::create_dir_all(dir).unwrap();
        let mut code=String::from("local Bxor,Blsh,Brsh,Bband=bit32.bxor,bit32.lshift,bit32.rshift,bit32.band\nlocal bxor,lshift,rshift,band=Bxor,Blsh,Brsh,Bband\nlocal Bsun,Bspk,sbyte,schar,concat,Bty,TySt=string.unpack,string.pack,string.byte,string.char,table.concat,type,'string'\nlocal bfs,Bcr,Bru32,Bwu32,Bru8,Bwu8,Bts,Bln,Bfl=buffer.fromstring,buffer.create,buffer.readu32,buffer.writeu32,buffer.readu8,buffer.writeu8,buffer.tostring,buffer.len,buffer.fill\nlocal Fmt2,Fmt4='<I4I4','<I4I4I4I4'\n");
        code.push_str(&direct_xtea_helpers(42));
        code.push_str(&seeded_xtea_helpers(42));
        let mut rng=Rng::new(314159);
        for i in 0..160 {
            let key=if i==0 {[0;4]} else {std::array::from_fn(|_|rng.next() as u32)};
            let (a,b)=match i%4 {0=>(0,0),1=>(u32::MAX,u32::MAX),2=>(0,u32::MAX),_=>(rng.next() as u32,rng.next() as u32)};
            let (x,y)=xtea_encrypt(a,b,&key);
            let k=key.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
            let _=writeln!(code,"do local a,b=xbd({a},{b},{k});assert(a=={x} and b=={y}) end");
        }
        for n in 0..40 {
            let key=std::array::from_fn(|_|rng.next() as u32);let nonce=rng.next() as u32;
            let input:Vec<u8>=(0..n).map(|_|rng.next() as u8).collect();
            let expected=xtea_ctr(&input,&key,nonce);
            let k=key.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
            let _=writeln!(code,"assert(dxd({},{nonce},{k})=={})",lua_string(&input),lua_string(&expected));
            let _=writeln!(code,"assert(dx({},{nonce},xk(Bspk(Fmt4,{k})))=={})",lua_string(&input),lua_string(&expected));
        }
        code.push_str("print('HELPER_CIPHERS_OK')\n");
        std::fs::write(dir.join("ciphers.luau"),code).unwrap();
    }

    #[test]
    fn emitted_chunk_parses_as_luau() {
        crate::numeric::check_vectors();
        let alphabet = payload_alphabet(42);
        for len in [0, 1, 1023, 1024, 1025, 4097,16383,16384,16385,65537] {
            let encoded: String = (0..len)
                .map(|index| alphabet[(index * 17 + index / 1024 * 7) % 64] as char)
                .collect();
            let envelope = weave_payload(&encoded, &alphabet, 42);
            let recovered: String = envelope.spans.iter()
                .map(|&(start, end)| &envelope.text[start..end])
                .collect();
            assert_eq!(recovered, encoded);
            assert!(envelope.text.len() > encoded.len());
            assert!(!envelope.text.contains(['[', ']', '=']));
        }
        assert_eq!(xtea_helpers(), XTEA_HELPERS);
        // The optimized Luau schedule must match the independent unscheduled
        // Rust block cipher, including key/sum overflow and boundary words.
        for seed in 0..40 {
            let mut rng = Rng::new(seed);
            let key = std::array::from_fn(|_| rng.next() as u32);
            let words = xtea_round_keys(&key);
            for (mut a, mut b) in [(0u32,0u32),(u32::MAX,u32::MAX),(0,u32::MAX),(rng.next() as u32,rng.next() as u32)] {
                let expected = xtea_encrypt(a,b,&key);
                for pair in words.chunks_exact(2) {
                    a = a.wrapping_add(((b << 4) ^ (b >> 5)).wrapping_add(b) ^ pair[0]);
                    b = b.wrapping_add(((a << 4) ^ (a >> 5)).wrapping_add(a) ^ pair[1]);
                }
                assert_eq!((a,b),expected);
            }
        }
        static TEXT: crate::native::Sealed<{ "a\0ðŸ™‚\n".len() }> =
            crate::native::Sealed::new("a\0ðŸ™‚\n", 0);
        static EMPTY: crate::native::Sealed<0> = crate::native::Sealed::new("", u64::MAX);
        assert_eq!(TEXT.reveal(), "a\0ðŸ™‚\n");
        assert_eq!(EMPTY.reveal(), "");
        static COMPOSITE: crate::native::Sealed<6> =
            crate::native::Sealed::new("abcdef", 0);
        static SINGLE: crate::native::Sealed<1> =
            crate::native::Sealed::new("x", u64::MAX);
        assert_eq!(COMPOSITE.reveal(), "abcdef");
        assert_eq!(SINGLE.reveal(), "x");
        assert_eq!(crate::native::sealed!("macro\0ðŸ™‚"), "macro\0ðŸ™‚");
        for value in (0..256).chain([u64::MAX, u64::MAX - 1, 1 << 63]) {
            assert!(!crate::native::bait_gate(value));
        }
        let mut calls = 0;
        let result = crate::native::invoke(
            |count: &mut usize| {
                *count += 1;
                *count
            },
            &mut calls,
        );
        assert_eq!((result, calls), (1, 1));
        // Self-check: the generated VM must be syntactically valid Luau. We
        // can't run it in-cloud, but re-parsing it with our own parser catches
        // syntax regressions early.
        for src in [
            "print(1 + 2)",
            "local function f(a,b) return a+b end print(f(3,4))",
            "local t={1,2,3} for i,v in ipairs(t) do print(i,v) end",
            "local function c() local n=0 return function() n+=1 return n end end local g=c() print(g(),g())",
            "local o={} function o:m(x) self.x=x end o:m(5) print(o.x)",
            "for i=1,10,2 do print(i) end",
            "local a,b=1,2 a,b=b,a print(a,b)",
            "print(`x={1+1}`)",
            "local function v(...) return select('#',...) end print(v(1,2,3))",
            "print(LF_ENCSTR(\"x\"), LF_ENCNUM(42), LF_ENCNUM(-1))",
            "LF_CRASH()",
            "local f=LF_JIT(function() return 1 end) print(f())",
        ] {
            let emitted = emit_src(src);
            assert!(emitted.starts_with("return setmetatable({"));
            let payloads=crate::lexer::lex(&emitted).unwrap().into_iter().filter_map(|t|match t.tok {crate::token::Tok::LongStr(s)=>Some(s),_=>None}).collect::<Vec<_>>();
            assert_eq!(payloads.len(),1);
            assert!(!payloads[0].is_empty());
            assert!(!payloads[0].starts_with(b"LNX{"));
            parser::parse(&emitted)
                .unwrap_or_else(|e| panic!("emitted Luau did not parse: {e}\n--- src: {src}"));
        }
    }

    #[test]
    fn minified_chunk_still_parses_and_keeps_strings() {
        // Minifying must preserve string-literal contents (ciphertext spaces)
        // and still yield valid, re-parseable Luau.
        let src = "print('a b  c') local x = 1 + 2 print(x)";
        let emitted = emit_src(src);
        let mini = minify(&emitted);
        assert!(!mini.contains('\n'), "minified output must be one line");
        parser::parse(&mini).unwrap_or_else(|e| panic!("minified Luau did not parse: {e}"));
        // A literal multi-space string survives minification verbatim.
        assert!(minify("x = \"a   b\"\ny = 1").contains("\"a   b\""));
        assert_eq!(minify("ca * ca < 0"),"ca*ca<0");
        assert_eq!(minify("(jG - jG % zo) / zo % q"),"(jG-jG%zo)/zo%q");
        for text in [
            "local a = x - - y; return a // 2 .. ' ok'",
            "return t[ [=[ key  \\z stays ]=] ]",
            "local a=1 --[==[ long\ncomment ]==]\nlocal b=2;return a+b",
            "x=0X1__;y=0B10;return x .. y, 'a\\z  b', `a {x + y}`",
        ] {
            let kinds=|s:&str|crate::lexer::lex(s).unwrap().into_iter().map(|t|t.tok).collect::<Vec<_>>();
            assert_eq!(kinds(text),kinds(&minify(text)),"minifier changed token values: {text}");
        }
        let guarded = r#"x1=1e-12;x2=1.E+12;x3=0B10;x4=0X0_f;x5="3 4\z 56";x6=[=[raw 81]=]"#;
        assert_eq!(bloat_consts(guarded, 42), guarded);
        assert_eq!(style_integer_literals(guarded, 42, true), guarded);
        let original = "Hello, World ðŸ™‚ \"\\\n";
        let styled = styled_lua_string(original, &mut Rng::new(42));
        let decoded = crate::lexer::lex(&styled).unwrap();
        assert_eq!(decoded[0].tok, crate::token::Tok::Str(original.as_bytes().to_vec()));
        // Styling must preserve every token value, including arbitrary binary
        // strings, keys and escaped whitespace; comments/payload stay intact.
        let bytes:Vec<u8>=(0..=255).collect();
        let binary=lua_string(&bytes);
        let fixture=format!("-- keep \"comment\"\n--[[keep\n'block'\n]]\nlocal x=\"visible diagnostic\";local y={binary};local z=\"a\\z \\n b\";local p=[==[payload 'stays' \"raw\"]==]");
        for seed in 2..=40 {
            let styled=style_runtime_strings(&fixture,seed);
            assert!(!styled.contains("visible diagnostic"));
            assert!(styled.contains("--[[keep\n'block'\n]]"));
            assert!(styled.contains("[==[payload 'stays' \"raw\"]==]"));
            let before=crate::lexer::lex(&fixture).unwrap().into_iter().map(|t|t.tok).collect::<Vec<_>>();
            let after=crate::lexer::lex(&styled).unwrap().into_iter().map(|t|t.tok).collect::<Vec<_>>();
            assert_eq!(before,after);
        }
    }

    #[test]
    fn internal_names_are_randomized() {
        let ast = parser::parse("print(1)").unwrap();
        let proto = lower::lower(&ast).unwrap();
        let out = emit(&proto, 42, false);
        assert_short_parameters(&out);
        let source = "local capture=5 local function outer(a) local before=a local function inner(b) return a+b+capture end do local a=a+3 before=before+a end local function dup(c,c) return c end return inner(before)+dup(1,9) end print(outer(2),capture)";
        let renamed = randomize_identifiers_with(source, 19, &[], &["capture", "outer", "inner", "dup", "before"]);
        let original = lower::lower(&parser::parse(source).unwrap()).unwrap();
        let rewritten = lower::lower(&parser::parse(&renamed).unwrap()).unwrap();
        assert_eq!(crate::vm_ref::run(&original).unwrap(), crate::vm_ref::run(&rewritten).unwrap());
        assert_short_parameters(&renamed);
        // Distinct lexical declarations need independent names, while their
        // references still resolve through initializer/loop/capture scopes.
        for source in [
            "local x=10 do local x=x+1 local function f() return x end print(f()) end print(x)",
            "local x,y=8,9 local x,y=y,x local x,x=x,y print(x,y)",
            "local i=3 for i=i,i+1 do print(i) end print(i)",
            "local i,v=7,8 for i,v in ipairs({2,3}) do print(i,v) end print(i,v)",
            "local n=2 repeat local n=n+1 print(n) until n==3 print(n)",
            "local f=3 do local f=function()return f end print(f()) end local function f(n)if n<2 then return n end return f(n-1)+f(n-2) end print(f(6))",
            "local x=8 local f if true then local x=3 f=function()return x end elseif x==8 then local x=4 print(x) else local x=5 print(x) end print(f(),x)",
            "local t={x=7} local x='x' print(t.x,t[x]) function t:m(v) local self=self return self.x+v end print(t:m(4))",
            "local function f(a,a) do local a=a+1 print(a) end return a end print(f(1,9))",
            "local f,f=function()return f end,5 print(f)",
        ] {
            let before=crate::vm_ref::run(&lower::lower(&parser::parse(source).unwrap()).unwrap()).unwrap();
            for seed in [1,7,42] {
                let after=parser::rename_generated_locals(source,seed,&[]).unwrap();
                let result=crate::vm_ref::run(&lower::lower(&parser::parse(&after).unwrap()).unwrap()).unwrap();
                assert_eq!(before,result,"binding semantics changed: {source} -> {after}");
                assert_eq!(after,parser::rename_generated_locals(source,seed,&[]).unwrap());
            }
        }
        let scratch="-- keep Xnz\nlocal outer=7\ndo local Xnz=outer;for Xni=1,2 do Xnz=Xnz+Xni end end\ndo local Xnz=outer;for Xni=1,2 do Xnz=Xnz+Xni end end\nlocal payload=[==[Xnz 'stays' \\z raw]==];local text=\"Xnz\\z raw\"";
        let after=parser::rename_generated_locals(scratch,42,&[]).unwrap();
        let (tokens,_)=crate::lexer::lex_spanned(&after).unwrap();
        let locals:Vec<_>=tokens.windows(2).filter(|w|w[0].is_kw("local")).map(|w|match &w[1].tok {crate::token::Tok::Name(n)=>n.clone(),_=>panic!("local name")}).collect();
        assert_eq!(locals.len(),locals.iter().collect::<HashSet<_>>().len());
        assert!(after.contains("-- keep Xnz\n"));
        assert!(after.contains("[==[Xnz 'stays' \\z raw]==]"));
        assert!(after.contains("\"Xnz\\z raw\""));
        assert_ne!(after,parser::rename_generated_locals(scratch,7,&[]).unwrap());
        let source="local a=1;local b='local const';local c=(1+2*3);local d='a'..'b';local e,f=1,'x';local n=0;n+=1;local captured=2;local function mutate()captured=3 end;local fn=4;function fn()end;do local captured=9;print(captured) end;local cleared='secret';cleared=nil;local t={};t.x=3;local mixed,other=1,print;-- local keep\nlocal payload=[==[local unchanged 'raw']==]";
        let expected="const a=1;const b='local const';const c=(1+2*3);const d='a'..'b';const e,f=1,'x';local n=0;n+=1;local captured=2;local function mutate()captured=3 end;local fn=4;function fn()end;do const captured=9;print(captured) end;local cleared='secret';cleared=nil;local t={};t.x=3;local mixed,other=1,print;-- local keep\nconst payload=[==[local unchanged 'raw']==]";
        assert_eq!(parser::const_scalar_declarations(source).unwrap(),expected);
        if std::env::var_os("LUINFUSCATOR_CONST_FIXTURES").is_some() {
            let tail="\nmutate();print(a,b,c,d,e,f,n,captured,type(fn),cleared,t.x,mixed,type(other),payload)\n";
            std::fs::create_dir_all("target/security-fixtures").unwrap();
            std::fs::write("target/security-fixtures/const-native.luau",format!("require=nil\n{source}{tail}")).unwrap();
            std::fs::write("target/security-fixtures/const-selected.luau",format!("require=nil\n{expected}{tail}")).unwrap();
        }
        let letters = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_";
        let mut occupied = HashSet::new();
        for &first in letters {
            occupied.insert((first as char).to_string());
            for &second in letters {
                occupied.insert(format!("{}{}", first as char, second as char));
            }
        }
        let fallback = NamePool::new().next(&mut Rng::new(1), &mut occupied);
        assert_eq!(fallback.len(), 3);
        // The readable VM identifiers must not survive as whole tokens.
        for needle in ["local RUN", "local ENV", "local PROTOS", "PROTOS[", "function RUN"] {
            assert!(!out.contains(needle), "leaked internal name via {needle:?}");
        }
        parser::parse(&out).unwrap_or_else(|e| panic!("randomized chunk did not parse: {e}"));
    }

    #[test]
    fn opcodes_are_seeded() {
        let ast = parser::parse("print(1)").unwrap();
        let proto = lower::lower(&ast).unwrap();
        assert_ne!(emit(&proto, 1, false), emit(&proto, 2, false));
        assert_eq!(emit(&proto, 7, false), emit(&proto, 7, false));
    }

    #[test]
    fn no_source_strings_in_clear() {
        crate::package::test_fixtures();
        crate::codec::fixtures(&crate::crypto::BuildKeys::deterministic_test(42));
        let first=crate::crypto::BuildKeys::deterministic_test(42);
        let second=crate::crypto::BuildKeys::deterministic_test(42);
        assert_eq!(first.outer,second.outer);
        assert_eq!(first.constants,second.constants);
        assert_ne!(first.outer,first.constants,"HKDF key domains overlap");
        assert_eq!(first.instruction_stream_seed(),second.instruction_stream_seed());
        assert_ne!(first.instruction_stream_seed(),first.bootstrap_keys().instruction_stream_seed());
        let mut stream_starts=HashSet::new();
        for pi in 0..65535 {
            let start=instruction_stream_start(first.instruction_stream_seed(),pi);
            assert_ne!(start,0,"zero instruction mask state");
            assert!(stream_starts.insert(start),"prototype instruction stream reused");
        }
        let mut builds=HashSet::new();
        for _ in 0..32 {
            let keys=crate::crypto::BuildKeys::generate().unwrap();
            assert!(builds.insert(keys.build_id));
            assert_ne!(keys.outer,first.outer,"production fell back to test keys");
            assert_ne!(keys.outer,keys.constants);
        }
        let ast = parser::parse("print('secret phrase')").unwrap();
        let proto = lower::lower(&ast).unwrap();
        let emitted = emit(&proto, 42, false);
        assert!(!emitted.contains("secret phrase"));
        // Identical constants in different prototypes must not reuse the CTR
        // nonce or ciphertext, even though they share the same constant key.
        let mut p=Proto::new();
        p.consts.push(Const::Str(b"sameDATA".to_vec()));
        p.num_regs=1;p.code=vec![Insn::LoadK{dst:0,k:0},Insn::Return{start:0,count:0}];
        let flat:Vec<_>=(0..3).map(|_|FlatProto{proto:&p,children:Vec::new()}).collect();
        let material=crate::crypto::BuildKeys::deterministic_test(42);
        assert_ne!(material.constant_key(0,0),material.constant_key(0,1));
        assert_ne!(material.constant_key(0,0),material.constant_key(1,0));
        assert_ne!(material.outer,material.bootstrap_keys().outer);
        let blob=serialize_program(&flat,&vec![0;op::COUNT],&HashMap::new(),&[],&HashSet::new(),&MaskScheme::Chain{seed:7},&material);
        let mut at=4;
        let mut nonces=HashSet::new();
        let mut ciphertexts=HashSet::new();
        let mut code_streams=HashSet::new();
        for _ in 0..3 {
            at+=8; // fixed header, zero upvalues and zero children
            assert_eq!(&blob[at..at+2],&1u16.to_le_bytes());at+=2;
            assert_eq!(blob[at],3);at+=1;
            let nonce=u32::from_le_bytes(blob[at..at+4].try_into().unwrap());at+=4;
            assert!(nonces.insert(nonce),"constant nonce reused across prototypes");
            let len=u32::from_le_bytes(blob[at..at+4].try_into().unwrap()) as usize;at+=4+16;
            let bytes=blob[at..at+len].to_vec();at+=len;
            assert_ne!(bytes,b"sameDATA");
            assert!(ciphertexts.insert(bytes),"identical constants share ciphertext");
            assert_eq!(&blob[at..at+4],&34u32.to_le_bytes());at+=4;
            assert!(code_streams.insert(blob[at..at+34].to_vec()),"identical prototype code reuses masked bytes");
            at+=34;
        }
        // `print` appears only as an env-proxy key/identifier, which is expected.
    }

    #[test]
    fn lua_number_compact_hex_and_scientific() {
        assert_eq!(lua_number(0.0), "0");
        assert_eq!(lua_number(-0.0), "(-0.0)");
        assert_eq!(lua_number(42.0), "42");
        assert_eq!(lua_number(-64.0), "-64");
        assert_eq!(lua_number(999_999.0), "999999");
        assert_eq!(lua_number(1_000_000.0), "1000000");
        assert_eq!(lua_number(4_294_967_295.0), "4294967295");
        assert_eq!(lua_number(4_294_967_296.0), "4294967296");
        assert_eq!(lua_number(1_000_000_000_000.0), "0xE8D4A51000");
        assert_eq!(lua_number(4_503_599_627_370_495.0), "0xFFFFFFFFFFFFF");
        assert_eq!(lua_number(-4_503_599_627_370_495.0), "-0xFFFFFFFFFFFFF");
        assert_eq!(lua_number(9_007_199_254_740_991.0), "9007199254740991");
        assert_eq!(lua_number(9_007_199_254_740_992.0), "9007199254740992");
        assert_eq!(lua_number(1e18), "1e18");
        assert_eq!(lua_number((1u64 << 60) as f64), "0x1000000000000000");
        assert_eq!(lua_number(1e200), "1e200");
        assert_eq!(lua_number(-1e200), "-1e200");
        assert_eq!(lua_number(1e-200), "1e-200");
        assert_eq!(lua_number(-1e-200), "-1e-200");
        assert_eq!(lua_number(0.25), "0.25");
        assert_eq!(lua_number(-0.015625), "-0.015625");
        assert_eq!(lua_number(f64::NAN), "(0/0)");
        assert_eq!(lua_number(f64::INFINITY), "(1/0)");
        assert_eq!(lua_number(f64::NEG_INFINITY), "(-1/0)");

        // Bit-exact round-trip through our own lexer/parser for every finite case.
        let samples = [
            0.0,
            1.0,
            65535.0,
            999_999.0,
            1_000_000.0,
            1_048_576.0,
            2_654_435_769.0,
            4_294_967_295.0,
            4_294_967_296.0,
            4_503_599_627_370_495.0,
            9_007_199_254_740_991.0,
            9_007_199_254_740_992.0,
            1e18,
            (1u64 << 60) as f64,
            1e200,
            1e-200,
            0.25,
            1.5e-5,
            f64::MAX,
            f64::MIN_POSITIVE,
            f64::from_bits(1),
        ];
        for n in samples {
            let text = lua_number(n);
            assert!(text.len() <= 24, "number {n} expanded too long: {text}");
            let parsed = parser::parse_number(&text)
                .unwrap_or_else(|e| panic!("failed to reparse {text}: {e}"));
            assert_eq!(parsed.to_bits(), n.to_bits(), "round-trip mismatch for {n} ({text})");
            // Ensure minifier preserves token separation before keywords and `..`.
            let src = format!("if x<{text} and y>{text} then return {text}..'' end");
            let mini = minify(&src);
            parser::parse(&mini).unwrap_or_else(|e| panic!("minified failed for {text}: {e}\n{mini}"));
        }
    }
}

#[cfg(test)]
mod inner_import_tests {
    use super::*;
    #[test]
    fn slotted_bootstrap_named_imports_require_the_source_inner_domain() {
        let mut p=crate::ir::Proto::new();p.num_regs=1;p.code.push(Insn::Return{start:0,count:0});
        let flat=vec![FlatProto{proto:&p,children:vec![]}];
        let opnum=(0..op::COUNT as i64).collect::<Vec<_>>();
        let names=vec!["IMPORT_PRIVATE_NAME_201_A".to_string(),"IMPORT_PRIVATE_NAME_201_B".to_string()];
        let gid=names.iter().enumerate().map(|(i,n)|(n.clone(),i+1)).collect();
        let keys=crate::crypto::BuildKeys::deterministic_test(42);
        let blob=serialize_program_slotted(&flat,&opnum,&gid,&names,&HashSet::new(),&MaskScheme::Positional{m:[1,3,5]},&keys,true,&HashMap::new());
        for (i,n) in names.iter().enumerate() {
            assert!(!blob.windows(n.len()).any(|w|w==n.as_bytes()));
            let id=i as u32+1;let key=keys.bootstrap_import_key(id);
            let cipher=xtea_ctr(n.as_bytes(),&key,id);
            assert!(blob.windows(cipher.len()).any(|w|w==cipher));
            assert_eq!(xtea_ctr(&cipher,&key,id),n.as_bytes());
            assert_ne!(xtea_ctr(&cipher,&keys.vm1_cipher_key(),id),n.as_bytes());
            assert_ne!(xtea_ctr(&cipher,&keys.bootstrap_import_key(id+1),id),n.as_bytes());
        }
    }
}
