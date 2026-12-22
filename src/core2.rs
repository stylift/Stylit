//! Single-root, single-boot Format-10 execution pipeline.
//!
//! VM1 executes the supplied checks and their explicit success markers, then
//! returns four numeric key words. Its helpers/imports share the outer root.
//! BOOT uses those words directly to open VM3; VM2 supplies no extra unlock key.
//! VM3 calls the private VM2 constant service with a single-use context permit
//! and the numeric words. String results are hex and are decoded by VM3.
//! Per-value ciphers, masked block caches and polymorphic dispatch are retained.
//! Entry environments are guarded; captured native dependencies preserve speed.

use crate::codec::IsaTable;
use crate::emit::{self, op};
use crate::ir::{Const, Proto};
use std::collections::{HashMap, HashSet};
use std::fmt::Write;

#[cfg(test)]
pub fn emit(root: &Proto, seed: u64, roblox: bool) -> String {
    emit_with_keys(root, seed, roblox, &crate::crypto::BuildKeys::deterministic_test(seed))
}

#[cfg(test)]
pub fn emit_with_keys(
    root: &Proto,
    seed: u64,
    roblox: bool,
    keys: &crate::crypto::BuildKeys,
) -> String {
    emit_three_vm(root, seed, roblox, keys, false, crate::config::Preset::Balanced)
        .expect("three-VM test emission succeeds")
}

#[allow(dead_code)]
pub fn emit_with_stage(
    root: &Proto,
    seed: u64,
    roblox: bool,
    keys: &crate::crypto::BuildKeys,
    stage: &str,
) -> String {
    emit_v7_with_stage_art(root, seed, roblox, keys, stage, crate::config::Preset::Hardened, &HashMap::new(), &[])
}

/// VM1 isolated bootstrap interpreter with per-build magic, split outer key,
/// reachable opcode handlers, shuffled blocks and supplied ASCII art.
pub fn emit_bootstrap(
    root: &Proto,
    seed: u64,
    roblox: bool,
    keys: &crate::crypto::BuildKeys,
) -> String {
    emit_bootstrap_art(root, seed, roblox, keys, &[])
}

pub fn emit_bootstrap_art(
    root: &Proto,
    seed: u64,
    roblox: bool,
    keys: &crate::crypto::BuildKeys,
    art: &[u8],
) -> String {
    emit_bootstrap_mode(root,seed,roblox,keys,art,false)
}

pub(crate) fn emit_bootstrap_stage_art(root:&Proto,seed:u64,roblox:bool,keys:&crate::crypto::BuildKeys,art:&[u8])->String {
    emit_bootstrap_mode(root,seed,roblox,keys,art,true)
}

fn emit_bootstrap_mode(root:&Proto,seed:u64,roblox:bool,keys:&crate::crypto::BuildKeys,art:&[u8],defer_guard:bool)->String {
    let mut program = root.clone();
    for _ in 0..2 { crate::protect::fuse_custom_ops(&mut program); }
    crate::protect::split_cold_int_consts(&mut program, seed ^ 0x51a7_3c09_d42e_8f11);
    crate::protect::shuffle_registers(&mut program, seed ^ 0x2c8e_7419_a605_b3d7);
    crate::protect::flatten_cold_protos(&mut program, seed ^ 0x4b12_e6c8_309a_7d51);
    crate::protect::insert_junk_window(&mut program, seed, 2, 5);
    crate::protect::invert_ir_branches(&mut program, seed ^ 0x9f3b_2104_6e7a_5c18);
    crate::protect::shuffle_consts(&mut program, seed ^ 0x7a41_d903_2b8e_6f25);
    crate::reach::prune(&mut program);
    crate::package::preflight(&program).expect("VM1 hardened program fits package bounds");
    emit_bootstrap_inner(&program, seed, roblox, keys, art, defer_guard)
}

#[allow(dead_code)]
pub fn emit_unified(
    root: &Proto,
    seed: u64,
    roblox: bool,
    keys: &crate::crypto::BuildKeys,
    enabled: bool,
) -> Result<String, String> {
    emit_three_vm(root, seed, roblox, keys, enabled, crate::config::Preset::Balanced)
}

#[allow(dead_code)]
pub fn emit_unified_preset(
    root: &Proto,
    seed: u64,
    roblox: bool,
    keys: &crate::crypto::BuildKeys,
    enabled: bool,
    preset: crate::config::Preset,
) -> Result<String, String> {
    emit_three_vm(root, seed, roblox, keys, enabled, preset)
}

/// VM1 -> numeric key -> VM3; VM3 -> VM2(key, context) -> value/hex.
pub fn emit_three_vm(
    root: &Proto,
    seed: u64,
    roblox: bool,
    keys: &crate::crypto::BuildKeys,
    antitamper: bool,
    preset: crate::config::Preset,
) -> Result<String, String> {
    emit_three_vm_art(root, seed, roblox, keys, antitamper, preset, &[])
}

pub fn emit_three_vm_art(
    root: &Proto,
    seed: u64,
    roblox: bool,
    keys: &crate::crypto::BuildKeys,
    antitamper: bool,
    preset: crate::config::Preset,
    art: &[u8],
) -> Result<String, String> {
    Ok(emit_build_art(root,seed,roblox,keys,antitamper,preset,art,&crate::macros::BuildHooks::default())?.0)
}

pub fn emit_build_art(root:&Proto,seed:u64,roblox:bool,keys:&crate::crypto::BuildKeys,antitamper:bool,preset:crate::config::Preset,art:&[u8],hooks:&crate::macros::BuildHooks)->Result<(String,Option<String>),String> {
    emit_build_art_options(root,seed,roblox,keys,antitamper,preset,art,hooks,false)
}
pub fn emit_build_art_options(root:&Proto,seed:u64,roblox:bool,keys:&crate::crypto::BuildKeys,antitamper:bool,preset:crate::config::Preset,art:&[u8],hooks:&crate::macros::BuildHooks,intense:bool)->Result<(String,Option<String>),String> {
    let (body,payload,_)=emit_build_modern_options(root,seed,roblox,keys,antitamper,preset,art,hooks,intense,false)?;
    Ok((body,payload))
}
pub fn emit_build_modern_options(root:&Proto,seed:u64,roblox:bool,keys:&crate::crypto::BuildKeys,antitamper:bool,preset:crate::config::Preset,art:&[u8],hooks:&crate::macros::BuildHooks,intense:bool,modern:bool)->Result<(String,Option<String>,crate::output_syntax::Stats),String> {
    if intense{crate::package::preflight_intense(root)?;}
    let (vm3_slot_map, vm3_slots) = assign_std_slots_for_proto(root,roblox,seed^0x5d1e_a492_b073_c8f1);
    // VM1's first transport decode reveals the artwork prefix on inspection;
    // VM3 retains its independently encrypted private artwork cell as well.
    let stage = crate::antitamper::stage1_v7_hooks(keys, seed, roblox, antitamper, &vm3_slots, art,hooks)?;
    let result=emit_v7_modern_configured(root, seed, roblox, keys, &stage, preset, &vm3_slot_map, art,hooks.receiver.is_some(),intense,modern);
    if result.1.as_ref().is_some_and(|p|p.len()>crate::package::MAX_PACKAGE) {return Err("encoded external payload exceeds the 64 MiB receiver limit".into());}
    Ok(result)
}

pub(crate) fn prepare_unified(
    root: &Proto,
    seed: u64,
    roblox: bool,
    enabled: bool,
    preset: crate::config::Preset,
) -> Result<(Proto, usize), String> {
    let (mut combined, checker) = crate::antitamper::merge_program(root, roblox, enabled)?;
    if checker != usize::MAX && preset != crate::config::Preset::Fast {
        crate::protect::insert_junk(&mut combined.protos[checker], seed ^ 0x18ac_3705_f029_4d62);
    }
    crate::package::preflight(&combined)?;
    Ok((combined, checker))
}

#[cfg(test)]
pub fn emit_combined_fixture(
    root: &Proto,
    _checker: usize,
    seed: u64,
    roblox: bool,
    keys: &crate::crypto::BuildKeys,
) -> String {
    emit_three_vm(root, seed, roblox, keys, true, crate::config::Preset::Hardened)
        .expect("combined fixture compiles")
}

/// Encode a short internal VM string with a seeded byte-XOR mask so no
/// plaintext type or format literal (`<d`, `<I4I4`, `__iter`, `function`, ...)
/// appears directly inside VM2 or VM3.
fn obf_internal_str(s: &str, rng: &mut emit::Rng) -> String {
    let k = (rng.next() % 251 + 3) as u8;
    let enc: Vec<u8> = s
        .bytes()
        .enumerate()
        .map(|(i, b)| b ^ (((k as usize) + (i + 1) * 37) % 256) as u8)
        .collect();
    format!("StrDec({},{k})", emit::lua_string(&enc))
}

/// Wrap shuffled constructor entries with a metatable-bound boot ticket.
fn wrap_outer_shell(entries: &[String], bootname: &str, seed: u64) -> String {
    let body = entries.join(",");
    let (slot,key)=boot_ticket(seed);
    format!("return setmetatable({{{body}}},{{[{slot}]={key}}}):{bootname}({key})(...)\n")
}

pub(crate) fn boot_ticket(seed:u64)->(u32,u32) {
    let mut rng=emit::Rng::new(seed^0x745e_183c_9f20_a6b1);
    ((rng.next() as u32)|256,(rng.next() as u32)|1)
}

/// Safe Luau/Roblox standard globals that can be captured into `StdEnv` without
/// calling `getfenv(0)` (preserving Luau's `SAFEENV` / native `FASTCALL` path).
pub(crate) fn is_safe_std_global(name: &str, roblox: bool) -> bool {
    const COMMON: &[&str] = &[
        "print", "math", "string", "table", "bit32", "bit", "os", "coroutine", "utf8", "buffer",
        "debug", "pairs", "ipairs", "next", "type", "typeof", "tostring", "tonumber", "pcall",
        "xpcall", "ypcall", "error", "assert", "select", "unpack", "rawget", "rawset", "rawequal",
        "rawlen", "setmetatable", "getmetatable", "newproxy", "gcinfo", "getfenv", "setfenv",
        "_G", "_VERSION", "tick", "warn", "isfunctionhooked", "oth",
    ];
    const ROBLOX: &[&str] = &[
        "game", "workspace", "task", "Instance", "Vector3", "Vector2", "CFrame", "UDim", "UDim2",
        "Color3", "BrickColor", "Enum", "Font", "SharedTable", "Path2DControlPoint",
        "PathWaypoint", "SecurityCapabilities", "ValueCurveKey", "WebViewParams", "Axes",
        "DockWidgetPluginGuiInfo", "TweenInfo", "InstanceHandle", "Rect", "Ray", "Region3",
        "NumberSequence", "ColorSequence", "NumberRange", "PhysicalProperties", "Faces",
        "RaycastParams", "OverlapParams", "Random", "DateTime", "shared", "wait", "time",
    ];
    COMMON.contains(&name) || (roblox && ROBLOX.contains(&name))
}

/// Assign per-build random encrypted numeric slots (1000..60000) to read-only safe
/// stdlib globals. Slot IDs are stored encrypted inside the binary payload (wr==2),
/// eliminating all visible string-keyed StdEnv dictionaries while keeping SAFEENV intact.
fn assign_std_slots(
    globals: &[String],
    written: &HashSet<String>,
    roblox: bool,
    seed: u64,
) -> (HashMap<String, u16>, Vec<(u16, String)>) {
    let mut rng = emit::Rng::new(seed);
    let mut used = HashSet::new();
    let mut map = HashMap::new();
    let mut list = Vec::new();
    for g in globals {
        if g!="warn" && !written.contains(g) && is_safe_std_global(g, roblox) {
            let sid = loop {
                let cand = 1000u16 + (rng.next() % 58000) as u16;
                if used.insert(cand) {
                    break cand;
                }
            };
            map.insert(g.clone(), sid);
            list.push((sid, g.clone()));
        }
    }
    rng.shuffle(&mut list);
    (map, list)
}

pub(crate) fn assign_std_slots_for_proto(
    _root: &Proto,
    _roblox: bool,
    _seed: u64,
) -> (HashMap<String, u16>, Vec<(u16, String)>) {
    // Application imports, including standard globals, belong to the encrypted
    // name pool. VM1's own runtime dependencies still use direct native captures.
    (HashMap::new(),Vec::new())
}

fn raw_std_globals(root:&Proto,roblox:bool)->Vec<String> {
    let mut names=HashSet::new();let mut writes=HashSet::new();
    for pack in &root.raw_packs {
        let source=format!("return function({}) return {} end",pack.params.join(","),pack.func_src);
        let (read,assigned)=crate::parser::free_globals(&source).expect("native factory scope resolves");
        names.extend(read);writes.extend(assigned);
    }
    let mut names:Vec<_>=names.into_iter().filter(|n|is_safe_std_global(n,roblox) && !writes.contains(n)).collect();
    names.sort();names
}
fn extend_raw_globals(root:&Proto,roblox:bool,globals:&mut Vec<String>) {
    for name in raw_std_globals(root,roblox) {if !globals.contains(&name) {globals.push(name);}}
}
fn native_root_reads(packs:String,root:&Proto,roblox:bool,gid:&HashMap<String,usize>,map:&[(&str,String)],entries:&mut Vec<String>)->String {
    let mut source=packs;
    if source.is_empty() {return source;}
    let std=raw_std_globals(root,roblox);
    let live=crate::guestenv::live_globals(root);
    let mut tree=crate::parser::parse(&format!("return {{{source}}}")).expect("native factories parse");
    crate::compact::block(&mut tree,&mut |e| {
        if live{return;}
        let crate::ast::Expr::Field(base,member)=e else {return};
        let crate::ast::Expr::Index(getter,key)=&**base else {return};
        let crate::ast::Expr::Call(f,args)=&**getter else {return};
        if !matches!(&**f,crate::ast::Expr::Name(n) if n=="getfenv") || !args.is_empty() {return;}
        let crate::ast::Expr::Str(bytes)=&**key else {return};
        let lib=String::from_utf8_lossy(bytes).to_string();
        if !std.contains(&lib) || !["buffer","bit32","math","string","table","utf8","os","debug","coroutine"].contains(&lib.as_str()) {return;}
        let capture=format!("__NativeAPI_{lib}_{member}");
        let definition=format!("{capture}={lib}.{member}");
        if !entries.contains(&definition) {entries.push(definition);}
        *e=crate::ast::Expr::Field(Box::new(crate::ast::Expr::Name("Sref".into())),capture);
    });
    let crate::ast::Stat::Return(values)=&tree[0] else {unreachable!()};
    let crate::ast::Expr::Table(values)=&values[0] else {unreachable!()};
    source=values.iter().map(|v|match v {crate::ast::TableItem::Positional(e)=>crate::pretty::render_expr(e).unwrap(),_=>unreachable!()}).collect::<Vec<_>>().join(",\n");
    let table=map.iter().find(|(n,_)|*n=="GTAB").unwrap().1.clone();
    for name in std {
        let lookup=format!("getfenv()[{}]",emit::lua_string(name.as_bytes()));
        let functions=["print","warn","pcall","xpcall","ypcall","error","assert","type","typeof","tostring","tonumber","select","unpack","pairs","ipairs","next","rawget","rawset","rawequal","rawlen","setmetatable","getmetatable","getfenv","setfenv","newproxy","gcinfo","tick","time","wait"];
        let replacement=if live {format!("Sref{table}[{}]()",gid[&name])}else if functions.contains(&name.as_str()) {
            let suffix=format!("={name}");
            let key=if let Some(entry)=entries.iter().find(|e|e.ends_with(&suffix) && !e.starts_with('[')) {
                entry.split('=').next().unwrap().to_string()
            } else {
                let key=format!("__NativeAPI_global_{name}");entries.push(format!("{key}={name}"));key
            };
            format!("Sref.{key}")
        } else {format!("Sref{table}[{}]",gid[&name])};
        source=source.replace(&lookup,&replacement);
    }
    // Native factories have trapped environments. Real free-global reads and
    // writes explicitly use the thread environment, not that trapped table.
    let getter=entries.iter().find(|e|e.ends_with("=getfenv") && !e.starts_with('[')).expect("root captures getfenv").split('=').next().unwrap();
    let source=source.replace("getfenv()[",&format!("Sref.{getter}(0)["));
    if gid.contains_key("getfenv") {
        crate::guestenv::adapt(&source,true,crate::ast::Expr::Field(Box::new(crate::ast::Expr::Name("Sref".into())),getter.into()))
    }else{source}
}

/// Encrypt literal keys left by native free-global lowering. Preserve the
/// real environment read/write on every access, including native assignments.
fn entries_getter(entries:&[String])->String {
    entries.iter().find(|e|e.ends_with("=getfenv") && !e.starts_with('[')).expect("root captures getfenv").split('=').next().unwrap().into()
}
fn encrypt_native_env_names(source:&str,keys:&crate::crypto::BuildKeys,getter:&str,env_import:Option<&crate::ast::Expr>,entries:&mut Vec<String>)->String {
    if source.is_empty() {return String::new();}
    let mut tree=crate::parser::parse(&format!("return {{{source}}}")).expect("native factories parse");
    let mut names:HashMap<Vec<u8>,u32>=HashMap::new();
    let origin=|value:&crate::ast::Expr| {
        let mut value=value.clone();
        crate::compact::expr(&mut value,&mut |e| {
            use crate::ast::Expr;
            match e {
                Expr::Call(f,args) if matches!(&**f,Expr::Name(n) if n==crate::guestenv::MARKER)&&args.len()==1=>*e=args[0].clone(),
                Expr::IfElse{then_,else_,..} if then_==else_=>*e=(**else_).clone(),
                Expr::Paren(inner)=>*e=(**inner).clone(),
                _=>{},
            }
        });value
    };
    crate::compact::block(&mut tree,&mut |e| {
        use crate::ast::Expr;
        let Expr::Index(base,key)=e else {return};
        let Expr::Call(f,_)=&**base else {return};
        let direct=matches!(&**f,Expr::Field(receiver,member) if matches!(&**receiver,Expr::Name(n) if n=="Sref")&&member==getter);
        if !direct&&!env_import.is_some_and(|expected|origin(f)==*expected){return;}
        let Expr::Str(name)=&**key else {return};
        let next=0x80000000u32+names.len() as u32;
        let id=*names.entry(name.clone()).or_insert(next);
        let pool=Expr::Index(Box::new(Expr::Field(Box::new(Expr::Name("Sref".into())),"EnvNameByteBank".into())),Box::new(Expr::Num(id as f64)));
        *key=Box::new(Expr::Call(Box::new(Expr::Name("EnvName".into())),vec![pool,Expr::Num(0.0),Expr::Num(name.len() as f64),Expr::Num(id as f64)]));
    });
    let mut records=names.into_iter().map(|(name,id)| {
        let cipher=emit::xtea_ctr(&name,&keys.environment_key(id),id);
        (id,format!("[{id}]={{{}}}",cipher.iter().map(u8::to_string).collect::<Vec<_>>().join(",")))
    }).collect::<Vec<_>>();
    records.sort_by_key(|(id,_)|*id);
    if !records.is_empty() {entries.push(format!("EnvNameByteBank={{{}}}",records.into_iter().map(|(_,r)|r).collect::<Vec<_>>().join(",")));}
    let crate::ast::Stat::Return(values)=&tree[0] else {unreachable!()};
    let crate::ast::Expr::Table(values)=&values[0] else {unreachable!()};
    values.iter().map(|v|match v {crate::ast::TableItem::Positional(e)=>crate::pretty::render_expr(e).unwrap(),_=>unreachable!()}).collect::<Vec<_>>().join(",\n")
}

/// Replace `@CS@` placeholder with the build's randomized register-cell slot index.
fn apply_cell_slot(s: &str, cell_slot: usize) -> String {
    s.replace("@CS@", &cell_slot.to_string())
}

// ============================================================================
// Format 7 Main 3-VM Emitter (VM1 + Zero-Cache VM2 + Polymorphic VM3)
// ============================================================================

pub(crate) fn emit_v7_with_stage_art(
    root: &Proto,
    seed: u64,
    roblox: bool,
    keys: &crate::crypto::BuildKeys,
    stage: &str,
    preset: crate::config::Preset,
    vm3_slot_map: &HashMap<String, u16>,
    art: &[u8],
) -> String {
    emit_v7_with_stage_art_mode(root,seed,roblox,keys,stage,preset,vm3_slot_map,art,false).0
}

#[cfg(test)]
pub(crate) fn emit_structure_fixture(root:&Proto,seed:u64,keys:&crate::crypto::BuildKeys,stage:&str,art:&[u8],intense:bool)->String {
    emit_v7_configured(root,seed,true,keys,stage,crate::config::Preset::Hardened,&HashMap::new(),art,false,intense).0
}

fn emit_v7_with_stage_art_mode(root:&Proto,seed:u64,roblox:bool,keys:&crate::crypto::BuildKeys,stage:&str,preset:crate::config::Preset,vm3_slot_map:&HashMap<String,u16>,art:&[u8],external:bool)->(String,Option<String>) {
    emit_v7_configured(root,seed,roblox,keys,stage,preset,vm3_slot_map,art,external,false)
}
fn emit_v7_configured(root:&Proto,seed:u64,roblox:bool,keys:&crate::crypto::BuildKeys,stage:&str,preset:crate::config::Preset,vm3_slot_map:&HashMap<String,u16>,art:&[u8],external:bool,intense:bool)->(String,Option<String>) {
    let (body,payload,_)=emit_v7_modern_configured(root,seed,roblox,keys,stage,preset,vm3_slot_map,art,external,intense,false);
    (body,payload)
}
fn emit_v7_modern_configured(root:&Proto,seed:u64,roblox:bool,keys:&crate::crypto::BuildKeys,stage:&str,preset:crate::config::Preset,vm3_slot_map:&HashMap<String,u16>,art:&[u8],external:bool,intense:bool,modern:bool)->(String,Option<String>,crate::output_syntax::Stats) {
    emit_v7_configured_mode(root,seed,roblox,keys,stage,preset,vm3_slot_map,art,external,intense,modern,false)
}

/// Use the normal application VM for receivers, honoring explicit protected
/// children without marking the receiver itself. Merge root passes afterward.
pub(crate) fn emit_receiver_stage(root:&Proto,seed:u64,roblox:bool,keys:&crate::crypto::BuildKeys,art:&[u8])->String {
    let mut rng=emit::Rng::new(seed^0x37af_84c1_9b65_d02e);
    // Self-contained material opens only this check-stage container, like the
    // legacy VM1 transport key. It does not replace the application verdict.
    let values=keys.vm3_outer_key().iter().map(|&w| {
        let pad=rng.next() as u32;
        format!("({}-{})",u64::from(w)+u64::from(pad),pad)
    }).collect::<Vec<_>>().join(",");
    let (slot,key)=boot_ticket(seed);
    let entry=format!("k=function(Sref,BootKey) local BootMeta=getmetatable(Sref);if BootKey~={key} or BootMeta[{slot}]~=BootKey then return function()end end;return function()return {values},{{}} end end");
    let stage=wrap_outer_shell(&[entry],"k",seed);
    emit_v7_configured_mode(root,seed,roblox,keys,&stage,crate::config::Preset::Hardened,&HashMap::new(),art,false,false,false,true).0
}

fn emit_v7_configured_mode(root:&Proto,seed:u64,roblox:bool,keys:&crate::crypto::BuildKeys,stage:&str,preset:crate::config::Preset,vm3_slot_map:&HashMap<String,u16>,art:&[u8],external:bool,intense:bool,modern:bool,defer_stage:bool)->(String,Option<String>,crate::output_syntax::Stats) {
    let mut flat = Vec::new();
    let main_index = emit::flatten(root, &mut flat);

    let dual_world = !intense;
    let flow_salt = crate::codec::flow_salt(seed);

    // Per-build polymorphic custom ISAs: dual independent worlds (World 0 + World 1)
    // in normal mode so basic blocks switch across two completely distinct ISAs,
    // each with its own wire numbers, S_4 column perms, biases, 22-bit PH domain,
    // and program-specific synthesized superinstructions.
    let mut isa0 = if dual_world {
        IsaTable::build_world(seed, 0, None, 0)
    } else {
        IsaTable::build(seed, 0)
    };
    let unlock_seed_col = isa0.wire_perm(isa0.unlock_wire())[2];
    let mut isa1 = if dual_world {
        IsaTable::build_world(seed ^ 0x4f91_2e8a_c735_d01b, 0, Some(unlock_seed_col), 1)
    } else {
        IsaTable::build(seed, 0)
    };

    // Randomized register-cell value slot (2..=15, never hardcoded [1]).
    let cell_slot = ((emit::Rng::new(seed ^ 0x8a31_4c7e_9205_db17).next() % 14) + 2) as usize;

    // Shuffle physical proto order and remap child/main indices.
    let mut ord_rng = emit::Rng::new(seed ^ 0x3c6e_f35f_7a21_90cd);
    let mut order: Vec<usize> = (0..flat.len()).collect();
    ord_rng.shuffle(&mut order);
    let mut old2new = vec![0usize; flat.len()];
    for (newpos, &old) in order.iter().enumerate() {
        old2new[old] = newpos;
    }
    let flat: Vec<emit::FlatProto> = order
        .iter()
        .map(|&old| emit::FlatProto {
            proto: flat[old].proto,
            children: flat[old].children.iter().map(|&c| old2new[c]).collect(),
        })
        .collect();
    let main_index = old2new[main_index];

    // Collect referenced globals and write flags.
    let mut globals: Vec<String> = Vec::new();
    let mut written: HashSet<String> = HashSet::new();
    for fp in &flat {
        for insn in &fp.proto.code {
            let (k, is_write) = match insn {
                crate::ir::Insn::GetGlobal { name, .. }
                | crate::ir::Insn::GetGlobalField { name, .. } => (*name, false),
                crate::ir::Insn::SetGlobal { name, .. } => (*name, true),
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
    extend_raw_globals(root,roblox,&mut globals);
    let gid: HashMap<String, usize> =
        globals.iter().enumerate().map(|(i, n)| (n.clone(), i + 1)).collect();

    // Compute per-prototype CFG-coupled VmFlowKey plans (SCC-preserving + hot-callee-aware
    // so inner loops and loop-called helpers keep full JMP skip-link speed).
    let call_depths = crate::codec::proto_call_depths(&flat);
    let flow_plans: Vec<crate::codec::FlowPlan> = flat
        .iter()
        .enumerate()
        .map(|(pi, fp)| {
            let hdr = crate::codec::ProtoCodecHeader::derive(keys, pi as u32);
            let blocks = crate::codec::basic_blocks(fp.proto);
            crate::codec::FlowPlan::compute(
                fp.proto,
                &blocks,
                &hdr,
                keys.smc_key(),
                pi as u32,
                seed,
                flow_salt,
                dual_world,
                call_depths[pi] > 0,
            )
        })
        .collect();
    let has_w0 = !dual_world
        || flow_plans.iter().any(|fp| fp.block_keys.iter().any(|k| (k & 1) == 0));
    let has_w1 = dual_world
        && flow_plans.iter().any(|fp| fp.block_keys.iter().any(|k| (k & 1) == 1));
    let mode_mask=if dual_world {
        flow_plans.iter().flat_map(|plan|&plan.block_keys).fold(0u8,|mask,key|mask|(1u8<<(key&7)))
    }else {1};
    let active_dual = dual_world && mode_mask.count_ones()>1;

    // Mine program-specific 2..=4-step dynamic superinstructions per active world.
    let mut synth0 = if !intense && has_w0 {
        let mut s = crate::synth::SynthTable::mine(&flat, &mut isa0, seed, 10, |pi, bi| {
            !dual_world || ((flow_plans[pi].block_keys[bi] & 1) == 0)
        });
        s.retain_matched(&flat, &gid, |pi, bi| {
            !dual_world || ((flow_plans[pi].block_keys[bi] & 1) == 0)
        });
        s
    } else {
        crate::synth::SynthTable::empty()
    };
    let mut synth1 = if dual_world && has_w1 {
        let mut s = crate::synth::SynthTable::mine(
            &flat,
            &mut isa1,
            seed ^ 0x8d21_7c4a_e903_5b61,
            10,
            |pi, bi| (flow_plans[pi].block_keys[bi] & 1) == 1,
        );
        s.retain_matched(&flat, &gid, |pi, bi| (flow_plans[pi].block_keys[bi] & 1) == 1);
        s
    } else {
        crate::synth::SynthTable::empty()
    };
    let _ = (&mut synth0, &mut synth1);

    let wire_weights0 = crate::codec::wire_weights_world(
        &flat,
        &isa0,
        &synth0,
        dual_world.then_some(flow_plans.as_slice()),
        0,
        seed,
    );
    let wire_weights1 = if dual_world && has_w1 {
        crate::codec::wire_weights_world(
            &flat,
            &isa1,
            &synth1,
            Some(flow_plans.as_slice()),
            1,
            seed,
        )
    } else {
        HashMap::new()
    };
    isa0.active.retain(|(wire, _, _, _)| wire_weights0.contains_key(wire));
    if dual_world && has_w1 {
        isa1.active.retain(|(wire, _, _, _)| wire_weights1.contains_key(wire));
        // Guarantee World 0 and World 1 sparse 22-bit PH domains are strictly disjoint
        // so LF_PROTECT_VIRTUALIZE's Layer-2 alias table never sees a collision.
        let mut ph0: HashSet<i64> = isa0.active.iter().map(|(w, _, _, _)| isa0.ph_of(*w)).collect();
        ph0.extend(synth0.ops.iter().map(|s| isa0.ph_of(s.wire)));
        while isa1.active.iter().any(|(w, _, _, _)| ph0.contains(&isa1.ph_of(*w)))
            || synth1.ops.iter().any(|s| ph0.contains(&isa1.ph_of(s.wire)))
        {
            isa1.ph_xor = (isa1.ph_xor.wrapping_add(131)) & 0x3F_FFFF;
        }
    }
    let isa = &isa0;
    let cache_plans=flat.iter().enumerate().filter_map(|(pi,fp)| {
        let slots=crate::codec::lazy_string_slots(fp.proto);
        if slots.is_empty() {return None;}
        crate::codec::string_retirement(fp.proto,&slots).map(|retirement|crate::cacheplan::Plan{prototype:pi,slots,retirement})
    }).collect::<Vec<_>>();

    // Per-build proto-record field layout (1..=17).
    let mut layout: Vec<usize> = (1..=17).collect();
    emit::Rng::new(seed ^ 0x2c71_aa05_93fd_1e6b).shuffle(&mut layout);
    let mut pf = [0usize; 18];
    for (idx, &phys) in layout.iter().enumerate() {
        pf[idx + 1] = phys;
    }

    // Collect stdlib builtins under per-build identifier keys.
    let common: &[(&str, &str)] = &[
        ("bxor", "bit32.bxor"),
        ("lshift", "bit32.lshift"),
        ("rshift", "bit32.rshift"),
        ("rol", "bit32.lrotate"),
        ("ror", "bit32.rrotate"),
        ("band", "bit32.band"),
        ("bswap", "bit32.byteswap"),
        ("bnot", "bit32.bnot"),
        ("bext", "bit32.extract"),
        ("brep", "bit32.replace"),
        ("sbyte", "string.byte"),
        ("schar", "string.char"),
        ("uchar", "utf8.char"),
        ("ssub", "string.sub"),
        ("frz", "table.freeze"),
        ("isfrz", "table.isfrozen"),
        ("tnew", "table.create"),
        ("tclear", "table.clear"),
        ("tmove", "table.move"),
        ("sel", "select"),
        ("srep", "string.rep"),
        ("sunpack", "string.unpack"),
        ("spack", "string.pack"),
        ("concat", "table.concat"),
        ("unpack", "table.unpack"),
        ("pack", "table.pack"),
        ("gfenv", "getfenv"),
        ("sm", "setmetatable"),
        ("gm", "getmetatable"),
        ("rg", "rawget"),
        ("nx", "next"),
        ("ty", "type"),
        ("er", "error"),
        ("sf", "setfenv"),
        ("safe_call", "pcall"),
        ("vcreate", "vector.create"),
        ("vdot", "vector.dot"),
    ];
    // Both Luau targets use byte-addressed payload buffers.
    let io: Vec<(&str, String)> = vec![
            ("readu8", "buffer.readu8".into()),
            ("readu16", "buffer.readu16".into()),
            ("readu32", "buffer.readu32".into()),
            ("readf64", "buffer.readf64".into()),
            ("readstr", "buffer.readstring".into()),
            ("bfs", "buffer.fromstring".into()),
            ("blen", "buffer.len".into()),
            ("bfill", "buffer.fill".into()),
            ("bcreate", "buffer.create".into()),
            ("writeu32", "buffer.writeu32".into()),
            ("writeu16", "buffer.writeu16".into()),
            ("writeu8", "buffer.writeu8".into()),
            ("btostring", "buffer.tostring".into()),
            ("bcopy", "buffer.copy".into()),
        ];
    let mut builtins: Vec<(&str, String)> =
        common.iter().map(|&(a, b)| (a, b.to_string())).chain(io).collect();
    let iter_vars=flat.iter().flat_map(|p|p.proto.code.iter()).filter_map(|i|if let crate::ir::Insn::TForCall{nvars,..}=i {Some(*nvars as usize)}else{None}).max().unwrap_or(0);
    if iter_vars>0 {
        builtins.push(("cwrap","coroutine.wrap".into()));
        builtins.push(("cyield","coroutine.yield".into()));
    }
    let has_protected = flat.iter().any(|f| f.proto.hardened_layer);
    // Cold instruction readers bind their caller even without intense routing.
    builtins.push(("dinfo","debug.info".into()));

    let mut bk_rng = emit::Rng::new(seed ^ 0x19ac_f2d6_55b0_7e41);
    let mut used_ids: HashSet<String> = HashSet::new();
    for n in INTERNAL_NAMES2.iter().chain(emit::LOCAL_NAMES) {
        used_ids.insert((*n).to_string());
    }
    let mut key_names = emit::NamePool::new();
    let mut gen_key = |rng: &mut emit::Rng, used: &mut HashSet<String>| key_names.next(rng, used);
    let bkeys: Vec<String> =
        builtins.iter().map(|_| gen_key(&mut bk_rng, &mut used_ids)).collect();
    let payload_field =
        gen_key(&mut emit::Rng::new(seed ^ 0xe034_79a1_2d86_b5fc), &mut used_ids);
    let vm1_field=gen_key(&mut bk_rng,&mut used_ids);
    let mut entry_strs: Vec<String> = Vec::new();
    for (i, (_, val)) in builtins.iter().enumerate() {
        entry_strs.push(format!("{}={}", bkeys[i], val));
    }
    let bmap: HashMap<&str, String> =
        builtins.iter().enumerate().map(|(i, (al, _))| (*al, format!(".{}", bkeys[i]))).collect();
    let iter_field=gen_key(&mut bk_rng,&mut used_ids);
    let structure_fields=std::array::from_fn(|_|gen_key(&mut bk_rng,&mut used_ids));
    let structure=crate::structure_key::install(&mut entry_strs,structure_fields,keys,seed,"VmStructure","Bxor","Brol");
    let inner_fields=std::array::from_fn(|_|gen_key(&mut bk_rng,&mut used_ids));
    let inner=crate::structure_key::install_inner(&mut entry_strs,inner_fields,keys,seed,"VmInner","Bxor","Brol");
    if iter_vars>0 {
        let vars=(0..iter_vars).map(|i|format!("I{i}")).collect::<Vec<_>>().join(",");
        // Let Luau resolve __iter/__call itself, including protected metatables.
        // Plain tables without a metatable keep the existing next fast path.
        // Transport one row across the coroutine boundary. Some Luau hosts
        // truncate nil-containing yield tails; unpack only after resumption.
        entry_strs.push(format!("{iter_field}=function(Sref,Object,State,Control) local Emit,Expand=Sref{},Sref{};local Thread=Sref{}(function() for {vars} in Object,State,Control do Emit({{{vars}}}) end end);return function() local Row=Thread();if Row~=nil then return Expand(Row,1,{iter_vars}) end end end",bmap["cyield"],bmap["unpack"],bmap["cwrap"]));
    }

    // Keep derived VM sentinels and application key state private to BOOT.
    let static_consts: &[(&str, &str)] =
        &[("GTAB", "{}"), ("STAB", "{}"), ("PACK", "{}"), ("NoiseLedger", "{}")];
    let mut static_fns=vec!["unperm", "b64dec", "b85dec", "b91dec", "unweave", "LOAD"];
    if !cache_plans.is_empty() {static_fns.push("CachePlans");}
    let static_vars: &[&str] = &["B64", "b64map"];
    let mut sk_rng = emit::Rng::new(seed ^ 0x6c2f_a019_7bd3_e244);
    let ntot = (static_consts.len() + static_vars.len()) as i64;
    let mut spool: Vec<i64> = (200..=(200 + ntot * 8)).collect();
    sk_rng.shuffle(&mut spool);
    let mut static_map: Vec<(&str, String)> = Vec::new();
    let mut spi = 0usize;
    for (name, val) in static_consts {
        let k = spool[spi];
        spi += 1;
        static_map.push((name, format!("[{k}]")));
        entry_strs.push(format!("[{k}]={val}"));
    }
    for v in static_vars {
        let k = spool[spi];
        spi += 1;
        static_map.push((v, format!("[{k}]")));
    }
    for f in static_fns {
        let id = gen_key(&mut sk_rng, &mut used_ids);
        static_map.push((f, format!(":{id}")));
    }
    let mut literal_rng = emit::Rng::new(seed ^ 0x2146_538f_a4b7_7c91);
    used_ids.extend(static_map.iter().map(|(name, _)| (*name).to_string()));

    let mut out = String::new();

    // One-time internal string decoder (removes all plaintext format/type literals).
    out.push_str(
        "local function StrDec(StrB,StrK)\n  local StrO={}\n  for i=1,#StrB do StrO[i]=schar(bxor(sbyte(StrB,i),(StrK+i*37)%256)) end\n  return concat(StrO)\nend\n",
    );
    let mut str_obf_rng = emit::Rng::new(seed ^ 0x9e12_47bc_30af_6d58);
    let _ = writeln!(
        out,
        "local FmtD,Fmt1,Fmt2,Fmt4,FmtB={},{},{},{},{}",
        obf_internal_str("<d", &mut str_obf_rng),
        obf_internal_str("<I4", &mut str_obf_rng),
        obf_internal_str("<I4I4", &mut str_obf_rng),
        obf_internal_str("<I4I4I4I4", &mut str_obf_rng),
        obf_internal_str("B", &mut str_obf_rng),
    );
    let _ = writeln!(
        out,
        "local TyFn,TyIt,TySt,TyNu,TyBo,TyTb,SelN,KReadyTag={},{},{},{},{},{},{},{}",
        obf_internal_str("function", &mut str_obf_rng),
        obf_internal_str("__iter", &mut str_obf_rng),
        obf_internal_str("string", &mut str_obf_rng),
        obf_internal_str("number", &mut str_obf_rng),
        obf_internal_str("boolean", &mut str_obf_rng),
        obf_internal_str("table", &mut str_obf_rng),
        obf_internal_str("#", &mut str_obf_rng),
        obf_internal_str(&format!("k{:x}", str_obf_rng.next() & 0xffff), &mut str_obf_rng),
    );

    // Reverse the exact byte-level Fisher-Yates transport in place. The cipher
    // and permutation are unchanged; only swap indices need temporary storage.
    out.push_str(emit::buffer_unperm());

    // Per-build custom 64-symbol payload alphabet.
    let payload_alpha = emit::payload_alphabet(seed);
    out.push_str(&emit::b64dec_block_buf(&payload_alpha, Some(&mut literal_rng)));
    let dense_alpha=crate::base85::alphabet(seed);
    out.push_str(&crate::base85::decoder(&dense_alpha));
    out.push_str(&crate::base91::decoder(&crate::base91::alphabet(seed)));

    // VM1 is a direct root method; its witness result contains numeric words.
    let received=if external {",ReceivedPayload"}else{""};
    let _ = writeln!(
        out,
        "local Root0,Root1,Root2,Root3,Vm3Env{received}=Sref:{vm1_field}()\nif ty(Root0)~=TyNu or ty(Root1)~=TyNu or ty(Root2)~=TyNu or ty(Root3)~=TyNu then return function(...) end end",
    );

    // Capture native dependencies from the root table after VM1 succeeds.
    out.push_str(
        "local Bxor,Brol,Bror,Blsh,Brsh,Bband,Bbswap,Bbnot,Bext,Brep,Bsun,Bspk,Bty,Bsel,Vcr,Vdot=bxor,rol,ror,lshift,rshift,band,bswap,bnot,bext,brep,sunpack,spack,ty,sel,vcreate,vdot\n",
    );
    out.push_str(
        "local Bru32,Bwu32,Brf64,Fbuf=readu32,writeu32,readf64,bcreate(8)\n\
local Bru8,Bwu8,Bwu16,Bcr,Bfl,Bts,Bln=readu8,writeu8,writeu16,bcreate,bfill,btostring,blen\n\
local HexChr,HexNib={},{}\n\
for Hi=0,255 do local Hh,Hl=Hi//16,Hi%16;HexChr[Hi]=__LF_INTERNAL_STRING_JOIN(schar(Hh<10 and Hh+48 or Hh+87),schar(Hl<10 and Hl+48 or Hl+87)) end\n\
for Hi=0,9 do HexNib[Hi+48]=Hi end;for Hi=10,15 do HexNib[Hi+87]=Hi end\n\
frz(HexChr);frz(HexNib)\n",
    );
    // Runtime-computed MULTI sentinel (no bare 4294967295 literal in constructor)
    let m_mask = (literal_rng.next() as u32) | 0x1020_3041;
    let _ = writeln!(out, "local MULTI=Bxor({m_mask},{})", m_mask ^ 0xFFFF_FFFF);

    // Private zero-cache on-the-fly XTEA + SPECK64/128 + key combiner + CBC-MAC helpers.
    // Kept strictly local inside BOOT (never published on constructor table Sref).
    let mut crypto_helpers=emit::direct_xtea_helpers(seed);
    let start=crypto_helpers.find("local function xcomb(").unwrap();
    let end=crypto_helpers.find("local function xmac(").unwrap();
    crypto_helpers.replace_range(start..end,"local function xcombw(a0,a1,a2,a3,b0,b1,b2,b3)\nlocal w0,w1=xbd(Bxor(a0,b0),Bxor(a1,b1),b0,b1,b2,b3);local w2,w3=xbd(Bxor(a2,b2),Bxor(a3,b3),a0,a1,a2,a3);return w0,w1,w2,w3\nend\n");
    out.push_str(&crypto_helpers);
    out.push_str(&structure.source);
    let structure_words=structure.names.join(",");
    let _=writeln!(out,"Root0,Root1,Root2,Root3=xcombw(Root0,Root1,Root2,Root3,{structure_words});{structure_words}=nil,nil,nil,nil");
    out.push_str(&inner.source);
    let inner_words=inner.names.join(",");
    let _=writeln!(out,"local KeyRoot0,KeyRoot1,KeyRoot2,KeyRoot3=xcombw(Root0,Root1,Root2,Root3,{inner_words});{inner_words}=nil,nil,nil,nil");
    out.push_str(r#"local NameCache={{},{},{},{}}
local NameByte,NameChar=readu8,schar
local function EnvName(Data,Offset,Length,Id)
local NameSlot=Id+Root3;local Bank=NameCache[NameSlot%4+1];local Cached=Bank[NameSlot];if Cached~=nil then return Cached() end
local a,b=xbd(1162761777,Id,KeyRoot0,KeyRoot1,KeyRoot2,KeyRoot3);local c,d=xbd(1162761778,Id,KeyRoot0,KeyRoot1,KeyRoot2,KeyRoot3)
local NameBuffer=Bcr(Length);local Numeric=Bty(Data)=="table"
for Block=0,Length-1,8 do
 local U,V=xbd(Id,Block//8,a,b,c,d)
 local Lim=Length-Block-1;if Lim>7 then Lim=7 end
 for J=0,Lim do
  local Byte;if Numeric then Byte=Data[Offset+Block+J+1] else Byte=NameByte(Data,Offset+Block+J) end
  local Word=J<4 and U or V
  Bwu8(NameBuffer,Block+J,Bxor(Byte,Bband(Brsh(Word,J%4*8),255)))
 end
end
local Name=Bts(NameBuffer);Bfl(NameBuffer,0,0);Bank[NameSlot]=function()return Name end;return Name
end
"#);
    let has_encstr = flat.iter().any(|f| f.proto.consts.iter().any(|c| matches!(c, Const::EncStr(_))));
    if has_encstr {
        out.push_str(&crate::crypto::aes128_ctr_luau("V3AesCtr", "Bxor", "Blsh", "Brsh", "Bband", "Bru8", "Bwu8"));
    }
    out.push_str(&crate::numeric::direct_helper(seed));
    out.push_str("local VmSmcKey=Bxor(Root0,Root1,Root2,Root3)\nlocal k3a,k3b,k3c,k3d=Root0,Root1,Root2,Root3\n");
    let sbox_nonce = keys.outer_nonce;
    let sbox_xor = 0x55aa_33ccu32;
    let csbox_dom = 0x4353_4258u32;
    let opsbox_dom = 0x4f50_5342u32;
    let _ = writeln!(
        out,
        "local function BuildSBox(Dom,WantInv)\n\
  local Sb,Inv={{}},{{}}\n\
  for I=0,255 do Sb[I]=I end\n\
  local K0,K1=xbd(Dom,{sbox_nonce},Root0,Root1,Root2,Root3)\n\
  local K2,K3=xbd(Bxor(Dom,{sbox_xor}),{sbox_nonce},Root0,Root1,Root2,Root3)\n\
  local Lo,Hi,Blk=0,0,0\n\
  for I=255,1,-1 do\n\
    local R\n\
    if (255-I)%2==0 then Lo,Hi=xbd(Bxor({sbox_nonce},Dom),Blk,K0,K1,K2,K3);Blk=Blk+1;R=Lo else R=Hi end\n\
    local J=R%(I+1);Sb[I],Sb[J]=Sb[J],Sb[I]\n\
  end\n\
  if WantInv then for I=0,255 do Inv[Sb[I]]=I end;return frz(Inv) end\n\
  return frz(Sb)\n\
end\n\
local InvCSBox=BuildSBox({csbox_dom},true)\n\
local OpSBox=BuildSBox({opsbox_dom},false)\n\
BuildSBox=nil"
    );

    // Serialize VM3 and encrypt directly under the numeric VM1 key.
    let mut str_rng = emit::Rng::new(seed ^ 0x2bd4_77e1_90ac_3f56);
    let world_isas: Vec<&IsaTable> = if dual_world { vec![&isa0, &isa1] } else { vec![&isa0] };
    let world_synths: Vec<&crate::synth::SynthTable> =
        if dual_world { vec![&synth0, &synth1] } else { vec![&synth0] };
    let serialized = emit::serialize_v7_program(
        &flat,
        &world_isas,
        &world_synths,
        &flow_plans,
        &gid,
        &globals,
        &written,
        keys,
        seed,
        Some(vm3_slot_map),
        1,
        0,
    );
    let hidden_art=emit::xtea_ctr(art,&keys.artwork_key(),keys.outer_nonce^0x4152544e);
    let blob = crate::package::wrap_v7_art(serialized, keys, main_index, root.raw_packs.len(), seed, &hidden_art);
    str_rng.next();
    let nonce = keys.outer_nonce;
    let k3 = keys.vm3_cipher_key();
    let ct = emit::xtea_ctr(&blob, &k3, nonce);
    let pseed = (str_rng.next() as u32) | 1;
    let permuted = if preset == crate::config::Preset::Hardened {
        emit::permute(&ct, pseed)
    } else {
        ct
    };
    let b64 = crate::base91::encode(&permuted, &crate::base91::alphabet(seed));
    let envelope = crate::native::invoke(
        |(encoded, alphabet, seed)| emit::weave_payload(encoded, alphabet, seed),
        (b64.as_str(), &payload_alpha, seed),
    );
    let mut extracts: Vec<String> = envelope
        .spans
        .iter()
        .enumerate()
        .map(|(index, &(start, end))| format!("  parts[{}]=ssub(s,{},{end})\n", index + 1, start + 1))
        .collect();
    emit::Rng::new(seed ^ 0xe037_5c94_2b8d_61fa).shuffle(&mut extracts);
    out.push_str("local function unweave(s)\n  local parts={}\n");
    out.extend(extracts);
    out.push_str("  return concat(parts)\nend\n");

    let lvl = (str_rng.next() % 2 + 1) as usize;
    let vm2_encoded = crate::constants::vm2_payload_numeric(keys, seed, &payload_alpha);
    let cache_encoded=if cache_plans.is_empty() {String::new()} else {crate::base85::encode(&crate::cacheplan::pack(&cache_plans),&dense_alpha)};
    let (branch_directory,branch_encoded)=if root.indirect_branches {
        crate::cff::directory_parts(&flat,keys,seed,root.heavy_cff)
    } else {(String::new(),String::new())};
    let bundle = crate::transport::Bundle::with_branches(stage, if external {""}else{&envelope.text}, &vm2_encoded, &cache_encoded, &branch_encoded, seed);
    let reuse:HashMap<String,String>=builtins.iter().enumerate().map(|(i,(_,val))|(val.clone(),bkeys[i].clone())).collect();
    let stage_code=bundle.stage_code(stage,"StageCipherData");
    let merged=crate::stages::merge(&stage_code,&vm1_field,&payload_field,
        bmap["ssub"].trim_start_matches('.'),bundle.stage,&reuse,
        ||gen_key(&mut bk_rng,&mut used_ids)).expect("VM1 shares root entries");
    entry_strs.extend(merged);
    let payload_source = if external {
        let _=writeln!(out,"if ty(ReceivedPayload)~=TySt or #ReceivedPayload~={} then return function(...) end end",envelope.text.len());
        "unweave(ReceivedPayload)".to_string()
    }else {format!("unweave({})", bundle.slice("Sref", &payload_field, false))};
    let permutation = if preset == crate::config::Preset::Hardened {
        format!("PAY=unperm(PAY,{pseed});if not PAY then return function(...) end end\n")
    } else {
        String::new()
    };
    let mut mac_rng = emit::Rng::new(seed ^ 0x9b54_e10c_73a2_68fd);
    let vm3_iv0 = mac_rng.next() as u32;
    let vm3_iv1 = mac_rng.next() as u32;
    let art_root_slot = -((mac_rng.next() % 29000 + 60000) as i64);
    let min_pay_len = 9;
    let reveal_art=if art.is_empty(){String::new()}else{
        let art_fail = if external { "if not VmHiddenArt then return function(...) end end;" } else { "" };
        format!("local Art0,Art1=xbd(1095914545,{nonce},Root0,Root1,Root2,Root3);local Art2,Art3=xbd(1095914546,{nonce},Root0,Root1,Root2,Root3);local VmHiddenArt=dxd(readstr(PAY,0,{}),{},Art0,Art1,Art2,Art3);Art0,Art1,Art2,Art3=nil,nil,nil,nil;{art_fail}local ArtCell=frz({{VmHiddenArt}});Sref[{art_root_slot}]=ArtCell;VmHiddenArt=nil\n",art.len(),nonce^0x4152544e)
    };
    let clear_received=if external{"ReceivedPayload=nil;"}else{""};
    // Verify the VM1-keyed container before decompressing and parsing application records.
    // On embedded builds (!external), a wrong VM1 decrypt key keeps running into
    // corrupted payload/LOAD so it fails with a natural runtime error rather than
    // an obvious silent anti-tamper bailout.
    let mac_check = if external {
        "if Vm3M0~=Vm3T0 or Vm3M1~=Vm3T1 then Bfl(PAY,0,0);return function(...) end end"
    } else {
        "if Vm3M0~=Vm3T0 or Vm3M1~=Vm3T1 then BodyOff=1;BodyLen=BodyLen-1 end"
    };
    let lz4_fail = if external {
        "if not PAY or Bln(PAY)<43 then return function(...) end end"
    } else {
        "if not PAY then PAY=Bcr(0) end"
    };
    out.push_str(&crate::lz4::luau_decompressor(
        "Vm3Lz4", "Bln", "Bru8", "readu16", "Bru32", "Bwu8", "Bcr", "bcopy", "Bfl", "Brsh", "Bband",
    ));
    let _ = writeln!(
        out,
        "local Guard={{}}\n\
         local PAY=b91dec({payload_source},true);{clear_received}if not PAY then return function(...) end end\n\
         {permutation}\
         PAY=dxd(PAY,{nonce},k3a,k3b,k3c,k3d);if not PAY or Bln(PAY)<{min_pay_len} then return function(...) end end\n\
         local BodyOff,BodyLen=0,Bln(PAY)-8\n\
         local Vm3M0,Vm3M1=xmac(PAY,k3a,k3b,k3c,k3d,{vm3_iv0},{vm3_iv1},BodyLen)\n\
         local Vm3T0,Vm3T1=Bru32(PAY,BodyLen),Bru32(PAY,BodyLen+4)\n\
         k3a,k3b,k3c,k3d=nil,nil,nil,nil\n\
         {mac_check}\n\
         local Vm3Trim=Bcr(BodyLen);bcopy(Vm3Trim,0,PAY,BodyOff,BodyLen);Bfl(PAY,0,0);PAY=Vm3Lz4(Vm3Trim);Vm3Trim=nil;Vm3Lz4=nil\n\
         {lz4_fail}\n\
         {reveal_art}"
    );
    // VM3's payload opens directly with VM1's numeric key. VM2 is only a
    // constant service; it never releases another payload-unlock key.
    out.push_str(&crate::constants::unlock_vm2_numeric(crate::transport::VM2_SLICE,keys,seed,external));
    {
        let mut h_rng = emit::Rng::new(seed ^ 0x6f1a_83c4_92d0_5b7e);
        let mut h_ids: Vec<i64> = (13..=237).collect();
        h_rng.shuffle(&mut h_ids);
        let (h_read, h_relay, h_app0, h_app1, h_app2, h_done) =
            (h_ids[0], h_ids[1], h_ids[2], h_ids[3], h_ids[4], h_ids[5]);
        let h_sk_salt = (h_rng.next() as u32) | 1;
        let h_mid_salt = (h_rng.next() as u32) | 1;
        let h_rel_salt = (h_rng.next() as u32) | 1;
        let h_gate_salt = (h_rng.next() as u32) | 1;
        let _h_hop_salt = (h_rng.next() as u32) | 1;
        let h_g1_salt = (h_rng.next() as u32) | 1;
        let make_happ = |pred: &str| -> String {
            format!(
                "local Rk=Bxor(Pos,HSk,{h_rel_salt});local Q=HRel[Rk];HRel[Rk]=nil\n\
if HGate==Bxor(Pos,HSk,{h_gate_salt}) and {pred} then if HLen==4 then writeu32(HBuf,(Pos-1)//2,Q) else writeu8(HBuf,(Pos-1)//2,Q) end end\n\
HGate=nil\n\
\n\
Pos=Pos+HLen*2;HLen=nil;HSk=Bxor(Brol(HSk,5),Pos,Root0);HState=Bxor({h_read},HSk)"
            )
        };
        let mut h_cases: Vec<(i64, String)> = vec![
            (
                h_read,
                format!(
                    "if Pos>N then HState=Bxor({h_done},HSk) else local B;if Fast and Pos+7<=N then local A0,A1,A2,A3,A4,A5,A6,A7=sbyte(Hex,Pos,Pos+7);A0,A1,A2,A3,A4,A5,A6,A7=HexNib[A0],HexNib[A1],HexNib[A2],HexNib[A3],HexNib[A4],HexNib[A5],HexNib[A6],HexNib[A7];if not A0 or not A1 or not A2 or not A3 or not A4 or not A5 or not A6 or not A7 then bfill(HBuf,0,0);Guard[1]=true;return end;B=Vdot(Vcr(A0*16+A1,A2*16+A3,A4*16+A5),HexW3)+(A6*16+A7)*16777216;HLen=4 else local H,L=sbyte(Hex,Pos,Pos+1);H,L=HexNib[H],HexNib[L];if not H or not L then bfill(HBuf,0,0);Guard[1]=true;return end;B=Vdot(Vcr(H,L,0),HexW1);HLen=1 end;HMid=Bxor(B,HSk,{h_mid_salt});HState=Bxor({h_relay},HSk) end"
                ),
            ),
            (
                h_relay,
                format!(
                    "local B=Bxor(HMid,HSk,{h_mid_salt});HMid=nil;local Q=B;HRel[Bxor(Pos,HSk,{h_rel_salt})]=Q;HGate=Bxor(Pos,HSk,{h_gate_salt});local W=(Pos//2+StrMix)%3;HState=Bxor(W==0 and {h_app0} or W==1 and {h_app1} or {h_app2},HSk)"
                ),
            ),
            (h_app0, make_happ("(Pos*(Pos+1))%2==0")),
            (h_app1, make_happ(&format!("(Bxor(HSk,{h_g1_salt})*2+1)%2~=0"))),
            (h_app2, make_happ("((Pos+1)*(Pos+2))%2<1")),
            (
                h_done,
                "local Value=btostring(HBuf);bfill(HBuf,0,0);return Value".into(),
            ),
            (h_ids[6], "bfill(HBuf,0,0);Guard[1]=true;return".into()),
            (h_ids[7], "Pos=Pos+4;HMid=nil;Guard[1]=true;return \"\"".into()),
            (h_ids[8], "HSk=Bxor(HSk,Root0);Guard[1]=true;return".into()),
        ];
        h_rng.shuffle(&mut h_cases);
        let mut h_dispatch = String::new();
        let h_weighted=h_cases.into_iter().map(|(id,body)| {
            let weight=if id==h_read || id==h_relay {64} else if id==h_app0 || id==h_app1 || id==h_app2 {21} else {1};
            (id,weight,body)
        }).collect::<Vec<_>>();
        build_weighted_dispatch(&mut h_dispatch,"HCur",&h_weighted,"Guard[1]=true;return",4,&mut h_rng);
        let _ = write!(
            out,
            "local StrMix=0;local HRel={{}};local HexW3,HexW1=Vcr(1,256,65536),Vcr(16,1,0)\n\
local function HexDecode(Hex,Fast)\n\
if Bty(Hex)~=TySt or #Hex%2~=0 then Guard[1]=true;return end\n\
local N=#Hex;if N==0 then return \"\" end\n\
StrMix=(StrMix+1)%4096\n\
local HBuf=bcreate(N//2)\n\
local Sk=Bxor(StrMix*2654435761,N,Root0)\n\
\n\
local HSk=Bxor(StrMix,N,Root0,{h_sk_salt})\n\
local Pos,HState,HMid,HGate,HLen=1,Bxor({h_read},HSk),nil,nil,nil\n\
while true do\n\
  local HCur=Bxor(HState,HSk)\n\
{h_dispatch}\
end\n\
end\n"
        );
    }

    // Context reader with per-prototype metadata inside the encrypted payload.
    out.push_str(&crate::execution::framing_reader());
    let loader = crate::package::v7_loader_art(&isa, keys, main_index, root, &pf, false, seed, art.len());
    let loader=if crate::guestenv::live_globals(root){crate::guestenv::live_loader(loader)}else{loader};
    out.push_str(&remap_proto_fields(&loader, &pf));
    if external {
        out.push_str(
            "local PROTOS;PROTOS,PAY=LOAD(PAY,ContextOpen,Vm3Env,EnvName);Vm3Env=nil\nif not PROTOS then return function(...) end end\n",
        );
    } else {
        out.push_str(
            "local PROTOS;PROTOS,PAY=LOAD(PAY,ContextOpen,Vm3Env,EnvName);Vm3Env=nil\n",
        );
    }
    if root.raw_packs.is_empty() {
        out.push_str("NameCache,EnvName=nil,nil\n");
    }
    if !art.is_empty() {
        let _=writeln!(out,"for ArtIndex=1,#PROTOS do PROTOS[ArtIndex][{}][21]=ArtCell end;ArtCell=nil",pf[14]);
    }
    // Layered VM1 -> LOAD -> Dispatch -> RUN cryptographic session binding (zero hot-loop cost).
    let layer_salt = (emit::Rng::new(seed ^ 0x4a7e_91c2_6b05_d38f).next() as u32) | 1;
    let _ = writeln!(
        out,
        "local LayerSeal=Bxor(Root0,Root1,Root2,Root3,#PROTOS,{layer_salt})\n\
for Li=1,#PROTOS do local Lm=PROTOS[Li][{pf14}];LayerSeal=Bxor(Brol(LayerSeal,5),Lm[10],Lm[7],Li) end\n\
LayerSeal=nbd(LayerSeal,Bxor(Root2,Root3),Root0,Root1,Root2,Root3)",
        pf14 = pf[14],
    );
    // Metadata only: no string is decoded here. The per-call cache is allocated
    // after execution first reaches a reusable ordinary string successfully.
    let mut string_wires0=HashSet::new();let mut retire_wires0=HashSet::new();
    let mut string_wires1=HashSet::new();let mut retire_wires1=HashSet::new();
    let identity_ops=(0..op::COUNT as i64).collect::<Vec<_>>();
    for plan in &cache_plans {
        let pi=plan.prototype;let fp=&flat[pi];
        for (pc,original) in crate::codec::physical_instructions(fp.proto).into_iter().enumerate() {
            if let Some(i)=original {
                let cache=crate::codec::slot(&fp.proto.code[i]).is_some_and(|k|plan.slots.contains(&k));
                let exit=plan.retirement.get(&(pc+1)).is_some_and(|r|!r.exits.is_empty());
                if cache || exit {
                    let id=emit::serialize(&fp.proto.code[i],&identity_ops,&fp.proto.consts,&gid)[0] as usize;
                    let w = if dual_world {
                        (flow_plans[pi].block_keys[flow_plans[pi].pc_to_block[i]] & 1) as usize
                    } else {
                        0
                    };
                    let wire=world_isas[w].pick_wire(id,seed,pi as u32,pc).0;
                    if w == 0 {
                        if cache {string_wires0.insert(wire);}if exit {retire_wires0.insert(wire);}
                    } else {
                        if cache {string_wires1.insert(wire);}if exit {retire_wires1.insert(wire);}
                    }
                }
            }
        }
    }

    if !cache_plans.is_empty() {
        out.push_str(crate::cacheplan::helper());
        let _=writeln!(out,"local CacheData=b85dec({});if not CacheData or not CachePlans(PROTOS,CacheData,{},{},{}) then Guard[1]=true;return function(...) end end;CacheData=nil",crate::transport::CACHE_SLICE,pf[14],pf[6],pf[8]);
    }

    // Raw packs use the build's randomized register-cell slot!
    // Defined directly inside BOOT so they inherit the chunk's environment without poisoning SAFEENV.
    let mut reserved_globals = globals.clone();
    let packs = emit::prepare_raw_packs_scoped(root, &mut out, &mut reserved_globals, seed, 0);
    let packs=native_root_reads(packs,root,roblox,&gid,&static_map,&mut entry_strs);
    let getter=entries_getter(&entry_strs);
    let env_import=if crate::guestenv::live_globals(root) {
        gid.get("getfenv").map(|id| {
            let table=&static_map.iter().find(|(name,_)|*name=="GTAB").unwrap().1;
            let mut parsed=crate::parser::parse(&format!("return Sref{table}[{id}]()")).unwrap();
            let crate::ast::Stat::Return(mut values)=parsed.remove(0)else{unreachable!()};values.remove(0)
        })
    }else{None};
    let packs=encrypt_native_env_names(&packs, keys, &getter,env_import.as_ref(),&mut entry_strs);

    // Decoy handlers & scratch noise method.
    // Unused application wire decoys have no execution path. Unknown selectors
    // still take the existing fail-closed dispatcher fallback.
    let decoys:Vec<(i64,String)>=Vec::new();
    let scratch_key = String::new();
    used_ids.extend(bmap.keys().map(|name| (*name).to_string()));

    // Use collision-proof internal local names for decoded opcode operands so
    // they can never shadow outer VM locals (e.g. VK, Vd, Vw, Ns, Fs, R, K).
    // The binding-aware renamer rewrites every local to short randomized names.
    let mut op_seq = 0usize;
    let mut next_operand = || {
        op_seq += 1;
        format!("__LnxOp{op_seq}")
    };
    let mut operand_names: HashMap<i64, [String; 4]> = HashMap::new();
    for &(wire, _, _, _) in &isa0.active {
        let ph = isa0.ph_of(wire);
        operand_names.insert(ph, std::array::from_fn(|_| next_operand()));
    }
    for &wire in &isa0.decoy_wires {
        let ph = isa0.ph_of(wire);
        operand_names.insert(ph, std::array::from_fn(|_| next_operand()));
    }
    let mut operand_names1: HashMap<i64, [String; 4]> = HashMap::new();
    if dual_world && has_w1 {
        for &(wire, _, _, _) in &isa1.active {
            let ph = isa1.ph_of(wire);
            operand_names1.insert(ph, std::array::from_fn(|_| next_operand()));
        }
    }

    let mut used_access_lens: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
    for fp in &flat {
        for insn in &fp.proto.code {
            let k = match insn {
                crate::ir::Insn::GetField { name, .. }
                | crate::ir::Insn::SetField { name, .. }
                | crate::ir::Insn::SelfOp { name, .. } => Some(*name),
                crate::ir::Insn::GetGlobalField { field, .. }
                | crate::ir::Insn::SelfCall0 { field, .. }
                | crate::ir::Insn::SelfCall1R { field, .. }
                | crate::ir::Insn::AddField { field, .. } => Some(*field),
                crate::ir::Insn::GetIndexK { k, .. }
                | crate::ir::Insn::GetUpvalIndexK { k, .. }
                | crate::ir::Insn::BinopUpvalK { k, .. } => Some(*k),
                _ => None,
            };
            if let Some(ki) = k {
                if let Some(Const::Str(s)) = fp.proto.consts.get(ki as usize) {
                    if (1..=32).contains(&s.len()) {
                        used_access_lens.insert(s.len());
                    }
                }
            }
        }
    }
    let run_salt = (emit::Rng::new(seed ^ 0x4d92_c17e_803a_5fb3).next() as u32) | 1;
    let run_body = emit_vm_v7(
        &isa0,
        &wire_weights0,
        &string_wires0,
        &retire_wires0,
        &synth0,
        &operand_names,
        if dual_world && has_w1 {
            Some(WorldSpec {
                isa: &isa1,
                wire_weights: &wire_weights1,
                string_wires: &string_wires1,
                retire_wires: &retire_wires1,
                synth: &synth1,
                operand_names: &operand_names1,
            })
        } else {
            None
        },
        has_w0,
        dual_world,
        active_dual,
        mode_mask,
        &decoys,
        &scratch_key,
        seed,
        &pf,
        roblox,
        preset,
        cell_slot,
        flat.iter().any(|f|f.proto.consts.iter().any(|c|matches!(c,Const::EncStr(_)|Const::EncNum(_)))),
        intense,
        has_protected,
        (!art.is_empty()).then_some(art_root_slot),
        gid.contains_key("getfenv"),
        crate::guestenv::live_globals(root),
        &used_access_lens,
        run_salt,
        k3,
        root.indirect_branches,
        root.heavy_cff,
        &branch_directory,
    );
    out.push_str(&run_body.replace("__LF_ITER_BRIDGE",&iter_field).replace("__LF_UNLOCK_COLUMN",&(unlock_seed_col+1).to_string()));
    out.push_str("__LF_STAGE_ENV(RUN,Guard)\nFunctionKeyBind(RUN)\n");
    let _ = writeln!(
        out,
        "Dispatch=function(Tk,va,A1,A2,A3,A4,A5,A6,A7) if ChunkGuard[1] then return end;local Rec=ClosureTable[Tk];if not Rec then ChunkGuard[1]=true;return end;local Child=Rec[1];CallSeq=(CallSeq+1)%4294967296;RunTicket=Bxor(Child[{pf14}][10],CallSeq,LayerSeal,{run_salt});RunProto=Child;return RUN(ChunkEnv,Child,Rec[2],va,ChunkProtos,ChunkPay,ChunkGuard,A1,A2,A3,A4,A5,A6,A7) end;__LF_STAGE_ENV(Dispatch,Guard)",
        pf14 = pf[14],
    );
    let bootname = {
        let mut r = emit::Rng::new(seed ^ 0x1bd9_44a2_7f30_6ce1);
        gen_key(&mut r, &mut used_ids)
    };
    let mut scrub_boot = String::new();
    for (name, suffix) in &static_map {
        if let Some(key) = suffix.strip_prefix(':') {
            let _ = write!(scrub_boot, "Sref.{key}=nil;");
        } else if *name == "B64" || *name == "b64map" {
            let _ = write!(scrub_boot, "Sref{suffix}=nil;");
        }
    }
    let _ = write!(scrub_boot, "Sref.{vm1_field}=nil;Sref.{bootname}=nil;__LF_SCRUB_TRANSPORT();");
    let _ = writeln!(
        out,
        "local EntryToken=Bxor(Root0,Root1,Root2,Root3,{handoff});local EntryCells={{[EntryToken]=RUN}}\nlocal function VmEntry(...) if Guard[1] then return end;local EntryCore=EntryCells[EntryToken];EntryCells[EntryToken]=nil;if Bty(EntryCore)~=TyFn then Guard[1]=true;return end;local EntryProto=ChunkProtos[{m}];CallSeq=(CallSeq+1)%4294967296;RunTicket=Bxor(EntryProto[{pf14}][10],CallSeq,LayerSeal,{run_salt});RunProto=EntryProto;return EntryCore(ChunkEnv,EntryProto,{{}},pack(...),ChunkProtos,ChunkPay,ChunkGuard) end;__LF_STAGE_ENV(VmEntry,Guard);{scrub_boot}return VmEntry",
        m = main_index + 1,
        pf14 = pf[14],
        handoff=emit::Rng::new(seed^0x71ca_839e_5d02_a4bf).next() as u32,
    );
    let out = out
        .replace(crate::transport::STAGE_SLICE, &bundle.slice("Sref", &payload_field, true))
        .replace(crate::transport::VM2_SLICE, &bundle.vm2_slice("Sref", &payload_field))
        .replace(crate::transport::BRANCH_SLICE, &bundle.branch_slice("Sref", &payload_field))
        .replace(crate::transport::CACHE_SLICE, &bundle.cache_slice("Sref", &payload_field));
    let (boot_body, fn_entries) = hoist_static_fns(&out, &static_map);
    let boot_body = move_statics(&boot_body, &static_map);
    let boot_body = inline_builtins(&boot_body, &bmap, "Sref");
    let (boot_slot,boot_key)=boot_ticket(seed);
    let boot_check=format!("local BootMeta=gm(Sref);if ty(BootMeta)~=\"table\" or BootKey~={boot_key} or BootMeta[{boot_slot}]~=BootKey then return function(...) end end\n");
    let boot_check=inline_builtins(&boot_check,&bmap,"Sref");
    // A merged stage receives its transport slice inside the method. Evaluating
    // a slice in the constructor would reference the receiver before it exists.
    let stage_payload=if defer_stage {format!("Sref.{payload_field}={};\n",bundle.literal(lvl))}else{String::new()};
    let boot_entry = format!("{bootname}=function(Sref,BootKey)\n{boot_check}{stage_payload}__LF_BOOT_FLOW();\n{boot_body}end");
    entry_strs.push(boot_entry);
    entry_strs.extend(fn_entries.iter().map(|entry| {
        let entry = move_statics(entry, &static_map);
        inline_builtins(&entry, &bmap, "Sref")
    }));
    // Shuffle the root payload into a random slot inside the constructor (NEVER pinned to index 0!).
    if !defer_stage {entry_strs.push(format!("{payload_field}={}", bundle.literal(lvl)));}
    emit::Rng::new(seed ^ 0x3f8a_12cd_77b0_9e45).shuffle(&mut entry_strs);
    let out = wrap_outer_shell(&entry_strs, &bootname, seed);

    reserved_globals.push(bootname.clone());
    reserved_globals.extend(used_ids.into_iter().filter(|name| {
        !INTERNAL_NAMES2.contains(&name.as_str()) && !emit::LOCAL_NAMES.contains(&name.as_str())
    }));
    let out=out.replace(emit::RAW_PACKS_MARKER,&packs);
    if defer_stage {
        // stages::merge installs the single VM1 boot marker; retaining another
        // inside it would survive phase partitioning as a guest global call.
        let out=out.replace("__LF_BOOT_FLOW();","")
            .replace("__LF_SCRUB_TRANSPORT();",&format!("Sref.{payload_field}=nil;"));
        let out=crate::parser::unique_generated_locals(&out,seed).expect("protected stage bindings resolve");
        return (out,None,crate::output_syntax::Stats::default());
    }
    let (out,syntax)=crate::compact::runtime_options(&out,seed,modern).expect("generated root compaction");
    // Compaction already gives every binding an unambiguous identity. Rename
    // bindings only: the older textual pass also rewrites bare table keys.
    let out = crate::parser::rename_generated_locals(&out, seed, &reserved_globals)
        .expect("compacted VM bindings resolve");
    (crate::string_join::finish(&emit::style_runtime_strings(&out,seed)).expect("VM string joins"),external.then_some(envelope.text),syntax)
}

// ============================================================================
// Isolated VM1 Bootstrap Emitter (Format 5 with per-build magic & random cell_slot)
// ============================================================================

fn emit_bootstrap_inner(
    root: &Proto,
    seed: u64,
    roblox: bool,
    keys: &crate::crypto::BuildKeys,
    art: &[u8],
    defer_guard: bool,
) -> String {
    let mut flat = Vec::new();
    let main_index = emit::flatten(root, &mut flat);

    let cell_slot = ((emit::Rng::new(seed ^ 0x41ce_908b_37d2_6fa1).next() % 14) + 2) as usize;

    let mut rng = emit::Rng::new(seed ^ 0x51d2_a9f3_6c84_01bd);
    let mut hband: Vec<i64> = (40..=230).collect();
    rng.shuffle(&mut hband);
    let opnum: Vec<i64> = hband[..op::COUNT].to_vec();
    let decoy_keys: Vec<i64> = hband[op::COUNT..op::COUNT + 10].to_vec();
    let has_encstr = flat.iter().any(|fp| fp.proto.consts.iter().any(|c| matches!(c, Const::EncStr(_))));
    let (v1_op_sbox, _) = keys.vm1_sbox(0x5631_4f50);

    let mut ord_rng = emit::Rng::new(seed ^ 0x3c6e_f35f_7a21_90cd);
    let mut order: Vec<usize> = (0..flat.len()).collect();
    ord_rng.shuffle(&mut order);
    let mut old2new = vec![0usize; flat.len()];
    for (newpos, &old) in order.iter().enumerate() {
        old2new[old] = newpos;
    }
    let flat: Vec<emit::FlatProto> = order
        .iter()
        .map(|&old| emit::FlatProto {
            proto: flat[old].proto,
            children: flat[old].children.iter().map(|&c| old2new[c]).collect(),
        })
        .collect();
    let main_index = old2new[main_index];

    let mut globals: Vec<String> = Vec::new();
    let mut written: HashSet<String> = HashSet::new();
    for fp in &flat {
        for insn in &fp.proto.code {
            let (k, is_write) = match insn {
                crate::ir::Insn::GetGlobal { name, .. }
                | crate::ir::Insn::GetGlobalField { name, .. } => (*name, false),
                crate::ir::Insn::SetGlobal { name, .. } => (*name, true),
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
    extend_raw_globals(root,roblox,&mut globals);
    let gid: HashMap<String, usize> =
        globals.iter().enumerate().map(|(i, n)| (n.clone(), i + 1)).collect();

    let primary_key = keys.outer;
    let key = keys.vm1_cipher_key();
    let chain_seed = keys.instruction_stream_seed();
    // Per-column positional mask (m0 = 0, odd m1, random m2) keeps every instruction
    // byte masked in memory while preserving 17-byte LZ4 compressibility before XTEA-CTR + permute.
    let v1_code_mask: [u32; 3] = [
        0,
        ((chain_seed >> 8) & 127) * 2 + 1,
        (chain_seed & 255) | 1,
    ];
    let v1_scheme = emit::MaskScheme::Positional { m: v1_code_mask };

    let mut layout: Vec<usize> = (1..=17).collect();
    emit::Rng::new(seed ^ 0x2c71_aa05_93fd_1e6b).shuffle(&mut layout);
    let mut pf = [0usize; 18];
    for (idx, &phys) in layout.iter().enumerate() {
        pf[idx + 1] = phys;
    }

    let common: &[(&str, &str)] = &[
        ("bxor", "bit32.bxor"),
        ("lshift", "bit32.lshift"),
        ("rshift", "bit32.rshift"),
        ("rol", "bit32.lrotate"),
        ("ror", "bit32.rrotate"),
        ("band", "bit32.band"),
        ("bswap", "bit32.byteswap"),
        ("bnot", "bit32.bnot"),
        ("bext", "bit32.extract"),
        ("brep", "bit32.replace"),
        ("sbyte", "string.byte"),
        ("schar", "string.char"),
        ("ssub", "string.sub"),
        ("frz", "table.freeze"),
        ("isfrz", "table.isfrozen"),
        ("sel", "select"),
        ("srep", "string.rep"),
        ("sunpack", "string.unpack"),
        ("spack", "string.pack"),
        ("concat", "table.concat"),
        ("unpack", "table.unpack"),
        ("pack", "table.pack"),
        ("gfenv", "getfenv"),
        ("sm", "setmetatable"),
        ("gm", "getmetatable"),
        ("rg", "rawget"),
        ("nx", "next"),
        ("ty", "type"),
        ("er", "error"),
        ("sf", "setfenv"),
        ("dinfo","debug.info"),
        ("tnew", "table.create"),
    ];
    let io: Vec<(&str, String)> = vec![
            ("readu8", "buffer.readu8".into()),
            ("readu16", "buffer.readu16".into()),
            ("readu32", "buffer.readu32".into()),
            ("readf64", "buffer.readf64".into()),
            ("readstr", "buffer.readstring".into()),
            ("bfs", "buffer.fromstring".into()),
            ("bcreate", "buffer.create".into()),
            ("writeu8", "buffer.writeu8".into()),
            ("writeu32", "buffer.writeu32".into()),
            ("btostring", "buffer.tostring".into()),
            ("blen", "buffer.len".into()),
            ("bfill", "buffer.fill".into()),
            ("bcopy", "buffer.copy".into()),
        ];
    let builtins: Vec<(&str, String)> =
        common.iter().map(|&(a, b)| (a, b.to_string())).chain(io).collect();

    let mut bk_rng = emit::Rng::new(seed ^ 0x19ac_f2d6_55b0_7e41);
    let mut used_ids: HashSet<String> = HashSet::new();
    for n in INTERNAL_NAMES2.iter().chain(emit::LOCAL_NAMES) {
        used_ids.insert((*n).to_string());
    }
    let mut key_names = emit::NamePool::new();
    let mut gen_key = |rng: &mut emit::Rng, used: &mut HashSet<String>| key_names.next(rng, used);
    let bkeys: Vec<String> =
        builtins.iter().map(|_| gen_key(&mut bk_rng, &mut used_ids)).collect();
    let mut entry_strs: Vec<String> = Vec::new();
    for (i, (_, val)) in builtins.iter().enumerate() {
        entry_strs.push(format!("{}={}", bkeys[i], val));
    }
    let bmap: HashMap<&str, String> =
        builtins.iter().enumerate().map(|(i, (al, _))| (*al, format!(".{}", bkeys[i]))).collect();

    let static_consts: &[(&str, &str)] =
        &[("GTAB", "{}"), ("STAB", "{}"), ("PACK", "{}"), ("NoiseLedger", "{}")];
    let static_fns: &[&str] = &["xb", "dx", "unperm", "b64dec", "LOAD", "xk"];
    let structure_fields=std::array::from_fn(|_|gen_key(&mut bk_rng,&mut used_ids));
    let structure=crate::structure_key::install(&mut entry_strs,structure_fields,keys,seed,"V1Struct","bxor","rol");
    let inner_fields=std::array::from_fn(|_|gen_key(&mut bk_rng,&mut used_ids));
    let inner=crate::structure_key::install_inner(&mut entry_strs,inner_fields,keys,seed,"V1Inner","bxor","rol");
    let static_vars: &[&str] = &["B64", "b64map"];
    let mut sk_rng = emit::Rng::new(seed ^ 0x6c2f_a019_7bd3_e244);
    let ntot = (static_consts.len() + static_vars.len()) as i64;
    let mut spool: Vec<i64> = (200..=(200 + ntot * 6)).collect();
    sk_rng.shuffle(&mut spool);
    let mut static_map: Vec<(&str, String)> = Vec::new();
    let mut spi = 0usize;
    for (name, val) in static_consts {
        let k = spool[spi];
        spi += 1;
        static_map.push((name, format!("[{k}]")));
        entry_strs.push(format!("[{k}]={val}"));
    }
    for v in static_vars {
        let k = spool[spi];
        spi += 1;
        static_map.push((v, format!("[{k}]")));
    }
    for f in static_fns {
        let id = gen_key(&mut sk_rng, &mut used_ids);
        static_map.push((f, format!(":{id}")));
    }
    // Split VM1's 16-byte outer key into three random additive+XOR shares scattered in Sref and scrubbed after use.
    let wka_id = gen_key(&mut sk_rng, &mut used_ids);
    let wkb_id = gen_key(&mut sk_rng, &mut used_ids);
    let wkc_id = gen_key(&mut sk_rng, &mut used_ids);
    let mut literal_rng = emit::Rng::new(seed ^ 0x2146_538f_a4b7_7c91);
    let wka_suffix = format!("[{}]", emit::styled_lua_string(&wka_id, &mut literal_rng));
    let wkb_suffix = format!("[{}]", emit::styled_lua_string(&wkb_id, &mut literal_rng));
    let wkc_suffix = format!("[{}]", emit::styled_lua_string(&wkc_id, &mut literal_rng));
    static_map.push(("WkA", wka_suffix.clone()));
    static_map.push(("WkB", wkb_suffix.clone()));
    static_map.push(("WkC", wkc_suffix.clone()));
    let share_b:[u32;4]=std::array::from_fn(|_|literal_rng.next() as u32);
    let share_c:[u32;4]=std::array::from_fn(|_|literal_rng.next() as u32);
    let share_a:[u32;4]=std::array::from_fn(|i|(primary_key[i]^share_b[i]).wrapping_add(share_c[i]));
    let words=|k:&[u32;4]|format!("{{{}}}",k.iter().map(u32::to_string).collect::<Vec<_>>().join(","));
    entry_strs.push(format!("{wka_suffix}={}",words(&share_a)));
    entry_strs.push(format!("{wkb_suffix}={}",words(&share_b)));
    entry_strs.push(format!("{wkc_suffix}={}",words(&share_c)));
    // Scatter VM1's safeenv stdlib globals directly into Sref under encrypted numeric slot IDs
    // (no plaintext string-keyed StdEnv table, no ternary nil wrappers; scrubbed by LOAD).
    let (vm1_slot_map, vm1_slots) = assign_std_slots(&globals, &written, roblox, seed ^ 0x89c3_41f0_2a6d_e715);
    for (sid, gname) in &vm1_slots {
        entry_strs.push(format!("[{sid}]={gname}"));
    }
    used_ids.extend(static_map.iter().map(|(name, _)| (*name).to_string()));

    let mut out = String::new();
    let m_mask = (literal_rng.next() as u32) | 0x2143_6587;
    let _ = writeln!(out, "local MULTI=bxor({m_mask},{})", m_mask ^ 0xFFFF_FFFF);
    let helpers=emit::seeded_xtea_helpers(seed);
    let start=helpers.find("local function xk(").unwrap();
    let unperm_at=helpers.find("local function unperm(").unwrap();
    let helpers=helpers[start..unperm_at].replace("local function xk(s)","local function xk(a,b,c,d)")
        .replace("local k={}\n  for i=0,3 do local a,b,c,d=sbyte(s,i*4+1,i*4+4);k[i+1]=a+b*256+c*65536+d*16777216 end","local k={a,b,c,d}");
    out.push_str(&helpers);
    out.push_str(
        "local function unperm(s,seed)\n  if #s>67108896 then return end\n  local n=#s;if n==0 then return \"\" end\n  local p=bcreate(n*4)\n  local ru32,wu32,wu8,sb,X,L,R=readu32,writeu32,writeu8,sbyte,bxor,lshift,rshift\n  for i=0,n-1 do wu32(p,i*4,i) end\n  local st=seed;if st<1 then st=1 end\n  for i=n-1,1,-1 do\n    st=X(st,L(st,13));st=X(st,R(st,17));st=X(st,L(st,5))\n    local j=st%(i+1);local io,jo=i*4,j*4\n    local pi,pj=ru32(p,io),ru32(p,jo)\n    wu32(p,io,pj);wu32(p,jo,pi)\n  end\n  local out=bcreate(n)\n  for i=0,n-1 do wu8(out,ru32(p,i*4),sb(s,i+1)) end\n  bfill(p,0,0);local res=btostring(out);bfill(out,0,0);return res\nend\n",
    );
    let v1_ph_salt = (emit::Rng::new(seed ^ 0x62a9_14e7_80cd_3b51).next() as u32) | 1;
    out.push_str(&structure.source);
    out.push_str("local V1StructSchedule=frz(xk(V1Struct0,V1Struct1,V1Struct2,V1Struct3))\n");
    out.push_str(&inner.source);
    out.push_str("local V1InnerSchedule=frz(xk(V1Inner0,V1Inner1,V1Inner2,V1Inner3))\nlocal function V1ImportDecode(Data,Offset,Length,Id)\nlocal A,B=xb(1227967793,Id,V1InnerSchedule);local C,D=xb(1227967794,Id,V1InnerSchedule)\nlocal Schedule=xk(A,B,C,D);A,B,C,D=nil,nil,nil,nil\nlocal Value=dx(readstr(Data,Offset,Length),Id,Schedule)\nfor I=1,64 do Schedule[I]=nil end;Schedule=nil;return Value\nend\n");
    let _ = writeln!(
        out,
        "local Ok0,Ok1,Ok2,Ok3=bxor((WkA[1]-WkC[1])%4294967296,WkB[1]),bxor((WkA[2]-WkC[2])%4294967296,WkB[2]),bxor((WkA[3]-WkC[3])%4294967296,WkB[3]),bxor((WkA[4]-WkC[4])%4294967296,WkB[4])\n\
         local BaseSchedule=xk(Ok0,Ok1,Ok2,Ok3)\n\
         local Mix0,Mix1=xb(bxor(Ok0,V1Struct0),bxor(Ok1,V1Struct1),V1StructSchedule)\n\
         local Mix2,Mix3=xb(bxor(Ok2,V1Struct2),bxor(Ok3,V1Struct3),BaseSchedule)\n\
         for I=1,64 do BaseSchedule[I]=nil end;BaseSchedule=nil\n\
         Ok0,Ok1,Ok2,Ok3=Mix0,Mix1,Mix2,Mix3;Mix0,Mix1,Mix2,Mix3=nil,nil,nil,nil\n\
         local OuterKey=xk(Ok0,Ok1,Ok2,Ok3)\n\
         local V1KeyMask=band(bxor(Ok0,Ok2,{v1_ph_salt}),4194303)\n\
         Ok0,Ok1,Ok2,Ok3=nil,nil,nil,nil\n\
         V1Struct0,V1Struct1,V1Struct2,V1Struct3,V1StructSchedule=nil,nil,nil,nil,nil\n\
         for i=1,4 do WkA[i]=nil;WkB[i]=nil;WkC[i]=nil end;WkA=nil;WkB=nil;WkC=nil"
    );
    out.push_str(
        "local function v1mac(buf,k,h0,h1,n)\n\
  h0,h1=xb(bxor(h0,n),bxor(h1,1513920225),k)\n\
  local full=n-n%8\n\
  for i=0,full-1,8 do h0,h1=xb(bxor(h0,readu32(buf,i)),bxor(h1,readu32(buf,i+4)),k) end\n\
  if full<n then\n\
    local p0,p1=0,0\n\
    for j=0,n-full-1 do local b=readu8(buf,full+j);if j<4 then p0=p0+b*(2^(j*8)) else p1=p1+b*(2^((j-4)*8)) end end\n\
    h0,h1=xb(bxor(h0,p0),bxor(h1,p1),k)\n\
  end\n\
  return h0,h1\n\
end\n",
    );
    let v1_nonce = keys.outer_nonce;
    let _ = writeln!(
        out,
        "local function BuildV1SBox(Dom,WantInv)\n\
  local Sb,Inv={{}},{{}}\n\
  for I=0,255 do Sb[I]=I end\n\
  local K0,K1=xb(Dom,{v1_nonce},OuterKey)\n\
  local K2,K3=xb(bxor(Dom,1437217740),{v1_nonce},OuterKey)\n\
  local Dk=xk(K0,K1,K2,K3)\n\
  local Hi,Blk=0,0\n\
  for I=255,1,-1 do\n\
    local Rv\n\
    if (255-I)%2==0 then Rv,Hi=xb(bxor({v1_nonce},Dom),Blk,Dk);Blk=Blk+1 else Rv=Hi end\n\
    local J=Rv%(I+1)\n\
    Sb[I],Sb[J]=Sb[J],Sb[I]\n\
  end\n\
  for I=1,4 do Dk[I]=nil end\n\
  if WantInv then for I=0,255 do Inv[Sb[I]]=I end;return frz(Inv) end\n\
  return frz(Sb)\n\
end\n\
local V1OpSBox=BuildV1SBox(1446072144,false)\n\
local V1InvCSBox=BuildV1SBox(1446069075,true)\n\
BuildV1SBox=nil"
    );
    if has_encstr {
        out.push_str(&crate::crypto::aes128_ctr_luau(
            "V1AesCtr",
            "bxor",
            "lshift",
            "rshift",
            "band",
            "readu8",
            "writeu8",
        ));
    }
    let payload_alpha = emit::payload_alphabet(seed);
    out.push_str(&emit::b64dec_block_buf(&payload_alpha, Some(&mut literal_rng)));

    let mut str_rng = emit::Rng::new(seed ^ 0x2bd4_77e1_90ac_3f56);
    let serialized = emit::serialize_program_slotted(
        &flat,
        &opnum,
        &gid,
        &globals,
        &written,
        &v1_scheme,
        keys,
        true,
        &vm1_slot_map,
    );
    let blob_raw = crate::package::wrap_art(serialized, keys, main_index, root.raw_packs.len(), false, &[]);
    let mut blob = crate::lz4::compress(&blob_raw);
    let mut v1_mac_rng = emit::Rng::new(seed ^ 0x5c3a_81f4_e290_b76d);
    let v1_iv0 = v1_mac_rng.next() as u32;
    let v1_iv1 = v1_mac_rng.next() as u32;
    let v1_tag = emit::xtea_cbc_mac(&blob, &key, v1_iv0, v1_iv1);
    blob.extend_from_slice(&v1_tag);
    str_rng.next();
    let nonce = keys.outer_nonce;
    let ct = emit::xtea_ctr(&blob, &key, nonce);
    let pseed = (str_rng.next() as u32) | 1;
    let permuted = emit::permute(&ct, pseed);
    let mut first_decode=Vec::with_capacity(art.len()+permuted.len());
    first_decode.extend_from_slice(art);first_decode.extend_from_slice(&permuted);
    let b64 = emit::encode_b64(&first_decode, &payload_alpha);
    let strip_art=if art.is_empty(){String::new()}else{format!("PAY=ssub(PAY,{});",art.len()+1)};
    out.push_str(&crate::lz4::luau_decompressor(
        "V1Lz4", "blen", "readu8", "readu16", "readu32", "writeu8", "bcreate", "bcopy", "bfill", "rshift", "band",
    ));
    // Bundle::new extracts `[==[{b64}]==]` from this exact local decoder assignment.
    let _ = writeln!(
        out,
        "local Guard={{}}\nlocal PAY=b64dec([==[{b64}]==]);if not PAY then return function(...) end end\n{strip_art}PAY=unperm(PAY,{pseed});if not PAY then return function(...) end end\nPAY=dx(PAY,{nonce},OuterKey);if not PAY then return function(...) end end\nPAY=bfs(PAY)\nlocal V1Len=blen(PAY)-8;if V1Len<1 then bfill(PAY,0,0);return function(...) end end\nlocal V1M0,V1M1=v1mac(PAY,OuterKey,{v1_iv0},{v1_iv1},V1Len)\nif V1M0~=readu32(PAY,V1Len) or V1M1~=readu32(PAY,V1Len+4) then bfill(PAY,0,0);return function(...) end end\nlocal V1Trim=bcreate(V1Len);bcopy(V1Trim,0,PAY,0,V1Len);bfill(PAY,0,0);PAY=V1Lz4(V1Trim);V1Trim=nil;V1Lz4=nil;v1mac=nil;if not PAY or blen(PAY)<35 then return function(...) end end"
    );
    let loader = crate::package::loader_art(
        &opnum,
        &v1_scheme,
        keys,
        main_index,
        root,
        &pf,
        false, // payload storage is a buffer on both targets
        seed,
        0,
    );
    assert_eq!(loader.matches("local val=readstr(b,o,len)").count(),1,"VM1 import reader changed");
    assert_eq!(loader.matches("local function LOAD(b,SlotSrc)").count(),1,"VM1 loader parameters changed");
    let loader=loader.replace("local val=readstr(b,o,len)","local val=V1ImportDecode(b,o,len,j)")
        .replace("local function LOAD(b,SlotSrc)","local function LOAD(b,SlotSrc,V1ImportDecode)");
    let loader=if crate::guestenv::live_globals(root){crate::guestenv::live_loader(loader)}else{loader};
    out.push_str(&remap_proto_fields(&loader, &pf));
    out.push_str(
        "local PROTOS;PROTOS,PAY = LOAD(PAY,Sref,V1ImportDecode);V1ImportDecode=nil\nif not PROTOS then return function(...) end end\n",
    );
    out.push_str("for i=1,#OuterKey do OuterKey[i]=nil end\nOuterKey=nil\n");

    let mut reserved_globals = globals.clone();
    let packs = emit::prepare_raw_packs_scoped(root, &mut out, &mut reserved_globals, seed, cell_slot);
    let packs=native_root_reads(packs,root,roblox,&gid,&static_map,&mut entry_strs);

    let mut decoy_rng = emit::Rng::new(seed ^ 0x8c53_13a9_5dc2_8ff1);
    let mut decoys = Vec::new();
    let decoy_bodies = decoy_bodies();
    for &opcode in &decoy_keys {
        let root_key = gen_key(&mut decoy_rng, &mut used_ids);
        let body = apply_cell_slot(&decoy_bodies[(decoy_rng.next() as usize)%decoy_bodies.len()], cell_slot);
        let entry = format!("{root_key}=function(Sref,{DECOY_PARAMS}) {} end",wrap_reg_indices(&body));
        entry_strs.push(inline_builtins(&move_statics(&entry, &static_map), &bmap, "Sref"));
        decoys.push((opcode, root_key));
    }
    let scratch_key = String::new();
    used_ids.extend(bmap.keys().map(|name| (*name).to_string()));
    let mut op_seq = 0usize;
    let mut next_operand = || {
        op_seq += 1;
        format!("__LnxOp{op_seq}")
    };
    let mut operand_names: HashMap<i64, [String; 4]> = HashMap::new();
    for &opcode in &hband {
        operand_names.insert(opcode, std::array::from_fn(|_| next_operand()));
    }
    let used_ops: HashSet<usize> = flat.iter().flat_map(|fp| fp.proto.code.iter().map(|insn| {
        let wire=emit::serialize(insn, &opnum, &fp.proto.consts, &gid)[0];
        opnum.iter().position(|&id| id==wire).unwrap()
    })).collect();
    let v1_seal_salt = (emit::Rng::new(seed ^ 0x62f9_1a4c_83e0_7d5b).next() as u32) | 1;
    let _ = writeln!(out, "local V1Seal,V1Seq,V1Ticket=bxor({v1_seal_salt},#PROTOS),0,nil");
    out.push_str(&crate::execution::bootstrap_owners(main_index+1));
    out.push_str("local V1KeyBank=sm({},{__mode=\"k\"})\n");
    let run_body = emit_vm_bootstrap(
        &opnum,
        &decoys,
        &scratch_key,
        &operand_names,
        chain_seed,
        seed,
        &pf,
        roblox,
        keys,
        flat.len(),
        cell_slot,
        &used_ops,
        &v1_op_sbox,
        has_encstr,
        gid.contains_key("getfenv"),
        crate::guestenv::live_globals(root),
    );
    out.push_str(&run_body);
    out.push_str("__LF_STAGE_ENV(RUN,Guard)\nV1BindCore(RUN)\n");
    let _ = writeln!(
        out,
        "local V1EntryUp={{}};local function VmEntry(...) if Guard[1] then return end;V1Seq=(V1Seq+1)%4294967296;V1Ticket=bxor(V1Seal,V1Seq,PROTOS[{m}][{pf17}]);return RUN(GTAB,PROTOS[{m}],PROTOS[{m}],V1EntryUp,pack(...),PROTOS,PAY,Guard,nil) end;__LF_STAGE_ENV(VmEntry,Guard);V1RegisterEntry(VmEntry,V1EntryUp);return VmEntry",
        m = main_index + 1,
        pf17 = pf[17],
    );

    let bootname = {
        let mut r = emit::Rng::new(seed ^ 0x1bd9_44a2_7f30_6ce1);
        gen_key(&mut r, &mut used_ids)
    };
    let (boot_body, fn_entries) = hoist_static_fns(&out, &static_map);
    let boot_body = move_statics(&boot_body, &static_map);
    let boot_body = inline_builtins(&boot_body, &bmap, "Sref");
    let (boot_slot,boot_key)=boot_ticket(seed^0x1234_5678);
    let boot_check=format!("local BootMeta=gm(Sref);if ty(BootMeta)~=\"table\" or BootKey~={boot_key} or BootMeta[{boot_slot}]~=BootKey then return function(...) end end\n");
    let boot_check=inline_builtins(&boot_check,&bmap,"Sref");
    let boot_entry = format!("{bootname}=function(Sref,BootKey)\n{boot_check}{boot_body}end");
    entry_strs.push(boot_entry);
    entry_strs.extend(fn_entries.iter().map(|entry| {
        let entry = move_statics(entry, &static_map);
        inline_builtins(&entry, &bmap, "Sref")
    }));
    emit::Rng::new(seed ^ 0x3f8a_12cd_77b0_9e45).shuffle(&mut entry_strs);
    let out = wrap_outer_shell(&entry_strs, &bootname, seed ^ 0x1234_5678);

    reserved_globals.push(bootname.clone());
    reserved_globals.extend(used_ids.into_iter().filter(|name| {
        !INTERNAL_NAMES2.contains(&name.as_str()) && !emit::LOCAL_NAMES.contains(&name.as_str())
    }));
    let out=out.replace(emit::RAW_PACKS_MARKER,&packs);
    if !defer_guard && out.contains(crate::guestenv::MARKER) {
        let out=crate::compact::runtime(&out,seed).expect("standalone VM1 scoped environment gates");
        let out=crate::parser::rename_generated_locals(&out,seed,&reserved_globals).expect("VM1 gate bindings");
        return crate::string_join::finish(&emit::style_runtime_strings(&out,seed)).expect("VM1 string joins");
    }
    let out=if defer_guard {out} else {
        // Standalone VM1 fixtures still need working guards before root merge.
        // Resolve markers without reprinting or styling the payload string.
        let key="__StageGuard";
        let source=format!("{key}=function(Sref,f,g) local function flag() g[1]=true end;sf(f,sm({{}},{{__index=flag,__newindex=flag,__metatable=\"The metatable is locked\"}}));return f end,");
        let source=inline_builtins(&source,&bmap,"Sref");
        out.replacen("return setmetatable({",&format!("return setmetatable({{{source}"),1)
            .replace(crate::envguard::VM_MARKER,&format!("Sref:{key}"))
            .replace(crate::envguard::NATIVE_MARKER,&format!("Sref:{key}"))
    };
    // Keyed guest calls use conditional expressions. The binding-aware parser
    // preserves their lexical scope; the legacy block scanner counts them as
    // statement `if` blocks and can join unrelated function terminators.
    let out=crate::parser::unique_generated_locals(&out,seed).expect("VM1 generated bindings resolve");
    let out=emit::style_runtime_strings(&out,seed);
    if defer_guard {out}else{crate::string_join::finish(&out).expect("VM1 string joins")}
}

const INTERNAL_NAMES2: &[&str] = &[
    "bxor", "lshift", "rshift", "band", "sbyte", "schar", "concat", "unpack", "pack", "MULTI",
    "W", "xb", "dx", "unperm", "PAY", "LOAD", "GTAB", "STAB", "PROTOS", "PACK", "RUN",
    "R", "K", "RET", "pc", "op", "top", "ins", "base", "co", "upvals", "va2", "vn",
    "proto", "child", "np", "nt", "ns", "va", "nr", "H", "B", "jnl", "jnk",
    "OPC", "OPA", "OPB", "OPC2", "OPD", "ensure", "PH", "HS", "Xnz", "Xnw", "Xni",
    "getK", "PI", "VmMask", "VmOpKey", "Ck", "tnew", "tclear", "tmove",
    "MAP", "ms", "JK", "PD", "PE", "b64dec", "B64", "b64map",
    "readu8", "readu16", "readu32", "readf64", "readstr", "bfs", "bcreate", "writeu8",
    "gfenv", "sm", "gm", "rg", "nx", "ty", "er", "sf", "Sref",
    "BAIT", "RfI", "Sh", "NoiseLedger", "NextPc", "RawPc", "VmPcKey", "VmOpStride", "vpc",
    "acc", "args", "argc", "bits", "ci", "clen", "cnt", "ct", "dd", "de", "env", "fi",
    "first", "fn", "im", "it", "kind", "len", "lim", "mt", "name", "off", "ob", "out",
    "parts", "pos", "res", "st", "tag", "tmp", "ud", "ups", "val", "wr", "a2", "c2", "d2",
    "u8", "u16", "u32", "Dz", "Xnk", "VFrame", "VmRow", "unweave", "ssub",
    "BootKey", "BootMeta", "EnvFlag", "VmEnv", "VmEntry", "VM2Core", "Done", "Bs", "Bi", "Bw", "VmSmcKey", "KMask", "FmtB", "uchar",
    "BuildV1SBox", "V1OpSBox", "V1InvCSBox", "V1AesCtr", "AesS", "V1StrPool", "V1Buf", "V1Key",
    "V1Route", "V1Pool", "V1Slot", "V1Mode", "V1Col", "V1State", "V1Hash", "V1M",
    "ek0", "ek1", "ek2", "ek3", "ak0", "ak1", "ak2", "ak3",
    "LayerSeal", "WireBias", "ClosureMeta", "NumBank", "NumSites", "VmCr", "VmNv", "VmFn", "VmRec",
    "vcreate", "vdot", "Vcr", "Vdot", "HexW3", "HexW1", "W85", "VmNm", "VmVecMask", "VmOpVec", "VmWide", "Vd", "Vw",
    "V1Seal", "V1Seq", "V1Ticket", "V1Tk", "V1Len", "V1M0", "V1M1", "V1Trim", "v1mac", "WkC",
    "PVault", "PvPi", "PvB", "PvS", "PvSeal", "PvRow", "PvEnt", "PvSrc", "PvOff", "PvLen", "PvClen", "PvPlen",
    "PvCt", "PvM0", "PvM1", "PvDec", "PvBuf", "PvK0", "PvK1", "PvK2", "PvK3", "PvC0", "PvC1",
    "PvNonce", "PvIv0", "PvIv1", "PvE", "PvF", "PvG", "PvH", "PvKey", "PvSt", "PXt0", "PXt1", "PXt",
    "CapsulePermit", "PrepareCapsule", "RewriteEpochs", "ReEpoch", "ReKey", "ReadyBlocks", "BlockPlans",
    "FetchK", "FKi", "FAcc", "FStr", "FSt", "RetireStr", "ResolveBr", "BTok",
    "swaps", "copied", "step", "Byte", "WriteWord", "WriteByte",
];

fn store_mode(dst: &str, expr: &str, direct: bool) -> String {
    if direct {
        format!("R[{dst}][@CS@]={expr}")
    } else {
        format!("do local c2=R[{dst}];c2[@CS@]={expr} end")
    }
}

fn store(dst: &str, expr: &str, rng: &mut emit::Rng) -> String {
    store_mode(dst, expr, rng.next() % 2 == 0)
}

fn opaque_false(rng: &mut emit::Rng) -> String {
    opaque_false_on(rng, "JK")
}

/// Varied always-false predicates over a 16-bit non-negative integer `state`.
fn opaque_false_on(rng: &mut emit::Rng, state: &str) -> String {
    match rng.next() % 5 {
        0 => format!("{state}*({state}+1)%2>=1"),
        1 => {
            let n = (rng.next() % 17 + 3) as i64;
            format!("{state}%{n}>={n}")
        }
        2 => format!("{state}*{state}<0"),
        3 => {
            let k = (rng.next() % 31 + 5) as i64;
            format!("({state}+{k})%{k}<0")
        }
        _ => format!("({state}*2+1)%2==0"),
    }
}

const DECOY_PARAMS: &str = "R,MAP,W,getK,upvals,a,b,c,top,pc";

fn decoy_bodies() -> [String; 16] {
    [
        crate::native::sealed!("W(a,R[b][@CS@]+R[c][@CS@])"),
        crate::native::sealed!("W(a,R[b][@CS@]*R[c][@CS@])"),
        crate::native::sealed!("R[a][@CS@]=R[b][@CS@]-R[c][@CS@]"),
        crate::native::sealed!("R[a][@CS@]=R[b][@CS@]//R[c][@CS@]"),
        crate::native::sealed!("W(a,R[b][@CS@]%R[c][@CS@])"),
        crate::native::sealed!("W(a,(R[b][@CS@]<R[c][@CS@]))"),
        crate::native::sealed!("W(a,(R[c][@CS@]>R[b][@CS@]))"),
        crate::native::sealed!("W(a,(R[b][@CS@]==R[c][@CS@]))"),
        crate::native::sealed!("R[a][@CS@]=-R[b][@CS@]"),
        crate::native::sealed!("W(a,#R[b][@CS@])"),
        crate::native::sealed!("R[a][@CS@]=R[b][@CS@][R[c][@CS@]]"),
        crate::native::sealed!("do local t=R[a][@CS@];t[R[b][@CS@]]=R[c][@CS@] end"),
        crate::native::sealed!("W(a,upvals[b+1][@CS@])"),
        crate::native::sealed!("W(a,getK())"),
        crate::native::sealed!("do local f=a;local fn=R[f][@CS@];W(a,fn) end"),
        crate::native::sealed!("do top=a+b;pc=c end"),
    ]
}

fn big_decoy(
    rng: &mut emit::Rng,
    key: &str,
    methods: [&str; 3],
    duplicate_second: bool,
    bodies: &[String],
    cell_slot: usize,
) -> Vec<String> {
    let n = (rng.next() % 3 + 4) as usize;
    let mut states = Vec::with_capacity(n);
    while states.len() < n {
        let state = rng.next() % 65535 + 1;
        if !states.contains(&state) {
            states.push(state);
        }
    }
    let mut root = format!(
        "{key}=function(Sref,{DECOY_PARAMS})\n  local Dz={}\n  while true do\n",
        states[0],
    );
    let mut entries = Vec::with_capacity(methods.len() + 1);
    let mut order: Vec<usize> = (0..n).collect();
    rng.shuffle(&mut order);
    let mut branches = Vec::with_capacity(n);
    for &index in &order {
        let state = states[index];
        let op = apply_cell_slot(&bodies[(rng.next() as usize) % bodies.len()], cell_slot);
        let op = wrap_reg_indices(&op);
        let mut branch = String::new();
        if let Some(method) = methods.get(index) {
            let duplicate = if index == 0 || (index == 1 && duplicate_second) { "Sref," } else { "" };
            let method_body = cover_dispatch_block(rng, &format!("{op}\n  return Dz"));
            entries.push(format!(
                "{method}=function(Sref,{duplicate}{DECOY_PARAMS},Dz)\n{method_body}\nend"
            ));
            let next = states[index + 1];
            let _ = writeln!(branch, "Dz=Sref:{method}({duplicate}{DECOY_PARAMS},{next})");
            if index == 0 {
                branch.push_str("continue\n");
            }
        } else {
            let _ = writeln!(branch, "{op}");
            if let Some(next) = states.get(index + 1) {
                let _ = writeln!(branch, "Dz={next}");
            } else {
                branch.push_str("break\n");
            }
        }
        branches.push((state as i64, cover_dispatch_block(rng, &branch)));
    }
    build_range_dispatch(&mut root, "Dz", &branches, "break", 4, rng);
    root.push_str("  end\nend");
    entries.push(root);
    entries
}

fn xtea_round(key: &str) -> String {
    xtea_round_at("Xnz", "Xnw", key)
}

fn xtea_round_at(left: &str, right: &str, key: &str) -> String {
    format!(
        "{left}=({left}+bxor(lshift({right},4)+{right},rshift({right},5)+{key}))%4294967296;\
         {right}=({right}+bxor({left},lshift({left},3)))%4294967296"
    )
}

fn xtea_noise(rng: &mut emit::Rng, method: Option<&str>) -> String {
    let rounds = rng.next() % 2 + 1;
    let first = rng.next() % 12 + 1;
    let second = (first + rng.next() % 11) % 12 + 1;
    let left = format!("NoiseLedger[{first}]");
    let right = format!("NoiseLedger[{second}]");
    let seed0 = rng.next() as u32;
    let seed1 = rng.next() as u32;
    let s0 = match rng.next() % 3 {
        0 => seed0.to_string(),
        1 => format!("bxor({left} or {seed0},{seed1})"),
        _ => format!("(({left} or {seed0})+{seed1})%4294967296"),
    };
    let k0 = match rng.next() % 2 {
        0 => seed1.to_string(),
        _ => format!("bxor({right} or {seed1},{seed0})"),
    };
    let k1 = (rng.next() as u32) as i64;
    let key = format!("local Xnk={k1}");
    let collect = match rng.next() % 3 {
        0 => format!("{left},{right}=Xnz,Xnw"),
        1 => format!("{right}=Xnw;{left}=Xnz"),
        _ => format!("{left}=bxor(Xnz,Xnw);{right}=(Xnz+Xnw)%4294967296"),
    };
    if let Some(method) = method {
        let mix = rng.next() % 8192 + 1;
        let advance = rng.next() % 8192 + 8193;
        let branches = vec![
            (mix as i64, format!("Xnz,Xnw=Sref:{method}(Xnz,Xnw,Xnk);Dz={advance};continue")),
            (advance as i64, format!("Xni=Xni-1;if Xni<1 then break end;Dz={mix}")),
        ];
        let mut dispatch = String::new();
        build_range_dispatch(&mut dispatch, "Dz", &branches, "break", 10, rng);
        format!(
            "do\n        {key}\n        local Xnz,Xnw,Xni,Dz={s0},{k0},{rounds},{mix}\n        while true do\n{dispatch}\n        end\n        {collect}\n      end"
        )
    } else {
        let shape = rng.next() % 5;
        if shape == 4 {
            let round = xtea_round_at(&left, &right, "Xnk");
            return format!(
                "do {key};{left}={s0};{right}={k0};for Xni=1,{rounds} do {round} end end"
            );
        }
        let round = xtea_round("Xnk");
        let work = match shape {
            0 => (0..rounds).map(|_| round.clone()).collect::<Vec<_>>().join(";"),
            1 => format!("for Xni={rounds},1,-1 do {round} end"),
            2 => format!("local Xni={rounds};while Xni>0 do {round};Xni=Xni-1 end"),
            _ => format!("local Xni=0;repeat {round};Xni=Xni+1 until Xni>={rounds}"),
        };
        format!("do {key};local Xnz={s0};local Xnw={k0};{work};{collect} end")
    }
}

fn cover_dispatch_block(rng: &mut emit::Rng, body: &str) -> String {
    cover_dispatch_block_mode(rng, body, false)
}

/// Main-VM-only removal of decorative arithmetic covers. Their u16 predicates
/// are identities, and NoiseLedger is used only by other decorative covers.
/// Keep the RNG transcript so ISA/layout choices are not changed accidentally.
/// VM1, boot helpers, real state guards and every cipher use the original path.
fn main_dispatch_cover(rng:&mut emit::Rng,body:&str)->String {
    let _=cover_dispatch_block_mode(rng,"",true);
    body.to_owned()
}

fn cover_dispatch_block_mode(rng: &mut emit::Rng, body: &str, compact: bool) -> String {
    let left = rng.next() as u32;
    let right = rng.next() as u32;
    let slot = rng.next() % 12 + 1;
    let initialize = match rng.next() % 5 {
        0 => format!("local jnk=({left}+{right})%65536"),
        1 => format!("local jnk=bxor(NoiseLedger[{slot}] or {left},{right})%65536"),
        2 => format!("local jnk=band({left},65535);jnk=bxor(jnk,band({right},65535))"),
        3 => format!("local jnk=(NoiseLedger[{slot}] or {left})%65536"),
        _ => format!("local jnk=({left}-{right})%65536"),
    };
    let guard = opaque_false_on(rng, "jnk");
    let noise = if compact {
        let salt = rng.next() as u32;
        format!("jnk=bxor(jnk*17,jnk//32+{salt})%65536;NoiseLedger[{slot}]=jnk")
    } else {
        xtea_noise(rng, None)
    };
    let increment = rng.next() % 65535 + 1;
    let factor = rng.next() % 65535 + 1;
    let hi = rng.next() % 128 + 128;
    let lo = rng.next() % 64 + 1;
    let mut bait = match rng.next() % 3 {
        0 => format!("for jnl={hi},{lo} do jnk=(jnk*{factor}+{increment})%65536;continue end"),
        1 => format!("while jnk<0 do jnk=bxor(jnk,{increment});continue end"),
        _ => format!("repeat jnk=(jnk+{increment})%65536;if jnk<0 then continue end until true"),
    };
    if compact {
        bait.push('\n');
        bait.push_str(&xtea_noise(rng, None));
    }
    let hi_bound = 65536 + (rng.next() % 1024);
    let lo_bound = -((rng.next() % 1024) as i64 + 1);
    let high=format!("jnk<{hi_bound}");let low=format!("jnk>{lo_bound}");
    let (outer,inner)=if rng.next()&1==0 {(high,low)}else{(low,high)};
    // Original: outer -> inner -> !guard, with the same bait on either
    // inner failure. `and` preserves that exact order, including errors and
    // short circuits, while emitting the bait just once. Outer failure still
    // does nothing. This removes no check, cipher work, or failure behavior.
    format!("do\n  {initialize}\n  {noise}\n{}\nend",cover_gate(&outer,&inner,&guard,body,&bait))
}

fn cover_gate(outer:&str,inner:&str,guard:&str,body:&str,bait:&str)->String {
    format!("if {outer} then if ({inner}) and not ({guard}) then\n{body}\nelse\n{bait}\nend end")
}

fn dead_bodies() -> [String; 14] {
    [
        crate::native::sealed!("R[a][@CS@]=R[b][@CS@]+R[c][@CS@]"),
        crate::native::sealed!("W(a,R[b][@CS@]-R[c][@CS@])"),
        crate::native::sealed!("R[a][@CS@]=R[b][@CS@]*R[c][@CS@]"),
        crate::native::sealed!("W(a,R[b][@CS@]%R[c][@CS@])"),
        crate::native::sealed!("R[a][@CS@]=R[b][@CS@][R[c][@CS@]]"),
        crate::native::sealed!("W(a,(R[b][@CS@]<R[c][@CS@]))"),
        crate::native::sealed!("R[a][@CS@]=-R[b][@CS@]"),
        crate::native::sealed!("W(a,#R[b][@CS@])"),
        crate::native::sealed!("top=a+b"),
        crate::native::sealed!("vpc=b+c"),
        crate::native::sealed!("R[a][@CS@]=getK()"),
        crate::native::sealed!("W(a,upvals[b+1][@CS@])"),
        crate::native::sealed!("R[a][@CS@]=R[b][@CS@]..R[c][@CS@]"),
        crate::native::sealed!("do local t=R[a][@CS@];t[R[b][@CS@]]=R[c][@CS@] end"),
    ]
}

fn dead_block(rng: &mut emit::Rng, pool: &[String], cell_slot: usize) -> (String, String) {
    let n = (rng.next() % 11 + 16) as usize;
    let guard = opaque_false(rng);
    let mut statements: Vec<&str> = (0..n)
        .map(|_| pool[(rng.next() as usize) % pool.len()].as_str())
        .collect();
    rng.shuffle(&mut statements);
    let mut s = String::new();
    for statement in statements {
        let st = apply_cell_slot(statement, cell_slot);
        let _ = writeln!(s, "        {st};");
    }
    (guard, s)
}

/// Generate a polymorphic handler body for `(ir_op, variant)` in Format 7.
/// `variant` (0 vs 1) differentiates split opcodes so two wire IDs for the same
/// IR operation have distinct Luau implementations, store styles, and expression shapes.
fn handler_body_v7(ir_op: usize, variant: u8, poly: &mut emit::Rng) -> String {
    // VM3 uses a flat register window; captured locals get descriptors only
    // when a closure actually captures them. VM1 retains its separate cells.
    let direct = true;
    let mir = |p: &mut emit::Rng, x: &str, y: &str| {
        if (p.next() % 2 == 0) ^ (variant == 1) { x.to_string() } else { y.to_string() }
    };
    let set_pc = |target: &str| format!("VState=({target})+VmPcKey");
    match ir_op {
        op::MOVE => store_mode("a", "R[b][@CS@]", direct),
        op::LOADNIL => store_mode("a", "nil", direct),
        op::LOADBOOL => {
            let expr = if direct { "(b>=1 and b<2)" } else { "(b<2 and b>=1)" };
            store_mode("a", expr, direct)
        }
        op::DEBUGINFO=>"do local F,N=R[a][@CS@],getK();if F==dinfo then W(a,function(Q,O,...)if Q==1 and O=='n' then return N end;if Bty(Q)==TyNu then Q=Q+1 end;return F(Q,O,...) end) end end".into(),
        op::LOADK => store_mode("a", "getK()", direct),
        op::GETGLOBAL => store_mode("a", "GTAB[b]", direct),
        op::SETGLOBAL => "STAB[a](R[b][@CS@])".into(),
        op::GETUPVAL => store_mode("a", "upvals[b+1][@CS@]", direct),
        op::SETUPVAL => "upvals[a+1][@CS@]=R[b][@CS@]".into(),
        op::NEWTABLE => store_mode("a", "{}", direct),
        op::GETINDEX => store_mode("a", "R[b][@CS@][R[c][@CS@]]", direct),
        op::SETINDEX => {
            if variant == 0 {
                "R[a][@CS@][R[b][@CS@]]=R[c][@CS@]".into()
            } else {
                "do local t=R[a][@CS@];local k=R[b][@CS@];t[k]=R[c][@CS@] end".into()
            }
        }
        op::GETFIELD => store_mode("a", "R[b][@CS@][getK()]", direct),
        op::SETFIELD => {
            if variant == 0 {
                "R[a][@CS@][getK()]=R[c][@CS@]".into()
            } else {
                "do local t=R[a][@CS@];t[getK()]=R[c][@CS@] end".into()
            }
        }
        op::SETLIST => "do local t=R[a][@CS@];local s=b;local cnt=c;local fi=d;local e=(cnt>=MULTI) and top or (s+cnt);for i=s,e-1 do t[fi+i-s]=R[i][@CS@] end end".into(),
        op::SELF => "do local ob=R[b][@CS@];W(a+1,ob);W(a,ob[getK()]) end".into(),
        op::CONCAT => "do local acc=R[c][@CS@];for i=c-1,b,-1 do acc=R[i][@CS@]..acc end W(a,acc) end".into(),
        op::JMP => set_pc("a"),
        op::TESTJMP => {
            if variant == 0 {
                format!("do PH=R[a][@CS@];local tr=(PH~=nil and PH~=false);if tr==(b>=1 and b<2) then {} end end", set_pc("c"))
            } else {
                format!("do PH=(not not R[a][@CS@]);if PH==(b<2 and b>=1) then {} end end", set_pc("c"))
            }
        }
        op::CALL => {
            if variant == 0 {
                "do local f=a;local fn=R[f][@CS@];local argc=(b>=MULTI) and (top-f-1) or b;local args={};for i=1,argc do args[i]=R[f+i][@CS@] end;local res=pack(fn(unpack(args,1,argc)));if c>=MULTI then for i=1,res.n do W(f+i-1,res[i]) end;top=f+res.n else for i=0,c-1 do W(f+i,res[i+1]) end end end".into()
            } else {
                "do local fn=R[a][@CS@];local argc=(b>=MULTI) and (top-a-1) or b;local args={};for i=argc,1,-1 do args[i]=R[a+i][@CS@] end;local res=pack(fn(unpack(args,1,argc)));if c<MULTI then for i=0,c-1 do W(a+i,res[i+1]) end else for i=1,res.n do W(a+i-1,res[i]) end;top=a+res.n end end".into()
            }
        }
        op::RETURN => {
            if variant == 0 {
                "do local s=a;local e=(b>=MULTI) and top or (s+b);local out={};local n=0;for i=s,e-1 do n=n+1;out[n]=R[i][@CS@] end;out.n=n;return unpack(out,1,n) end".into()
            } else {
                "do local e=(b>=MULTI) and top or (a+b);local n=e-a;if n<0 then n=0 end;local out={};for i=1,n do out[i]=R[a+i-1][@CS@] end;return unpack(out,1,n) end".into()
            }
        }
        op::VARARG => "do local dd=a;if b>=MULTI then for i=1,vn do W(dd+i-1,va2[i]) end;top=dd+vn else for i=0,b-1 do W(dd+i,va2[i+1]) end end end".into(),
        op::CLOSURE => "do local ci=proto[5][b+1];local child=PROTOS[ci+1];local ups={};local ud=child[4];for i=1,#ud do local de=ud[i];if de[1]<1 then ups[i]=R[de[2]] else ups[i]=upvals[de[2]+1] end end;W(a,function(...) return RUN(child,child,ups,pack(...),PROTOS,PAY,Guard) end) end".into(),
        op::FORPREP => format!("do R[a][@CS@]=R[a][@CS@]-R[a+2][@CS@];if c~=0 then VmFlowKey=Lbxor(VmFlowKey,c) end;{} end", set_pc("b")),
        op::FORLOOP => {
            if variant == 0 {
                format!("do local st=R[a+2][@CS@];local v=R[a][@CS@]+st;local lim=R[a+1][@CS@];local take=if st>=0 then v<=lim else v>=lim;if take then R[a][@CS@]=v;R[a+3][@CS@]=v;if c~=0 then VmFlowKey=Lbxor(VmFlowKey,c) end;{} end end", set_pc("b"))
            } else {
                format!("do local st=R[a+2][@CS@];local v=R[a][@CS@]+st;local take=if st<0 then v>=R[a+1][@CS@] else v<=R[a+1][@CS@];if take then R[a+3][@CS@]=v;R[a][@CS@]=v;if c~=0 then VmFlowKey=Lbxor(VmFlowKey,c) end;{} end end", set_pc("b"))
            }
        }
        op::TFORCALL => "do local it=R[a][@CS@];if Bty(it)~=TyFn then if Bty(it)==TyTb and gm(it)==nil then R[a][@CS@]=nx;R[a+1][@CS@]=it;R[a+2][@CS@]=nil else R[a][@CS@]=Sref:__LF_ITER_BRIDGE(it,R[a+1][@CS@],R[a+2][@CS@]);R[a+1][@CS@]=nil;R[a+2][@CS@]=nil end;it=R[a][@CS@] end;local st=R[a+1][@CS@];local ct=R[a+2][@CS@];local res=pack(it(st,ct));for i=0,b-1 do W(a+3+i,res[i+1]) end end".into(),
        op::TFORLOOP => format!("do local first=R[a+3][@CS@];if first~=nil then R[a+2][@CS@]=first;if c~=0 then VmFlowKey=Lbxor(VmFlowKey,c) end;{} end end", set_pc("b")),
        op::CLOSEUP => "do for i=a,proto[3]-1 do local c2=R[i];if c2 then R[i]={[@CS@]=c2[@CS@]} end end end".into(),
        op::CLEARSCALARS => "do for i=a,a+b-1 do local c2=R[i];if c2 then local tag=Bty(c2[@CS@]);if tag==TySt or tag==TyNu or tag==TyBo then c2[@CS@]=nil end end end end".into(),
        op::RAWFUNC => "do local ci=proto[5][b+1];local child=PROTOS[ci+1];local ups={};local ud=child[4];for i=1,#ud do local de=ud[i];if de[1]<1 then ups[i]=R[de[2]] else ups[i]=upvals[de[2]+1] end end;W(a,PACK[c+1](unpack(ups,1,#ud))) end".into(),
        op::CRASH => "er(RawPc)".into(),
        op::ADD => store_mode("a", "R[b][@CS@]+R[c][@CS@]", direct),
        op::SUB => store_mode("a", "R[b][@CS@]-R[c][@CS@]", direct),
        op::MUL => store_mode("a", "R[b][@CS@]*R[c][@CS@]", direct),
        op::DIV => store_mode("a", "R[b][@CS@]/R[c][@CS@]", direct),
        op::IDIV => store_mode("a", "R[b][@CS@]//R[c][@CS@]", direct),
        op::MOD => store_mode("a", "R[b][@CS@]%R[c][@CS@]", direct),
        op::POW => store_mode("a", "R[b][@CS@]^R[c][@CS@]", direct),
        op::EQ => store_mode("a", "(R[b][@CS@]==R[c][@CS@])", direct),
        op::NE => store_mode("a", "(R[b][@CS@]~=R[c][@CS@])", direct),
        op::LT => store_mode("a", &mir(poly, "(R[b][@CS@]<R[c][@CS@])", "(R[c][@CS@]>R[b][@CS@])"), direct),
        op::LE => store_mode("a", &mir(poly, "(R[b][@CS@]<=R[c][@CS@])", "(R[c][@CS@]>=R[b][@CS@])"), direct),
        op::GT => store_mode("a", &mir(poly, "(R[b][@CS@]>R[c][@CS@])", "(R[c][@CS@]<R[b][@CS@])"), direct),
        op::GE => store_mode("a", &mir(poly, "(R[b][@CS@]>=R[c][@CS@])", "(R[c][@CS@]<=R[b][@CS@])"), direct),
        op::NEG => store_mode("a", "-R[b][@CS@]", direct),
        op::NOT => store_mode("a", "not R[b][@CS@]", direct),
        op::LEN => store_mode("a", "#R[b][@CS@]", direct),
        op::MOVE2 => format!("{};{}", store_mode("a", "R[b][@CS@]", direct), store_mode("c", "R[d][@CS@]", !direct)),
        op::ADDK => store_mode("a", "R[b][@CS@]+getK()", direct),
        op::SUBK => store_mode("a", "R[b][@CS@]-getK()", direct),
        op::MULK => store_mode("a", "R[b][@CS@]*getK()", direct),
        op::DIVK => store_mode("a", "R[b][@CS@]/getK()", direct),
        op::GETINDEXK => store_mode("a", "R[b][@CS@][getK()]", direct),
        op::GETUPVALINDEXK => store_mode("a", "upvals[b+1][@CS@][getK()]", direct),
        op::CALL0 => store_mode("a", "R[a][@CS@]()", direct),
        op::CALL1 => store_mode("a", "R[a][@CS@](R[a+1][@CS@])", direct),
        op::CALL2 => store_mode("a", "R[a][@CS@](R[a+1][@CS@],R[a+2][@CS@])", direct),
        op::CALL3 => store_mode("a", "R[a][@CS@](R[a+1][@CS@],R[a+2][@CS@],R[a+3][@CS@])", direct),
        op::CALL4 => store_mode("a", "R[a][@CS@](R[a+1][@CS@],R[a+2][@CS@],R[a+3][@CS@],R[a+4][@CS@])", direct),
        op::CALL5 => store_mode("a", "R[a][@CS@](R[a+1][@CS@],R[a+2][@CS@],R[a+3][@CS@],R[a+4][@CS@],R[a+5][@CS@])", direct),
        op::CALL6 => store_mode("a", "R[a][@CS@](R[a+1][@CS@],R[a+2][@CS@],R[a+3][@CS@],R[a+4][@CS@],R[a+5][@CS@],R[a+6][@CS@])", direct),
        op::FMA => store_mode("a", "R[b][@CS@]*R[c][@CS@]+R[d][@CS@]", direct),
        op::FMS => store_mode("a", "R[b][@CS@]*R[c][@CS@]-R[d][@CS@]", direct),
        op::FMAR => store_mode("a", "R[d][@CS@]+R[b][@CS@]*R[c][@CS@]", direct),
        op::FMSR => store_mode("a", "R[d][@CS@]-R[b][@CS@]*R[c][@CS@]", direct),
        op::SUBKL => store_mode("a", "getK()-R[b][@CS@]", direct),
        op::MULKL => store_mode("a", "getK()*R[b][@CS@]", direct),
        op::DIVKL => store_mode("a", "getK()/R[b][@CS@]", direct),
        op::CMPJMP => {
            let jmp = set_pc("c");
            if variant == 0 {
                format!("if d==0 then if R[a][@CS@]<R[b][@CS@] then {jmp} end elseif d==1 then if not(R[a][@CS@]<R[b][@CS@]) then {jmp} end elseif d==2 then if R[a][@CS@]<=R[b][@CS@] then {jmp} end elseif d==3 then if not(R[a][@CS@]<=R[b][@CS@]) then {jmp} end elseif d==4 then if R[a][@CS@]==R[b][@CS@] then {jmp} end elseif R[a][@CS@]~=R[b][@CS@] then {jmp} end")
            } else {
                format!("if d==1 then if not(R[a][@CS@]<R[b][@CS@]) then {jmp} end elseif d==0 then if R[a][@CS@]<R[b][@CS@] then {jmp} end elseif d==3 then if not(R[a][@CS@]<=R[b][@CS@]) then {jmp} end elseif d==2 then if R[a][@CS@]<=R[b][@CS@] then {jmp} end elseif d==5 then if R[a][@CS@]~=R[b][@CS@] then {jmp} end elseif R[a][@CS@]==R[b][@CS@] then {jmp} end")
            }
        }
        op::CMPJMPK => {
            let jmp = set_pc("c");
            format!("do local y=getK();if d<5 then if d<2 then if d==0 then if R[a][@CS@]<y then {jmp} end elseif not(R[a][@CS@]<y) then {jmp} end elseif d<4 then if d==2 then if R[a][@CS@]<=y then {jmp} end elseif not(R[a][@CS@]<=y) then {jmp} end elseif R[a][@CS@]==y then {jmp} end elseif d<8 then if d<7 then if d==5 then if R[a][@CS@]~=y then {jmp} end elseif y<R[a][@CS@] then {jmp} end elseif not(y<R[a][@CS@]) then {jmp} end elseif d==8 then if y<=R[a][@CS@] then {jmp} end elseif not(y<=R[a][@CS@]) then {jmp} end end")
        }
        op::ADDUPK => store_mode("a", "R[b][@CS@]+upvals[c+1][@CS@][getK()]", direct),
        op::SUBUPK => store_mode("a", "R[b][@CS@]-upvals[c+1][@CS@][getK()]", direct),
        op::MULUPK => store_mode("a", "R[b][@CS@]*upvals[c+1][@CS@][getK()]", direct),
        op::DIVUPK => store_mode("a", "R[b][@CS@]/upvals[c+1][@CS@][getK()]", direct),
        op::MULUPKL => store_mode("a", "upvals[c+1][@CS@][getK()]*R[b][@CS@]", direct),
        op::GETGLOBALFIELD => store_mode("a", "GTAB[b][getK()]", direct),
        op::SELFCALL0 => "do local ob=R[b][@CS@];W(a,ob[getK()](ob)) end".into(),
        op::SELFCALL1R => "do local ob=R[b][@CS@];W(a,ob[getK()](ob,R[d][@CS@])) end".into(),
        op::ADDFIELD => store_mode("a", "R[b][@CS@]+R[c][@CS@][getK()]", direct),
        op::ADDINDEX => store_mode("a", "R[b][@CS@]+R[c][@CS@][R[d][@CS@]]", direct),
        op::MULINDEX => store_mode("a", "R[b][@CS@]*R[c][@CS@][R[d][@CS@]]", direct),
        op::LOADFLOW => store_mode("a", "Bband(Lbxor(VmFlowKey,b),65535)", direct),
        op::UNLOCK | op::NOP => "do end".into(),
        _ => unreachable!(),
    }
}

fn flatten_writes(block:&mut crate::ast::Block) {
    use crate::ast::{Expr,Stat};
    for stat in block {
        if let Stat::Call(Expr::Call(f,args))=stat {
            if matches!(&**f,Expr::Name(n) if n=="W") && args.len()==2 {
                *stat=Stat::Assign(vec![Expr::Index(Box::new(Expr::Name("R".into())),Box::new(args[0].clone()))],vec![args[1].clone()]);
            }
        }
        match stat {
            Stat::Do(b)|Stat::While{body:b,..}|Stat::Repeat{body:b,..}|Stat::NumericFor{body:b,..}|Stat::GenericFor{body:b,..}=>flatten_writes(b),
            Stat::If{arms,else_body}=>{for(_,b)in arms {flatten_writes(b);}if let Some(b)=else_body {flatten_writes(b);}},
            _=>{},
        }
    }
}
fn flat_handler_v7(ir_op:usize,variant:u8,poly:&mut emit::Rng)->String {
    let body:String=match ir_op {
        op::MOVE => if variant == 0 { "R[a]=R[b]".into() } else { "PH=R[b];R[a]=PH".into() },
        op::DEBUGINFO=>"do local F,N=R[a],getK();if F==dinfo then R[a]=function(Q,O,...)if Q==1 and O=='n' then return N end;if Bty(Q)==TyNu then Q=Q+1 end;return F(Q,O,...) end end end".into(),
        op::LOADK => if variant == 0 { "R[a]=getK()".into() } else { "PH=getK();R[a]=PH".into() },
        op::GETGLOBAL => if variant == 0 { "R[a]=GTAB[b]".into() } else { "PH=GTAB[b];R[a]=PH".into() },
        op::SETGLOBAL => "STAB[a](R[b])".into(),
        op::NEWTABLE => "R[a]={}".into(),
        op::JMP => if variant == 0 { "if b==0 then VState[__LF_BK_SKIP][RawPc]=a else VmFlowKey=Lbxor(VmFlowKey,b) end;VState=a+VmPcKey".into() } else { "if b~=0 then VmFlowKey=Lbxor(VmFlowKey,b) else local t=VState[__LF_BK_SKIP];t[RawPc]=a end;VState=VmPcKey+a".into() },
        op::GETUPVAL => if variant == 0 { "do local u=upvals[b+1];R[a]=u[1][u[2]] end".into() } else { "PH=upvals[b+1];R[a]=PH[1][PH[2]]".into() },
        op::GETUPVALINDEXK => "PH=upvals[b+1];R[a]=PH[1][PH[2]][getK()]".into(),
        op::ADDUPK => "PH=upvals[c+1];R[a]=R[b]+PH[1][PH[2]][getK()]".into(),
        op::SUBUPK => "PH=upvals[c+1];R[a]=R[b]-PH[1][PH[2]][getK()]".into(),
        op::MULUPK => "PH=upvals[c+1];R[a]=R[b]*PH[1][PH[2]][getK()]".into(),
        op::DIVUPK => "PH=upvals[c+1];R[a]=R[b]/PH[1][PH[2]][getK()]".into(),
        op::MULUPKL => "PH=upvals[c+1];R[a]=PH[1][PH[2]][getK()]*R[b]".into(),
        op::GETGLOBALFIELD => if variant == 0 { "R[a]=GTAB[b][getK()]".into() } else { "PH=GTAB[b];R[a]=PH[getK()]".into() },
        op::SELFCALL0 => if variant == 0 { "do local ob=R[b];R[a]=ob[getK()](ob) end".into() } else { "PH=R[b];R[a]=PH[getK()](PH)".into() },
        op::SELFCALL1R => if variant == 0 { "do local ob=R[b];R[a]=ob[getK()](ob,R[d]) end".into() } else { "PH=R[b];R[a]=PH[getK()](PH,R[d])".into() },
        op::ADDFIELD => if variant == 0 { "R[a]=R[b]+R[c][getK()]".into() } else { "PH=R[c][getK()];R[a]=R[b]+PH".into() },
        op::ADDINDEX => if variant == 0 { "R[a]=R[b]+R[c][R[d]]".into() } else { "PH=R[c][R[d]];R[a]=R[b]+PH".into() },
        op::MULINDEX => if variant == 0 { "R[a]=R[b]*R[c][R[d]]".into() } else { "PH=R[c][R[d]];R[a]=R[b]*PH".into() },
        op::LOADFLOW => if variant == 0 { "R[a]=Bband(Lbxor(VmFlowKey,b),65535)".into() } else { "PH=Lbxor(VmFlowKey,b);R[a]=Bband(PH,65535)".into() },
        op::SETUPVAL => "PH=upvals[a+1];PH[1][PH[2]]=R[b]".into(),
        op::GETINDEX => if variant == 0 { "R[a]=R[b][R[c]]".into() } else { "PH=R[b];R[a]=PH[R[c]]".into() },
        op::GETINDEXK => if variant == 0 { "R[a]=R[b][getK()]".into() } else { "PH=R[b];R[a]=PH[getK()]".into() },
        op::SETINDEX => if variant == 0 { "R[a][R[b]]=R[c]".into() } else { "PH=R[a];PH[R[b]]=R[c]".into() },
        op::GETFIELD => if variant == 0 { "R[a]=R[b][getK()]".into() } else { "PH=R[b];R[a]=PH[getK()]".into() },
        op::ADD => if variant == 0 { "R[a]=R[b]+R[c]".into() } else { "PH=R[b];R[a]=PH+R[c]".into() },
        op::SUB => if variant == 0 { "R[a]=R[b]-R[c]".into() } else { "PH=R[b];R[a]=PH-R[c]".into() },
        op::MUL => if variant == 0 { "R[a]=R[b]*R[c]".into() } else { "PH=R[b];R[a]=PH*R[c]".into() },
        op::DIV => if variant == 0 { "R[a]=R[b]/R[c]".into() } else { "PH=R[b];R[a]=PH/R[c]".into() },
        op::MOD => if variant == 0 { "R[a]=R[b]%R[c]".into() } else { "PH=R[b];R[a]=PH%R[c]".into() },
        op::EQ => if variant == 0 { "PH=(R[b]==R[c]);R[a]=PH".into() } else { "PH=(R[b]~=R[c]);R[a]=not PH".into() },
        op::ADDK => if variant == 0 { "R[a]=R[b]+getK()".into() } else { "PH=R[b];R[a]=PH+getK()".into() },
        op::SUBK => if variant == 0 { "R[a]=R[b]-getK()".into() } else { "PH=R[b];R[a]=PH-getK()".into() },
        op::MULK => if variant == 0 { "R[a]=R[b]*getK()".into() } else { "PH=R[b];R[a]=PH*getK()".into() },
        op::TESTJMP => {
            if variant == 0 {
                "if b==1 then if R[a] then if d~=0 then VmFlowKey=Lbxor(VmFlowKey,d) end;VState=c+VmPcKey end else if not R[a] then if d~=0 then VmFlowKey=Lbxor(VmFlowKey,d) end;VState=c+VmPcKey end end".into()
            } else {
                "if b==0 then if not R[a] then if d~=0 then VmFlowKey=Lbxor(VmFlowKey,d) end;VState=c+VmPcKey end else if R[a] then if d~=0 then VmFlowKey=Lbxor(VmFlowKey,d) end;VState=c+VmPcKey end end".into()
            }
        }
        op::CALL => {
            if variant == 0 {
                "do local fn=R[a];if c==1 then if b==4 then R[a]=fn(R[a+1],R[a+2],R[a+3],R[a+4]) elseif b==5 then R[a]=fn(R[a+1],R[a+2],R[a+3],R[a+4],R[a+5]) elseif b==6 then R[a]=fn(R[a+1],R[a+2],R[a+3],R[a+4],R[a+5],R[a+6]) elseif b==7 then R[a]=fn(R[a+1],R[a+2],R[a+3],R[a+4],R[a+5],R[a+6],R[a+7]) elseif b==0 then R[a]=fn() elseif b==1 then R[a]=fn(R[a+1]) elseif b==2 then R[a]=fn(R[a+1],R[a+2]) elseif b==3 then R[a]=fn(R[a+1],R[a+2],R[a+3]) else local argc=(b>=MULTI) and (top-a-1) or b;local args={};for i=1,argc do args[i]=R[a+i] end;R[a]=fn(unpack(args,1,argc)) end else local argc=(b>=MULTI) and (top-a-1) or b;local args={};for i=1,argc do args[i]=R[a+i] end;local res=pack(fn(unpack(args,1,argc)));if c>=MULTI then for i=1,res.n do R[a+i-1]=res[i] end;top=a+res.n else for i=0,c-1 do R[a+i]=res[i+1] end end end end".into()
            } else {
                "do local fn=R[a];if c==1 and b>=4 and b<=7 then if b==5 then R[a]=fn(R[a+1],R[a+2],R[a+3],R[a+4],R[a+5]) elseif b==6 then R[a]=fn(R[a+1],R[a+2],R[a+3],R[a+4],R[a+5],R[a+6]) elseif b==7 then R[a]=fn(R[a+1],R[a+2],R[a+3],R[a+4],R[a+5],R[a+6],R[a+7]) else R[a]=fn(R[a+1],R[a+2],R[a+3],R[a+4]) end else local argc=(b>=MULTI) and (top-a-1) or b;local args={};for i=argc,1,-1 do args[i]=R[a+i] end;if c==1 then R[a]=fn(unpack(args,1,argc)) else local res=pack(fn(unpack(args,1,argc)));if c<MULTI then for i=0,c-1 do R[a+i]=res[i+1] end else for i=1,res.n do R[a+i-1]=res[i] end;top=a+res.n end end end end".into()
            }
        }
        op::CALL1 => if variant == 0 { "R[a]=R[a](R[a+1])".into() } else { "PH=R[a];R[a]=PH(R[a+1])".into() },
        op::CALL2 => if variant == 0 { "R[a]=R[a](R[a+1],R[a+2])".into() } else { "PH=R[a];R[a]=PH(R[a+1],R[a+2])".into() },
        op::CLOSEUP => "if Open then for i,u in nx,Open do if i>=a then u[1],u[2]={R[i]},1;Open[i]=nil end end end".into(),
        op::RETURN => {
            if variant == 0 {
                "do local n=b;if n==MULTI then n=top-a;if n<0 then n=0 end end;if Open then for i,u in nx,Open do u[1],u[2]={R[i]},1;Open[i]=nil end end;if n==0 then return elseif n==1 then return R[a] elseif n==2 then return R[a],R[a+1] elseif n==3 then return R[a],R[a+1],R[a+2] else local out={};for i=0,n-1 do out[i+1]=R[a+i] end;return unpack(out,1,n) end end".into()
            } else {
                "do local n=b==MULTI and (top-a) or b;if n<0 then n=0 end;if Open then for i,u in nx,Open do u[1],u[2]={R[i]},1;Open[i]=nil end end;if n==1 then return R[a] elseif n==0 then return elseif n==2 then return R[a],R[a+1] elseif n==3 then return R[a],R[a+1],R[a+2] else local out={};for i=1,n do out[i]=R[a+i-1] end;return unpack(out,1,n) end end".into()
            }
        }
        op::CLEARSCALARS => "do for i=a,a+b-1 do local Val=R[i];if Val~=nil then PH=Lty(Val);if PH==LTySt or (KProtected and (PH==TyNu or PH==TyBo)) then R[i]=nil end end end end".into(),
        op::CLEARONE => "do local Val=R[a];if Val~=nil then local Kind=Lty(Val);if Kind==LTySt or (KProtected and (Kind==TyNu or Kind==TyBo)) then R[a]=nil end end end".into(),
        op::VARARG => "do local n=b;if n>=MULTI then if vn>0 then tmove(va2,1,vn,a,R) end;top=a+vn elseif n>0 then tmove(va2,1,n,a,R) end end".into(),
        // MOVE2 is sequential: its second read may observe the first write.
        op::MOVE2 => "R[a]=R[b];R[c]=R[d]".into(),
        op::CLOSURE|op::RAWFUNC => {
            let finish=if ir_op==op::CLOSURE {"local Tk={};local VmRec=frz({child,ups});ClosureTable[Tk]=VmRec;local VmFn;if child[2]==0 and child[1]<=7 then VmFn=function(A1,A2,A3,A4,A5,A6,A7) return Dispatch(Tk,nil,A1,A2,A3,A4,A5,A6,A7) end;ClosureMeta[VmFn]=VmRec else VmFn=function(...) return Dispatch(Tk,pack(...)) end end;R[a]=VmFn"} else {"R[a]=PACK[c+1](unpack(ups,1,#ud))"};
            format!("do local ci=proto[5][b+1];local child=PROTOS[ci+1];local ups={{}};local ud=child[4];for i=1,#ud do local de=ud[i];if de[1]<1 then if not Open then Open={{}} end;local sr=de[2]+1;local u=Open[sr];if not u then u={{R,sr}};Open[sr]=u end;ups[i]=u else ups[i]=upvals[de[2]+1] end end;{finish} end")
        },
        _ => {
            let body=handler_body_v7(ir_op,variant,poly).replace("[@CS@]","");
            let mut ast=crate::parser::parse(&body).expect("flat handler parses");
            flatten_writes(&mut ast);crate::pretty::render_block(&ast).expect("flat handler prints")
        }
    };
    // Only these templates copy between private, plain register/argument
    // tables. Guest table writes (SETLIST) and sequential MOVE2 stay scalar:
    // their aliases and metamethod-visible ordering must remain observable.
    let body=match ir_op {
        op::CALL=>body
            .replace("local args={};for i=1,argc do args[i]=R[a+i] end;", "if argc<0 then argc=0 end;local args=tnew(argc);tmove(R,a+1,a+argc,1,args);")
            .replace("local args={};for i=argc,1,-1 do args[i]=R[a+i] end;", "if argc<0 then argc=0 end;local args=tnew(argc);tmove(R,a+1,a+argc,1,args);")
            .replace("for i=1,res.n do R[a+i-1]=res[i] end;", "tmove(res,1,res.n,a,R);")
            .replace("for i=0,c-1 do R[a+i]=res[i+1] end", "tmove(res,1,c,a,R)"),
        op::RETURN=>body
            .replace("local out={};for i=0,n-1 do out[i+1]=R[a+i] end;", "local out=tnew(n);tmove(R,a,a+n-1,1,out);")
            .replace("local out={};for i=1,n do out[i]=R[a+i-1] end;", "local out=tnew(n);tmove(R,a,a+n-1,1,out);"),
        _=>body,
    };
    if ir_op==op::CALL {
        let calls=(0..=7).map(|n| {
            let args=(1..=n).map(|i|format!("R[a+{i}]")).collect::<Vec<_>>().join(",");
            format!("{} b=={n} then fn({args})",if n==0{"if"}else{"elseif"})
        }).collect::<Vec<_>>().join(" ");
        format!("if c==0 and b<=7 then local fn=R[a];{calls} end else {body} end")
    } else {body}
}

struct WorldSpec<'a> {
    isa: &'a IsaTable,
    wire_weights: &'a HashMap<u8, u64>,
    string_wires: &'a HashSet<u8>,
    retire_wires: &'a HashSet<u8>,
    synth: &'a crate::synth::SynthTable,
    operand_names: &'a HashMap<i64, [String; 4]>,
}

/// Format 7 VM3 interpreter:
/// - Only selected polymorphic wire IDs, with non-contiguous 22-bit PH keys
/// - Per-opcode S_4 operand permutations + program-specific synthesized superinstructions
/// - Dual-world polymorphic dispatch loops coupled to live CFG `VmFlowKey`
/// - Key-offset branch PC; direct sequential fallthrough
/// - PC-coupled masked `OPC` cache
/// - Private VM2 with bounded scalar values and uncached encrypted hex strings
/// - Flat registers and lazy open/closed capture descriptors
fn emit_vm_v7(
    isa: &IsaTable,
    wire_weights: &HashMap<u8, u64>,
    string_wires: &HashSet<u8>,
    retire_wires: &HashSet<u8>,
    synth: &crate::synth::SynthTable,
    operand_names: &HashMap<i64, [String; 4]>,
    world1: Option<WorldSpec<'_>>,
    has_w0: bool,
    dual_world: bool,
    active_dual: bool,
    mode_mask:u8,
    decoys: &[(i64, String)],
    _scratch_key: &str,
    seed: u64,
    pf: &[usize; 18],
    roblox: bool,
    _preset: crate::config::Preset,
    _cell_slot: usize,
    macro_layer:bool,
    intense:bool,
    has_protected:bool,
    art_root_slot:Option<i64>,
    guest_environment:bool,
    live_globals:bool,
    used_access_lens:&std::collections::BTreeSet<usize>,
    run_salt:u32,
    k3_words:[u32; 4],
    indirect_branches:bool,
    heavy_cff:bool,
    branch_directory:&str,
) -> String {
    let mut row_rng = emit::Rng::new(seed ^ 0x392e_d164_8c70_f5ab);
    let row_mask = row_rng.next() % 255 + 1;
    let row_bias = row_rng.next() % 112 + 16;
    let row_at = |index: &str| format!("Bxor({index},{row_mask})+{row_bias}");

    let mut cache_rng = emit::Rng::new(seed ^ 0xb793_208d_6a4e_15cf);
    let cache_row_factor = (cache_rng.next() % 32768) * 2 + 1;
    let cache_proto_factor = (cache_rng.next() % 32768) * 2 + 1;
    let cache_base = cache_rng.next() as u32;
    let cache_salts: [u32; 4] = std::array::from_fn(|_| cache_rng.next() as u32);
    let bsalt_vars = ["BCs0", "BCs1", "BCs2", "BCs3"];
    let opcode_salt = cache_rng.next() % 255;
    let cache_mask =
        format!("Bxor(VmRow*{cache_row_factor}+VmPiBias,{cache_base})");
    // Flat 1-based Lua array operand storage (4 masked u32 slots per instruction):
    // faster than C buffer calls and avoids leaking buffer.create/readu32/writeu32
    // into dynamic envloggers; protected by TableProtoReset at proto[10].
    let read_col_operand = |slot: usize| -> String {
        format!("Bxor(OpCols[RowOff+{}],VmMask,{})", slot + 1, bsalt_vars[slot])
    };
    let lanes=crate::execution::Lanes::derive(seed);
    let capture_layout=crate::execution::CaptureLayout::derive(seed);

    // Seeded collector-table keys for load-bearing polymorphic VState/VCol morphing.
    let mut bag_rng = emit::Rng::new(seed ^ 0x91e4_c37a_5b82_d0f6);
    let mut bag_used = HashSet::new();
    let mut next_bag_key = || loop {
        let raw = (bag_rng.next() % 40000 + 100) as i64;
        let k = if bag_rng.next() & 1 == 0 { raw } else { -raw };
        if bag_used.insert(k) {
            break k;
        }
    };
    let bk_meta = next_bag_key();
    let bk_k = next_bag_key();
    let bk_caps = next_bag_key();
    let bk_skip = next_bag_key();
    let bk_masks = next_bag_key();
    let bk_rows = next_bag_key();
    let bk_ops = next_bag_key();
    let bk_pend = next_bag_key();
    let bk_tok = next_bag_key();
    let bk_permit = next_bag_key();
    let bk_art = next_bag_key();
    // Seeded bit-exact power-of-2 multiplier for private masked numeric constant fast-path.
    const NUM_SCALES: &[(f64, f64)] = &[
        (-4.0, -0.25),
        (4.0, 0.25),
        (-8.0, -0.125),
        (8.0, 0.125),
        (-16.0, -0.0625),
        (16.0, 0.0625),
        (-32.0, -0.03125),
        (32.0, 0.03125),
        (-64.0, -0.015625),
        (64.0, 0.015625),
    ];
    let (num_scale, num_inv) = NUM_SCALES[(bag_rng.next() as usize) % NUM_SCALES.len()];
    let num_scale_lit = emit::lua_number(num_scale);
    let num_inv_lit = emit::lua_number(num_inv);
    let bk_relay_salt = (bag_rng.next() % 1024 + 7) as u32;
    let bk_pend_mask = (bag_rng.next() as u32) | 1;
    let name_mask = (bag_rng.next() as u32) | 1;
    let owner_guard = "not isfrz(AccessOwner) or AccessOwner[1]~=Root0 or AccessOwner[2]~=Root1 or AccessOwner[3]~=Root2 or AccessOwner[4]~=Root3 or AccessOwner[5]~=VmPcKey or AccessOwner[6]~=CodeMeta[8] or AccessOwner[7]~=proto[6] or AccessOwner[8]~=proto[16] or AccessOwner[9]~=CodeMeta[21] or AccessOwner[11]~=CodeMeta[33] or AccessOwner[12]~=CodeMeta[34]";

    // Only access operands may use this vector-packed masked byte representation.
    // LOADK strings, macro-protected strings and protected prototypes still visit VM2 each time.
    // Cold population happens below, AFTER the original capsule/VM2/hex checks.
    let acc_vec_rev = (bag_rng.next() & 1) != 0;
    let acc_pack_expr = if acc_vec_rev {
        "VmNm-Vcr(sbyte(Cv,Nj) or 0,sbyte(Cv,Nj+1) or 0,sbyte(Cv,Nj+2) or 0)"
    } else {
        "Vcr(sbyte(Cv,Nj) or 0,sbyte(Cv,Nj+1) or 0,sbyte(Cv,Nj+2) or 0)+VmNm"
    };
    let cache_access = format!(
        "if CodeMeta[25]~=1 and Bty(Cv)==TySt then local Nd=VCol[{bk_k}][VPerm[3]+1];local Nt=Bxor(Nd[__ACCESS_KIND__],VmPcKey);if Nt>=7 and Nt<=18 then if VPerm[5] then if AccessBudget>0 and #Cv>0 and #Cv<=32 then if not AccessOwner then NameRoot=Bxor(Root0,Root1,Root2,Root3,VmPcKey,{name_mask});AccessOwner=frz({{Root0,Root1,Root2,Root3,VmPcKey,CodeMeta[8],proto[6],proto[16],CodeMeta[21],NameRoot,CodeMeta[33],CodeMeta[34]}});CodeMeta[31]=AccessOwner end;local Nm=Bxor(NameRoot,RawPc);local VmNm=Vcr(Bband(Nm,65535)+1,Bband(Brsh(Nm,8),65535)+1,Bband(Brsh(Nm,16),65535)+1);local Nr={{AccessOwner,VmSite,VCol[{bk_caps}][RawPc],Nd,#Cv}};local Nk=6;for Nj=1,#Cv,3 do Nr[Nk]={acc_pack_expr};Nk=Nk+1 end;KeySites[RawPc]=frz(Nr);AccessBudget=AccessBudget-1 end else if not ValueSites then ValueSites={{}};CodeMeta[32]=ValueSites end;ValueSites[RawPc]=true end end end;"
    ).replace("__ACCESS_KIND__", &crate::constants::slots(seed)[0].to_string());

    // Cold-only per-wire operand bias/XOR table covering World 0 (0..255),
    // World 1 (256..511), and hidden synthesized superinstruction tail biases (512..).
    let mut wb_rng = emit::Rng::new(seed ^ 0x5c19_a4d2_8e07_3b61);
    let wb_mask0 = (wb_rng.next() % 255 + 1) as u32;
    let wb_mask1 = (wb_rng.next() % 255 + 1) as u32;
    let mut wb_entries: Vec<String> = Vec::new();
    let mut push_world_biases =
        |w_isa: &IsaTable, w_synth: &crate::synth::SynthTable, mask: u32, base: u32, tail_off: u32| {
            for &(wire, ir_op, _, perm) in &w_isa.active {
                if ir_op == op::UNLOCK {
                    continue;
                }
                let biases = w_isa.wire_bias(wire);
                let mut col_b = [0u32; 4];
                let mut xor_bits = 0u32;
                for logical_slot in 0..4 {
                    let phys_col = perm[logical_slot];
                    col_b[phys_col] = biases[logical_slot];
                    if crate::codec::is_multi_slot(ir_op, logical_slot) {
                        xor_bits |= 1u32 << phys_col;
                    }
                }
                wb_entries.push(format!(
                    "[{}]=frz({{{},{},{},{},{}}})",
                    base + (u32::from(wire) ^ mask),
                    col_b[0],
                    col_b[1],
                    col_b[2],
                    col_b[3],
                    xor_bits
                ));
            }
            for sop in &w_synth.ops {
                let mut col_b = [0u32; 4];
                for logical_slot in 0..4 {
                    col_b[sop.step_perms[0][logical_slot]] = sop.step_biases[0][logical_slot];
                }
                wb_entries.push(format!(
                    "[{}]=frz({{{},{},{},{},0}})",
                    base + (u32::from(sop.wire) ^ mask),
                    col_b[0],
                    col_b[1],
                    col_b[2],
                    col_b[3],
                ));
                for (ti, &wk) in sop.tail_wb_keys.iter().enumerate() {
                    let step_j = ti + 1;
                    let mut tcol = [0u32; 4];
                    for logical_slot in 0..4 {
                        tcol[sop.step_perms[step_j][logical_slot]] =
                            sop.step_biases[step_j][logical_slot];
                    }
                    wb_entries.push(format!(
                        "[{}]=frz({{{},{},{},{},0}})",
                        wk + tail_off,
                        tcol[0],
                        tcol[1],
                        tcol[2],
                        tcol[3],
                    ));
                }
            }
        };
    if has_w0 {
        push_world_biases(isa, synth, wb_mask0, 0, 0);
    }
    if let Some(ref w1) = world1 {
        push_world_biases(w1.isa, w1.synth, wb_mask1, 256, 512);
    }
    let wire_bias_table = format!("local WireBias=frz({{{}}})\n", wb_entries.join(","));

    // Format 13: VM1-key-derived 256-byte dynamic OpSBox + per-row VmMask coupling
    // and 22-bit sparse non-contiguous dispatch keys (cached in frozen OpSite; zero warm cost).
    let smc = crate::codec::SmcParams::derive(seed);
    let mut vec_rng = emit::Rng::new(seed ^ 0x3b7a_90e2_5c18_f4d1);
    let mut vec_perm: [usize; 3] = [0, 1, 2];
    vec_rng.shuffle(&mut vec_perm);
    let mut vec_pos: [usize; 3] = [0, 0, 0];
    for (axis, &phys) in vec_perm.iter().enumerate() {
        vec_pos[phys] = axis;
    }
    let vector_fields=crate::execution::VectorFields::derive(seed,k3_words);
    let vector_active=!intense || !used_access_lens.is_empty();
    let mut vector_bind=if vector_active {vector_fields.bind()}else{String::new()};
    for world in 0..2 {
        if mode_needs_bias(mode_mask,world) {
            let _=writeln!(vector_bind,"local VmModeBias{world}=VmModeBias{world}");
        }
    }
    // Use the existing signed/permuted scalar layout on frequently executed
    // wires. Cold wires retain vectors. Both representations stay masked and
    // frozen; choosing at cold construction avoids repeated vector projections.
    let scalar_operands=lanes.arrange(std::array::from_fn(|slot| {
        if lanes.reverse[slot] {format!("VmMask-C{slot}")}else{format!("C{slot}+VmMask")}
    }));
    let tail_lanes=crate::execution::Lanes {
        slots:lanes.slots.map(|slot|slot-4),reverse:lanes.reverse,
    };
    let scalar_tail=lanes.arrange(std::array::from_fn(|slot| {
        if lanes.reverse[slot] {format!("Tm-C{slot}")}else{format!("C{slot}+Tm")}
    }));
    let mut hot_wires=std::collections::BTreeSet::new();
    if !intense {
        for &(wire,opcode,_,_) in &isa.active {
            if wire_weights.get(&wire).copied().unwrap_or(1)>=8 || (indirect_branches&&crate::cff::target_slot(opcode).is_some()) {hot_wires.insert(u32::from(wire));}
        }
        for sop in &synth.ops {
            if wire_weights.get(&sop.wire).copied().unwrap_or(sop.weight.max(1))>=8 {hot_wires.insert(u32::from(sop.wire));}
        }
        if let Some(ref w1)=world1 {
            for &(wire,opcode,_,_) in &w1.isa.active {
                if w1.wire_weights.get(&wire).copied().unwrap_or(1)>=8 || (indirect_branches&&crate::cff::target_slot(opcode).is_some()) {hot_wires.insert(256+u32::from(wire));}
            }
            for sop in &w1.synth.ops {
                if w1.wire_weights.get(&sop.wire).copied().unwrap_or(sop.weight.max(1))>=8 {hot_wires.insert(256+u32::from(sop.wire));}
            }
        }
    }
    let hot_wire_table=if intense {String::new()}else {
        format!("local HotOperands=frz({{{}}})\n",hot_wires.iter().map(|wire|format!("[{wire}]=true")).collect::<Vec<_>>().join(","))
    };
    let vec_rev = (vec_rng.next() & 1) != 0;
    let vec_decode_expr = if vec_rev { "(VmSite[7]-VmSite[6])" } else { "(VmSite[6]-VmSite[7])" };
    let tail_vec_decode = if vec_rev { "(Ts[3]-Ts[2])" } else { "(Ts[2]-Ts[3])" };
    let l3_store = if lanes.reverse[3] { "VmMask-(C3)" } else { "(C3)+VmMask" };
    let l3_read = if lanes.reverse[3] { "(VmMask-VmSite[8])" } else { "(VmSite[8]-VmMask)" };
    let tail_l3_store = if lanes.reverse[3] { "Tm-(C3)" } else { "(C3)+Tm" };
    let tail_l3_read = if lanes.reverse[3] { "(Ts[1]-Ts[4])" } else { "(Ts[4]-Ts[1])" };
    let wide_store = format!(
        "frz({{{},{},{},{}}})",
        if lanes.reverse[0] { "VmMask-(C0)" } else { "(C0)+VmMask" },
        if lanes.reverse[1] { "VmMask-(C1)" } else { "(C1)+VmMask" },
        if lanes.reverse[2] { "VmMask-(C2)" } else { "(C2)+VmMask" },
        l3_store,
    );
    let wide_read = |col: usize| -> String {
        if lanes.reverse[col] {
            format!("(VmMask-Vw[{}])", col + 1)
        } else {
            format!("(Vw[{}]-VmMask)", col + 1)
        }
    };
    let frozen_operands = if intense {
        format!(",{}", lanes.arrange(std::array::from_fn(|slot| {
            let val = format!("C{}", slot);
            if lanes.reverse[slot] { format!("VmMask-({val})") } else { format!("({val})+VmMask") }
        })))
    } else {
        format!(",VmOpVec,VmVecMask,{l3_store},VmWide")
    };
    let vc_expr = format!("Vcr(C{},C{},C{})", vec_perm[0], vec_perm[1], vec_perm[2]);
    let enc_vec_expr = if vec_rev { format!("VmVecMask-{vc_expr}") } else { format!("{vc_expr}+VmVecMask") };
    let cold_vec_pack = if intense {
        String::new()
    } else {
        format!(
            "local VmVecMask=Vcr(Bband(VmMask,65535)+1,Bband(Brsh(VmMask,8),65535)+1,Bband(Brsh(VmMask,16),65535)+1);local VmOpVec,VmWide;if C0<8388608 and C1<8388608 and C2<8388608 then VmOpVec={enc_vec_expr};VmWide=0 else VmOpVec=VmVecMask;VmWide={wide_store} end;"
        )
    };
    let need_warm_opc = intense || has_protected;
    let mut rewrite_rng=emit::Rng::new(seed^0x2d79_804c_6fb1_a3e5);
    let rewrite_factor=(rewrite_rng.next()%16384) as u32*2+1;
    let mut mode_rng=emit::Rng::new(seed^0x742f_31a9_5c86_e0bd);
    let mode_salts:[u32;2]=std::array::from_fn(|_|mode_rng.next() as u32);
    let mode_bias:[i64;2]=std::array::from_fn(|world|i64::from((k3_words[world]^k3_words[world+2]^mode_salts[world])&0x3f_ffff)+4194304);
    let rewrite_head=if intense {String::new()}else {
        format!("local ReEpoch=(RewriteEpochs[CodeMeta] or 0)+1;RewriteEpochs[CodeMeta]=ReEpoch;local ReKey=Bxor(VmRewriteKey,VmFlowKey,OpWire,ReEpoch);{}VState[{bk_masks}][VmRow]=VmMask;OpWord=proto[9][VmRow];",crate::execution::rewrite_row("VmRow","VmMask","ReKey",rewrite_factor,"Bband(Brsh(VmFlowKey,1),3)"))
    };
    let rewrite_tail=if intense {String::new()}else {
        format!("local ReMeta=proto[14];local ReEpoch=(RewriteEpochs[ReMeta] or 0)+1;RewriteEpochs[ReMeta]=ReEpoch;local ReKey=Bxor(RewriteKey,FlowKey,Wk,ReEpoch);{}VCol[{bk_masks}][Tr]=Tm;",crate::execution::rewrite_row("Tr","Tm","ReKey",rewrite_factor,"Bband(Brsh(FlowKey,1),3)"))
    };
    let warm_row_assign = if need_warm_opc { "VmRow=PH[4];" } else { "" };
    // Runtime-key-coupled 22-bit PH XOR: OpWire -> PH depends on VM1's derived
    // Root0..Root3 so static analysis cannot map wire opcodes to dispatch arms.
    let mut key_ph_rng = emit::Rng::new(seed ^ 0x5f82_a913_c407_e21d);
    let w0_ph_salt = (key_ph_rng.next() as u32) | 1;
    let w1_ph_salt = (key_ph_rng.next() as u32) | 1;
    let w0_key_xor = (k3_words[0] ^ k3_words[2] ^ w0_ph_salt) & 0x3F_FFFF;
    let w1_key_xor = (k3_words[1] ^ k3_words[3] ^ w1_ph_salt) & 0x3F_FFFF;
    let make_next_step = |w_isa: &IsaTable, wb_mask_w: u32, wb_base_w: u32, key_xor: u32, key_expr: &str| -> String {
        let ph_expr_word = format!(
            "Bxor(((OpWire*{}+{})%4194304),{},{key_expr})",
            w_isa.ph_mult, w_isa.ph_bias, w_isa.ph_xor ^ key_xor
        );
        let skip_ph = w_isa
            .active
            .iter()
            .filter(|(_, op, _, _)| matches!(*op, op::JMP | op::UNLOCK))
            .map(|(wire, _, _, _)| format!("PH~={}", w_isa.ph_of(*wire)))
            .collect::<Vec<_>>()
            .join(" and ");
        let skip_cond = if skip_ph.is_empty() { "true".to_string() } else { skip_ph };
        let wb_lookup = if wb_base_w == 0 {
            format!("WireBias[Bxor(OpWire,{wb_mask_w})]")
        } else {
            format!("WireBias[{wb_base_w}+Bxor(OpWire,{wb_mask_w})]")
        };
        let cold_col_reads = format!(
            "CapsulePermit=NextPc;if not PrepareCapsule(NextPc) then return end;{rewrite_head}local C0,C1,C2,C3={},{},{},{};local Wb={wb_lookup};if Wb then local Xm=Wb[5];if Xm==0 then C0,C1,C2,C3=C0-Wb[1],C1-Wb[2],C2-Wb[3],C3-Wb[4] else C0=Bband(Xm,1)~=0 and Bxor(C0,Wb[1]) or C0-Wb[1];C1=Bband(Xm,2)~=0 and Bxor(C1,Wb[2]) or C1-Wb[2];C2=Bband(Xm,4)~=0 and Bxor(C2,Wb[3]) or C2-Wb[3];C3=Bband(Xm,8)~=0 and Bxor(C3,Wb[4]) or C3-Wb[4] end end;",
            read_col_operand(0),
            read_col_operand(1),
            read_col_operand(2),
            read_col_operand(3),
        );
        let state_step = if active_dual {
            "if VState==VCol then RawPc=RawPc+1 elseif VState~=true and VState~=KReadyTag then RawPc=VState-VmPcKey;VState=VCol elseif VState==true then break elseif KPending then KPending=false else Guard[1]=true;return end".to_string()
        } else {
            format!(
                "if VState==VCol then RawPc=RawPc+1 elseif VState~=true and VState~=KReadyTag then RawPc=VState-VmPcKey;VState=VCol elseif VState==true then local VPerm=VCol[{bk_permit}];VCol[{bk_permit}]=nil;KcPc,KcOp,KcId,KcTk=VPerm[1],VPerm[2],VPerm[3],VPerm[4];@COLD@local Cr=VCol[{bk_pend}][(RawPc+{bk_relay_salt})%4+1];local Ck=Lbxor(RawPc,VmPcKey,{bk_pend_mask});local Cv=getK();if Guard[1] then return end;{cache_access}Cr[Ck]=Cv;VState=KReadyTag else Guard[1]=true;return end"
            )
        };
        let header=format!("OpWord,({ph_expr_word})+VmMask,NextPc,VmRow,VmMask");
        let retire="RetirePlan and RetirePlan[NextPc]";
        let snapshot=if intense {
            format!("OpSite=frz({{{header}{frozen_operands},{retire}}});")
        }else {
            format!("local OpRecord;if HotOperands[{wb_base_w}+OpWire] then OpRecord={{{header},{scalar_operands},{retire}}} else {cold_vec_pack}OpRecord={{{header}{frozen_operands},{retire}}} end;OpSite=frz(OpRecord);")
        };
        format!(
            "{state_step};PH=ResolvedSites[RawPc];if PH then VmSite=PH;RawPc=PH[3];{warm_row_assign}VmMask=PH[5];PH=PH[2]-VmMask else local StartPc=RawPc;local NextPc=RawPc;local Hop=VState[{bk_skip}][NextPc];if Hop then local Hops=0;repeat NextPc=Hop;Hops=Hops+1;Hop=VState[{bk_skip}][NextPc] until not Hop or Hops>=8;PH=ResolvedSites[NextPc] end;if PH then ResolvedSites[StartPc]=PH;VmSite=PH;RawPc=PH[3];{warm_row_assign}VmMask=PH[5];PH=PH[2]-VmMask else if NextPc>proto[15] then CodeMeta[18](NextPc);if Guard[1] then return end end;VmRow=VState[{bk_rows}][NextPc];VmMask=VState[{bk_masks}][VmRow];local OpWord=proto[9][VmRow];local OpSite=VState[{bk_ops}][VmRow];if not OpSite or OpSite[1]~=OpWord then local VmOpKey=(proto[17]*{cache_proto_factor}+{opcode_salt})%255+1;local VmOpStride=CodeMeta[9];local OpCols=proto[10];local RowOff=(NextPc-1)*4;local OpWire=OpSBox[(Bxor(OpWord,Bband(VmMask,255))-VmOpKey-NextPc*VmOpStride)%256];{cold_col_reads}OpSite=frz({{OpWord,({ph_expr_word})+VmMask,NextPc,VmRow,VmMask{frozen_operands},RetirePlan and RetirePlan[NextPc]}});VState[{bk_ops}][VmRow]=OpSite end;VmSite=OpSite;PH=OpSite[2]-VmMask;if {skip_cond} then ResolvedSites[NextPc]=OpSite;ResolvedSites[StartPc]=OpSite end;RawPc=NextPc end end"
        ).replace(&format!("OpSite=frz({{{header}{frozen_operands},{retire}}});"),&snapshot)
        .replace(&format!("VState[{bk_ops}][VmRow]=OpSite end;"),
            &if has_protected {format!("VState[{bk_ops}][VmRow]=OpSite;if KProtected then ProtectedSnapshots[OpSite]=CodeMeta end end;")}
            else {format!("VState[{bk_ops}][VmRow]=OpSite end;")})
    };
    let next_step0 = make_next_step(
        isa,
        wb_mask0,
        0,
        w0_key_xor,
        &format!("Bband(Lbxor(Root0,Root2,{w0_ph_salt}),4194303)"),
    );
    let next_step1 = world1.as_ref().map(|w1| {
        make_next_step(
            w1.isa,
            wb_mask1,
            256,
            w1_key_xor,
            &format!("Bband(Lbxor(Root1,Root3,{w1_ph_salt}),4194303)"),
        )
    });

    let frame_fields: HashMap<&str,String> = HashMap::new();
    let mut poly = emit::Rng::new(seed ^ 0x7c1d_55a3_90fe_2b44);
    let mut synth_op_seq = 0usize;

    let mut build_world_dispatch = |world_idx: usize,
                                    w_isa: &IsaTable,
                                    w_weights: &HashMap<u8, u64>,
                                    w_string_wires: &HashSet<u8>,
                                    w_retire_wires: &HashSet<u8>,
                                    w_synth: &crate::synth::SynthTable,
                                    w_opnames: &HashMap<i64, [String; 4]>,
                                    w_decoys: &[(i64, String)],
                                    tail_off: u32|
     -> Vec<(i64, u64, String)> {
        let mut dispatch: Vec<(i64, u64, String)> =
            Vec::with_capacity(w_isa.active.len() + w_synth.ops.len() + w_decoys.len());
        let mut real_cover_rng = emit::Rng::new(seed ^ 0x6f2a_84c1_d93b_e715 ^ (world_idx as u64));
        let mut covered_real = 0usize;
        for &(wire, ir_op, variant, perm) in &w_isa.active {
            let ph = w_isa.ph_of(wire);
            let weight = w_weights.get(&wire).copied().unwrap_or(1);
            let raw_body = if ir_op == op::UNLOCK {
                let mut unlock = format!("do local Receipt=ReadyBlocks[RawPc];if Receipt then if not Lisfrz(Receipt) or Receipt[1]~=a or Receipt[2]~=b or Receipt[3]~=VmFlowKey or Receipt[4]~=CodeMeta[8] then Guard[1]=true;return end else if a~=RawPc+1 or b<1 or a+b-1>proto[8] then Guard[1]=true;return end;CodeMeta[18](a+b-1);if Guard[1] then return end;local VmPiBias=proto[17]*{cache_proto_factor};local VmOpKey=(VmPiBias+{opcode_salt})%255+1;local VmOpStride=CodeMeta[9];local OPC=proto[9];local OpCols=proto[10];local Bs=Bxor(c,VmSmcKey);local Fs=Bxor(d,VmSmcKey,VmFlowKey,Blsh(VmFlowKey,14),Blsh(VmFlowKey,7));for Bi=a,a+b-1 do ");
                let _ = write!(unlock,"local VmRow={};local VmMask={cache_mask};local RowOff=(Bi-1)*4;",row_at("Bi"));
                let _ = write!(unlock,
                    "Bs=Bxor(Bs,Blsh(Bs,{s1}));Bs=Bxor(Bs,Brsh(Bs,{s2}));Bs=Bxor(Bs,Blsh(Bs,{s3}));\
Fs=Bxor(Fs,Blsh(Fs,{s1}));Fs=Bxor(Fs,Brsh(Fs,{s2}));Fs=Bxor(Fs,Blsh(Fs,{s3}));\
local Bm=Bband(VmMask,255);local Bw=Bxor(Bband(Bxor(OPC[VmRow],Bm)-VmOpKey-Bi*VmOpStride,255),Bband(Bs,255),Bband(Fs,255));OPC[VmRow]=Bxor(Bband(Bw+VmOpKey+Bi*VmOpStride,255),Bm);\
OpCols[RowOff+1]=Bxor(OpCols[RowOff+1],Bs,Bband(Brsh(Fs,8),127));\
Bs=(Bs+{add})%4294967296;\
Bs=Bxor(Bs,Blsh(Bs,{s1}));Bs=Bxor(Bs,Brsh(Bs,{s2}));Bs=Bxor(Bs,Blsh(Bs,{s3}));\
OpCols[RowOff+2]=Bxor(OpCols[RowOff+2],Bs,Bband(Brsh(Fs,15),127));\
OpCols[RowOff+3]=Bxor(OpCols[RowOff+3],Brol(Bs,{rc}),Bband(Brsh(Fs,22),127));\
OpCols[RowOff+4]=Bxor(OpCols[RowOff+4],Bror(Bs,{rd}),Bband(Bror(Fs,29),127));",
                    s1 = smc.s1, s2 = smc.s2, s3 = smc.s3, add = smc.add, rc = smc.rot_c, rd = smc.rot_d
                );
                unlock.push_str(&crate::execution::OperandBraid::derive(seed).restore_luau());
                let _ = write!(unlock, "end;ReadyBlocks[RawPc]=frz({{a,b,VmFlowKey,CodeMeta[8]}}) end;VState[{bk_skip}][RawPc]=RawPc+1 end");
                unlock
            } else {
                capture_layout.handler(&flat_handler_v7(ir_op, variant, &mut poly)).replace("__LF_BK_SKIP", &bk_skip.to_string())
            };
            let mut body = raw_body;
            if indirect_branches {
                if let Some(slot)=crate::cff::target_slot(ir_op) {
                    let opv=["a","b","c"][slot];
                    body=format!("{opv}=BranchTargets[RawPc] or ResolveBr({opv});if Guard[1] then return end;{body}");
                }
            }
            if live_globals&&matches!(ir_op,op::GETGLOBAL|op::GETGLOBALFIELD){body=body.replace("GTAB[b]","GTAB[b]()");}
            if guest_environment && matches!(ir_op,op::CALL|op::CALL0|op::CALL1|op::CALL2|op::CALL3|op::CALL4|op::CALL5|op::CALL6) {
                body=crate::guestenv::adapt(&body,false,crate::ast::Expr::Name("gfenv".into()));
            }
            if ir_op == op::CALL {
                let vcall_arms = (0..=7)
                    .map(|n| {
                        let args = (1..=n).map(|i| format!(",R[a+{i}]")).collect::<String>();
                        format!(
                            "{} b=={n} then R[a]=RUN(child,VmCr[2],nil,PROTOS,PAY,Guard{args})",
                            if n == 0 { "if" } else { "elseif" }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                body = format!(
                    "do local VmCr=c==1 and b<=7 and ClosureMeta[R[a]];if VmCr then local child=VmCr[1];CallSeq=(CallSeq+1)%4294967296;RunTicket=Lbxor(child[14][10],CallSeq,LayerSeal,{run_salt});RunProto=child;{vcall_arms} end else {body} end end"
                );
            } else if let Some(argc) = match ir_op {
                op::CALL0 => Some(0usize),
                op::CALL1 => Some(1),
                op::CALL2 => Some(2),
                op::CALL3 => Some(3),
                op::CALL4 => Some(4),
                op::CALL5 => Some(5),
                op::CALL6 => Some(6),
                _ => None,
            } {
                let args = (1..=argc).map(|i| format!(",R[a+{i}]")).collect::<String>();
                body = format!(
                    "do local VmCr=ClosureMeta[R[a]];if VmCr then local child=VmCr[1];CallSeq=(CallSeq+1)%4294967296;RunTicket=Lbxor(child[14][10],CallSeq,LayerSeal,{run_salt});RunProto=child;R[a]=RUN(child,VmCr[2],nil,PROTOS,PAY,Guard{args}) else {body} end end"
                );
            }
            #[cfg(test)]
            if std::env::var_os("LUAFUR_PROFILE_OPS").is_some() {body=format!("__ProfileOp({ir_op});{body}");}

            let kid = match ir_op {
                op::LOADK | op::DEBUGINFO | op::SETFIELD | op::CMPJMPK => Some("b"),
                op::GETFIELD
                | op::SELF
                | op::ADDK
                | op::SUBK
                | op::MULK
                | op::DIVK
                | op::SUBKL
                | op::MULKL
                | op::DIVKL
                | op::GETINDEXK
                | op::GETUPVALINDEXK
                | op::GETGLOBALFIELD
                | op::SELFCALL0
                | op::SELFCALL1R => Some("c"),
                op::ADDUPK | op::SUBUPK | op::MULUPK | op::DIVUPK | op::MULUPKL | op::ADDFIELD => Some("d"),
                _ => None,
            };
            let k_prefix = if let Some(ki) = kid {
                body = body.replace("getK()", "KValue");
                let is_acc = matches!(
                    ir_op,
                    op::GETFIELD
                        | op::SETFIELD
                        | op::SELF
                        | op::GETINDEXK
                        | op::GETUPVALINDEXK
                        | op::ADDUPK
                        | op::SUBUPK
                        | op::MULUPK
                        | op::DIVUPK
                        | op::MULUPKL
                        | op::GETGLOBALFIELD
                        | op::SELFCALL0
                        | op::SELFCALL1R
                        | op::ADDFIELD
                );
                let has_str = w_string_wires.contains(&wire);
                let fetch_call = format!(
                    "local FSt;KValue,FSt=FetchK({ki},{is_acc},{has_str});if FSt==1 then continue elseif FSt==2 then return end"
                );
                if !matches!(
                    ir_op,
                    op::GETFIELD
                        | op::SETFIELD
                        | op::SELF
                        | op::GETGLOBALFIELD
                        | op::SELFCALL0
                        | op::SELFCALL1R
                        | op::ADDFIELD
                ) {
                    format!(
                        "local KValue;local VmNv=NumSites and NumSites[{ki}+CacheIndexBase];if VmNv and VState==VCol then KValue=VmNv*{num_inv_lit} else {fetch_call} end;"
                    )
                } else {
                    format!("local KValue;{fetch_call};")
                }
            } else {
                String::new()
            };

            let arity: usize = crate::codec::op_arity(ir_op);
            if w_retire_wires.contains(&wire) && matches!(ir_op,op::TESTJMP|op::CMPJMP|op::CMPJMPK|op::FORLOOP|op::TFORLOOP) {
                body.push_str(";RetireStr()");
            }
            if kid.is_some() {body.push_str(";KValue=nil");}
            if active_dual {
                let switch_var = match ir_op {
                    op::JMP => Some("b"),
                    op::TESTJMP => Some("d"),
                    op::FORPREP | op::FORLOOP | op::TFORLOOP => Some("c"),
                    _ => None,
                };
                if let Some(dv) = switch_var {
                    body.push_str(&format!(";if {dv}~=0 and Bband(VmFlowKey,7)~=VmDispatchMode then break end"));
                }
            }
            body = format!("{k_prefix}{body}");

            let names = &w_opnames[&ph];
            let replacements: HashMap<&str, String> =
                ["a", "b", "c", "d"].into_iter().zip(names.iter().cloned()).collect();
            let body = inline_builtins(&body, &replacements, "");
            let branch = if arity == 0 {
                body
            } else {
                let mut order: Vec<usize> = (0..arity).collect();
                emit::Rng::new(seed ^ (ph as u64).wrapping_mul(0x3b41_9fd7_820c_6ea5))
                    .shuffle(&mut order);
                let vars = order.iter().map(|&j| names[j].as_str()).collect::<Vec<_>>().join(",");
                if intense {
                    let reads = order
                        .iter()
                        .map(|&j| format!("I{}", perm[j]))
                        .collect::<Vec<_>>()
                        .join(",");
                    format!("local {vars}={reads};{body}")
                } else if weight>=8 || (indirect_branches&&crate::cff::target_slot(ir_op).is_some()) {
                    let reads=order.iter().map(|&j|lanes.read("VmSite","VmMask",perm[j])).collect::<Vec<_>>().join(",");
                    format!("local {vars}={reads};{body}")
                } else {
                    let uses_vec = order.iter().any(|&j| perm[j] < 3);
                    let wide_op = matches!(ir_op, op::CALL | op::RETURN | op::VARARG | op::SETLIST | op::UNLOCK);
                    if wide_op && uses_vec {
                        let reads = order
                            .iter()
                            .map(|&j| {
                                let col_idx = perm[j];
                                if col_idx < 3 {
                                    format!("(Vw==0 and {} or {})", vector_fields.read("Vd",vec_pos[col_idx]), wide_read(col_idx))
                                } else {
                                    l3_read.to_string()
                                }
                            })
                            .collect::<Vec<_>>()
                            .join(",");
                        format!("local Vw=VmSite[9];local Vd=Vw==0 and {vec_decode_expr};local {vars}={reads};{body}")
                    } else if uses_vec {
                        let reads = order
                            .iter()
                            .map(|&j| {
                                let col_idx = perm[j];
                                if col_idx < 3 {
                                    vector_fields.read("Vd",vec_pos[col_idx])
                                } else {
                                    l3_read.to_string()
                                }
                            })
                            .collect::<Vec<_>>()
                            .join(",");
                        format!("local Vd={vec_decode_expr};local {vars}={reads};{body}")
                    } else {
                        let reads = order
                            .iter()
                            .map(|_| l3_read.to_string())
                            .collect::<Vec<_>>()
                            .join(",");
                        format!("local {vars}={reads};{body}")
                    }
                }
            };
            // Decorative covers are omitted only from main-VM handlers. Keep
            // VM1 covers and the following live state/failure checks intact.
            let branch = if !intense && weight <= 12 && covered_real < 48 && (real_cover_rng.next() % 5) != 0 {
                covered_real += 1;
                main_dispatch_cover(&mut real_cover_rng, &branch)
            } else if !intense && weight <= 20 && (poly.next() % 2) == 0 {
                match poly.next() % 4 {
                    0 => format!("if VmFlowKey>=0 then {branch} elseif PH<0 then Guard[1]=true;return else RawPc=RawPc+1 end"),
                    1 => format!("if RawPc<0 then Guard[1]=true;return elseif VmPcKey>=0 then {branch} else PH=0 end"),
                    2 => format!("if VmMask<0 then PH=PH+1 elseif VmFlowKey~=0 then {branch} else Guard[1]=true;return end"),
                    _ => format!("if Guard[1] then return elseif RawPc>=0 then {branch} else Guard[1]=true;return end"),
                }
            } else {
                branch
            };
            dispatch.push((ph, weight, branch));
        }

        // Synthesized program-specific multi-instruction superinstructions for this world.
        for sop in &w_synth.ops {
            let ph = w_isa.ph_of(sop.wire);
            let weight = w_weights.get(&sop.wire).copied().unwrap_or(sop.weight.max(1));
            let k = sop.steps.len();
            let mut full = String::new();
            for (step_j, &step_op) in sop.steps.iter().enumerate() {
                let step_perm = sop.step_perms[step_j];
                let arity = crate::codec::op_arity(step_op);
                let step_names: [String; 4] = std::array::from_fn(|_| {
                    synth_op_seq += 1;
                    format!("__LnxSOp{synth_op_seq}")
                });
                let replacements: HashMap<&str, String> =
                    ["a", "b", "c", "d"].into_iter().zip(step_names.iter().cloned()).collect();
                let mut step_body = capture_layout.handler(&flat_handler_v7(step_op, (poly.next() & 1) as u8, &mut poly))
                    .replace("__LF_BK_SKIP", &bk_skip.to_string());
                if live_globals && step_op == op::GETGLOBAL {
                    step_body = step_body.replace("GTAB[b]", "GTAB[b]()");
                }
                if guest_environment && matches!(step_op, op::CALL0 | op::CALL1 | op::CALL2 | op::CALL3) {
                    step_body = crate::guestenv::adapt(
                        &step_body,
                        false,
                        crate::ast::Expr::Name("gfenv".into()),
                    );
                }
                if let Some(argc) = match step_op {
                    op::CALL0 => Some(0usize),
                    op::CALL1 => Some(1),
                    op::CALL2 => Some(2),
                    op::CALL3 => Some(3),
                    _ => None,
                } {
                    let args = (1..=argc).map(|i| format!(",R[a+{i}]")).collect::<String>();
                    step_body = format!(
                        "do local VmCr=ClosureMeta[R[a]];if VmCr then local child=VmCr[1];CallSeq=(CallSeq+1)%4294967296;RunTicket=Lbxor(child[14][10],CallSeq,LayerSeal,{run_salt});RunProto=child;R[a]=RUN(child,VmCr[2],nil,PROTOS,PAY,Guard{args}) else {step_body} end;if Guard[1] then return end end"
                    );
                }
                let step_body = inline_builtins(&step_body, &replacements, "");
                let mut order: Vec<usize> = (0..arity).collect();
                emit::Rng::new(
                    seed ^ (ph as u64).wrapping_mul(0x3b41_9fd7_820c_6ea5) ^ (step_j as u64),
                )
                .shuffle(&mut order);
                let vars = order.iter().map(|&j| step_names[j].as_str()).collect::<Vec<_>>().join(",");
                let uses_vec = order.iter().any(|&j| step_perm[j] < 3);
                if step_j == 0 {
                    if arity == 0 {
                        let _ = write!(full, "{step_body};");
                    } else if weight>=8 {
                        let reads=order.iter().map(|&j|lanes.read("VmSite","VmMask",step_perm[j])).collect::<Vec<_>>().join(",");
                        let _=write!(full,"do local {vars}={reads};{step_body} end;");
                    } else if uses_vec {
                        let reads = order
                            .iter()
                            .map(|&j| {
                                let col_idx = step_perm[j];
                                if col_idx < 3 {
                                    vector_fields.read("Vd",vec_pos[col_idx])
                                } else {
                                    l3_read.to_string()
                                }
                            })
                            .collect::<Vec<_>>()
                            .join(",");
                        let _ = write!(full, "do local Vd={vec_decode_expr};local {vars}={reads};{step_body} end;");
                    } else {
                        let reads = order.iter().map(|_| l3_read.to_string()).collect::<Vec<_>>().join(",");
                        let _ = write!(full, "do local {vars}={reads};{step_body} end;");
                    }
                } else {
                    let wk = sop.tail_wb_keys[step_j - 1] + tail_off;
                    let tail_fetch = format!(
                        "local Ts=TailSites[RawPc+{step_j}];if not Ts then if RawPc+{step_j}>proto[15] then CodeMeta[18](RawPc+{step_j});if Guard[1] then return end end;CapsulePermit=RawPc+{step_j};Ts=FetchTail(proto,VCol,TailSites,RawPc+{step_j},{wk},{},VmRewriteKey,VmFlowKey,PrepareCapsule);if not Ts or Guard[1] then Guard[1]=true;return end end;",weight>=8
                    );
                    if arity == 0 {
                        let _ = write!(full, "do {tail_fetch}{step_body} end;");
                    } else if weight>=8 {
                        // Every operand in this frozen scalar snapshot shares
                        // its first-slot mask. Read that slot once for multi-
                        // operand tails, keeping the masked layout unchanged.
                        let (mask,bind)=if arity>1 {("TailMask","local TailMask=Ts[1];")}else{("Ts[1]","")};
                        let reads=order.iter().map(|&j|tail_lanes.read("Ts",mask,step_perm[j])).collect::<Vec<_>>().join(",");
                        let _=write!(full,"do {tail_fetch}{bind}local {vars}={reads};{step_body} end;");
                    } else if uses_vec {
                        let reads = order
                            .iter()
                            .map(|&j| {
                                let col_idx = step_perm[j];
                                if col_idx < 3 {
                                    vector_fields.read("Vd",vec_pos[col_idx])
                                } else {
                                    tail_l3_read.to_string()
                                }
                            })
                            .collect::<Vec<_>>()
                            .join(",");
                        let _ = write!(
                            full,
                            "do {tail_fetch}local Vd={tail_vec_decode};local {vars}={reads};{step_body} end;"
                        );
                    } else {
                        let reads = order.iter().map(|_| tail_l3_read.to_string()).collect::<Vec<_>>().join(",");
                        let _ = write!(full, "do {tail_fetch}local {vars}={reads};{step_body} end;");
                    }
                }
            }
            let _ = write!(full, "RawPc=RawPc+{}", k - 1);
            let full = if !intense && weight <= 8 && covered_real < 56 {
                covered_real += 1;
                main_dispatch_cover(&mut real_cover_rng, &full)
            } else {
                full
            };
            dispatch.push((ph, weight, full));
        }

        // Decoy dispatch branches.
        let mut decoy_branch_rng = emit::Rng::new(seed ^ 0x93b4_01d2_7cf8_6e55 ^ (world_idx as u64));
        for &(ph, ref key) in w_decoys {
            let names = &w_opnames[&ph];
            let replacements: HashMap<&str, String> =
                ["a", "b", "c", "d"].into_iter().zip(names.iter().cloned()).collect();
            let mut order: Vec<usize> = (0..3).collect();
            emit::Rng::new(seed ^ (ph as u64).wrapping_mul(0x3b41_9fd7_820c_6ea5)).shuffle(&mut order);
            let vars = order.iter().map(|&j| names[j].as_str()).collect::<Vec<_>>().join(",");
            let decoy_call = format!("Sref:{key}(R,MAP,W,getK,upvals,a,b,c,top,RawPc);Guard[1]=true;return");
            let body = inline_builtins(&decoy_call, &replacements, "");
            let branch = if intense {
                let reads = order.iter().map(|&j| format!("I{j}")).collect::<Vec<_>>().join(",");
                format!("local {vars}={reads};{body}")
            } else {
                let reads = order.iter().map(|&j| vector_fields.read("Vd",vec_pos[j])).collect::<Vec<_>>().join(",");
                format!("local Vd={vec_decode_expr};local {vars}={reads};{body}")
            };
            dispatch.push((ph, 1, cover_dispatch_block(&mut decoy_branch_rng, &branch)));
        }
        dispatch
    };

    let mut dispatch0 = if has_w0 {
        build_world_dispatch(0, isa, wire_weights, string_wires, retire_wires, synth, operand_names, decoys, 0)
    } else {
        Vec::new()
    };
    let mut dispatch1 = if let Some(ref w1) = world1 {
        // Give World 1 its own disjoint 22-bit decoy opcode branches reusing Sref decoy methods.
        let mut w1_used_ph: HashSet<i64> = w1.isa.active.iter().map(|(w, _, _, _)| w1.isa.ph_of(*w)).collect();
        w1_used_ph.extend(w1.synth.ops.iter().map(|s| w1.isa.ph_of(s.wire)));
        w1_used_ph.extend(dispatch0.iter().map(|(ph, _, _)| *ph));
        let mut w1_dec_rng = emit::Rng::new(seed ^ 0x4a71_d0c3_8e52_9f1b);
        let mut w1_decoys: Vec<(i64, String)> = Vec::new();
        let mut w1_opnames_ext = w1.operand_names.clone();
        let mut w1_dec_seq = 0usize;
        for (_, key) in decoys.iter().cycle().take(10.min(decoys.len().saturating_mul(2))) {
            let mut dph = ((w1_dec_rng.next() % 4_194_000) + 128) as i64;
            while !w1_used_ph.insert(dph) {
                dph = (dph + 17) % 4_194_300 + 1;
            }
            let dnames: [String; 4] = std::array::from_fn(|_| {
                w1_dec_seq += 1;
                format!("__LnxW1D{w1_dec_seq}")
            });
            w1_opnames_ext.insert(dph, dnames);
            w1_decoys.push((dph, key.clone()));
        }
        build_world_dispatch(
            1,
            w1.isa,
            w1.wire_weights,
            w1.string_wires,
            w1.retire_wires,
            w1.synth,
            &w1_opnames_ext,
            &w1_decoys,
            512,
        )
    } else {
        Vec::new()
    };
    let has_synth = !synth.is_empty() || world1.as_ref().is_some_and(|w1| !w1.synth.is_empty());

    let mut raw_selectors: Vec<i64> = dispatch0.iter().map(|(id, _, _)| *id).collect();
    raw_selectors.extend(dispatch1.iter().map(|(id, _, _)| *id));
    let protected_layer = if has_protected {
        Some(crate::intense::generate_protected_layer(&raw_selectors, seed, bk_ops))
    } else {
        None
    };
    let routing=if intense {
        let routing=crate::intense::generate_with_lanes(&raw_selectors,seed,&lanes);
        for (id,_,_) in &mut dispatch0 {
            *id=routing.aliases[id];
        }
        Some(routing)
    }else{None};
    let mut dispatch_rng = emit::Rng::new(seed ^ 0x77c1_2a9b_40fe_8d53);
    dispatch_rng.shuffle(&mut dispatch0);
    let mut dispatch_rng1 = emit::Rng::new(seed ^ 0x42e9_8c31_5a7f_1b0d);
    dispatch_rng1.shuffle(&mut dispatch1);

    // Emit +/- masked boot-level column salts, copied into RUN locals once per frame
    // to avoid upvalue reads on every hot-loop operand decode.
    let mut salt_rng = emit::Rng::new(seed ^ 0x61a4_29f0_83c7_4de1);
    let masked_salt = |s: u32, rng: &mut emit::Rng| -> String {
        let v = f64::from(s);
        if let Some((base, is_add, delta)) = crate::numeric::add_sub_mask(v, rng) {
            let op = if is_add { "+" } else { "-" };
            format!("{}{op}{}", emit::lua_number(base), emit::lua_number(delta))
        } else {
            s.to_string()
        }
    };
    // Native buffer+bit32 char assembly from 3-byte masked `vector` chunks (ephemeral result,
    // scratch buffer zeroed after every read; zero plaintext strings retained in cache).
    let mut vm = if used_access_lens.is_empty() {
        String::from("local function AccessChars() return nil end\n")
    } else {
        let mut s = format!(
            "local AccBuf=Bcr(32)\nlocal function AccessChars(Ns,Nm)\n{}local Nn=Ns[5]\nlocal VmNm=Vcr(Bband(Nm,65535)+1,Bband(Brsh(Nm,8),65535)+1,Bband(Brsh(Nm,16),65535)+1)\nlocal Off=0\nfor Ci=6,#Ns do\nlocal Av=",vector_bind
        );
        if acc_vec_rev {
            s.push_str("VmNm-Ns[Ci]");
        } else {
            s.push_str("Ns[Ci]-VmNm");
        }
        s.push_str(&format!(
            "\nBwu8(AccBuf,Off,Bband({},255))\nif Off+1<Nn then Bwu8(AccBuf,Off+1,Bband({},255)) end\nif Off+2<Nn then Bwu8(AccBuf,Off+2,Bband({},255)) end\nOff=Off+3\nend\nlocal Out=readstr(AccBuf,0,Nn);Bfl(AccBuf,0,0,Nn);return Out\nend\n",
            vector_fields.read("Av",0),vector_fields.read("Av",1),vector_fields.read("Av",2)
        ));
        s
    };
    if vector_active {vm.insert_str(0,&vector_fields.prelude());}
    if has_protected {vm.push_str(&crate::intense::protected_cipher(seed));}
    // First-call normalization of VM-owned records; no guest tables or probes.
    let mut table_rng=emit::Rng::new(seed^0x8c45_a6e1_107b_32d9);
    // Prototype field lists use physical slots; scalar proto accesses below
    // are remapped with RUN. Metadata retains its stable internal ABI.
    // Operand columns live in a flat Lua array at proto[10] (checked by TableProtoReset).
    let proto_checks=[4,5,6,9,10,16].iter().map(|&i|pf[i].to_string()).collect::<Vec<_>>().join(",");
    let meta_checks=[8,13,14,15,16,19,20,21,24,28,30,31,32,33,34].iter().map(usize::to_string).collect::<Vec<_>>().join(",");
    let weak_mode=obf_internal_str("__mode",&mut table_rng);let weak_keys=obf_internal_str("k",&mut table_rng);
    if has_protected {vm.push_str(&format!("local ProtectedSnapshots=sm({{}},{{[{weak_mode}]={weak_keys}}})\n"));}
    vm.push_str(&include_str!("internalTableGuard.luau").replace("__LF_TABLE_PROTO_FIELDS()",&proto_checks).replace("__LF_TABLE_META_FIELDS()",&meta_checks).replace("__LF_TABLE_WEAK_MODE()",&weak_mode).replace("__LF_TABLE_WEAK_KEYS()",&weak_keys));
    // Private closure registry, VM-to-VM call table, masked numeric cache, and one-use invocation ticket.
    let _ = writeln!(
        vm,
        "local ClosureTable=sm({{}},{{[{weak_mode}]={weak_keys}}})\n\
         local ClosureMeta=sm({{}},{{[{weak_mode}]={weak_keys}}})\n\
         local NumBank=sm({{}},{{[{weak_mode}]={weak_keys}}})\n\
         local CallSeq,RunTicket,RunProto,Dispatch=0,nil,nil,nil\n\
         local ChunkEnv,ChunkProtos,ChunkPay,ChunkGuard=GTAB,PROTOS,PAY,Guard"
    );
    vm.push_str("local RewriteEpochs,BlockPlans,CapsuleBank=sm({},{__mode=\"k\"}),sm({},{__mode=\"k\"}),sm({},{__mode=\"k\"})\n");
    // A global bound prevents access sites in a large application from retaining
    // an unbounded number of masked byte arrays (at most 32 bytes per record).
    vm.push_str(&wire_bias_table);
    vm.push_str(&hot_wire_table);
    vm.push_str("local AccessBudget=4096\nlocal CipherBudget={4096}\n");
    if has_protected {
        vm.push_str("local PVault={}\n");
    }
    let _ = write!(vm,
        "local BCs0,BCs1,BCs2,BCs3={},{},{},{}\n",
        masked_salt(cache_salts[0], &mut salt_rng),
        masked_salt(cache_salts[1], &mut salt_rng),
        masked_salt(cache_salts[2], &mut salt_rng),
        masked_salt(cache_salts[3], &mut salt_rng),
    );
    vm.push_str("\n");
    if has_synth {
        let _ = writeln!(
            vm,
            "local function FetchTail(proto,VCol,TailSites,Tp,Wk,Hot,RewriteKey,FlowKey,PrepareCapsule)\n\
  local Tr=VCol[{bk_rows}][Tp];local Tm=VCol[{bk_masks}][Tr];local OpCols=proto[10];local RowOff=(Tp-1)*4\n\
  if not PrepareCapsule(Tp) then return end;{rewrite_tail}\
  local C0,C1,C2,C3=Bxor(OpCols[RowOff+1],Tm,BCs0),Bxor(OpCols[RowOff+2],Tm,BCs1),Bxor(OpCols[RowOff+3],Tm,BCs2),Bxor(OpCols[RowOff+4],Tm,BCs3)\n\
  local Wb=WireBias[Wk];if Wb then C0,C1,C2,C3=C0-Wb[1],C1-Wb[2],C2-Wb[3],C3-Wb[4] end\n\
  if Hot then local Ts=frz({{Tm,{scalar_tail}}});TailSites[Tp]=Ts;return Ts end\n\
  local VmVecMask=Vcr(Bband(Tm,65535)+1,Bband(Brsh(Tm,8),65535)+1,Bband(Brsh(Tm,16),65535)+1)\n\
  local Ts=frz({{Tm,{enc_vec_expr},VmVecMask,{tail_l3_store}}});TailSites[Tp]=Ts;return Ts\n\
end"
        );
    }
    vm.push_str(crate::execution::function_key_cache());
    if indirect_branches {vm.push_str(branch_directory);}
    for world in 0..2 {
        if mode_mask&(1<<(world+6))!=0 {
            vm.push_str(&mode_map_source(if world==0 {&dispatch0}else{&dispatch1},world,seed));
        }
    }
    for world in 0..2 {
        if mode_needs_bias(mode_mask,world) {
            let _=writeln!(vm,"local VmModeBias{world}=Bband(Bxor(Root{world},Root{},{}),4194303)+4194304",world+2,mode_salts[world]);
        }
    }
    let pi_warm = if need_warm_opc { "  local PI=proto[17]\n" } else { "" };
    let function_key_start=if intense {"local VmWrapKey,VmDataKey=FunctionKeyFor(proto,CodeMeta);if not VmWrapKey then return end;VmWrapKey=nil"}else{
        "local VmRewriteKey,VmDataKey=FunctionKeyFor(proto,CodeMeta);if not VmRewriteKey then return end;VmRewriteKey=Bxor(VmRewriteKey[1],Brol(VmRewriteKey[2],7),Brol(VmRewriteKey[3],13),Brol(VmRewriteKey[4],21))"
    };
    let flow_salt = crate::codec::flow_salt(seed);
    let branch_bind=if indirect_branches {crate::cff::bindings(seed)}else{String::new()};
    let (flow_mask, flow_fallback) = if dual_world { (16383u32, 1u32) } else { (16382u32, 2u32) };
    let _ = writeln!(
        vm,
        "local function RUN(proto,upvals,va,PROTOS,PAY,Guard,A1,A2,A3,A4,A5,A6,A7)\n\
  local Rtk,Rep=RunTicket,RunProto;RunTicket,RunProto=nil,nil\n\
  if Guard~=ChunkGuard or PROTOS~=ChunkProtos or PAY~=ChunkPay or RealEnv~=ChunkEnv or Rep~=proto or Rtk==nil then ChunkGuard[1]=true;return end\n\
  if Guard[1] then return end\n\
  {vector_bind}\
  local TableNew=TableSeen[upvals]~=proto\n\
  if TableNew and (not TableProtoReset(proto) or not TableReset(PROTOS) or not TableReset(upvals) or not TableReset(va)) then return end\n\
  local Lty,Lisfrz,Lbxor,LTySt,LTyFn=Bty,isfrz,Bxor,TySt,TyFn\n\
  local CodeMeta=proto[14]\n\
  local VmPcKey=Lbxor(Rtk,CallSeq,LayerSeal,{run_salt})\n\
  if VmPcKey~=CodeMeta[10] then Guard[1]=true;return end\n\
  {function_key_start}\n\
  {branch_bind}\n\
  local ReadyBlocks=BlockPlans[CodeMeta];if not ReadyBlocks then ReadyBlocks={{}};BlockPlans[CodeMeta]=ReadyBlocks end\n\
  local VmFlowKey=Bband(Lbxor(VmPcKey,VmSmcKey,proto[17]*40503,{flow_salt}),{flow_mask})\n\
  if VmFlowKey==0 then VmFlowKey={flow_fallback} end\n\
  local KProtected=CodeMeta[25]==1",
    );
    vm.push_str(pi_warm);
    let _=writeln!(vm,"  local AccessOwner,NameRoot=CodeMeta[31],nil;if AccessOwner then if {owner_guard} then Guard[1]=true;return end;NameRoot=AccessOwner[10] end\n  local ValueSites=CodeMeta[32]");
    vm.push_str("  local StringPlan,RetirePlan=CodeMeta[33],CodeMeta[34];local FrameStrings,FrameSites,FrameOwner;local FrameShift,FrameStringCount,FrameStringBytes,FrameSiteCount=0,0,0,0;if StringPlan then if not Lisfrz(StringPlan) or not RetirePlan or not Lisfrz(RetirePlan) then Guard[1]=true;return end;FrameShift=(Root0+Root2+VmPcKey)%1048576+1 end\n");
    vm.push_str("  local CacheIndexBase=VmPcKey+1\n");
    let row_cap_pad = row_bias + 256;
    let tail_decl = if has_synth { ",TailSites" } else { "" };
    let tail_warm = if has_synth { ";TailSites=CodeMeta[36]" } else { "" };
    let tail_cold = if has_synth {
        "TailSites=CodeMeta[36];if not TailSites then TailSites={};CodeMeta[36]=TailSites end;"
    } else {
        ""
    };
    let opc_decl = if need_warm_opc { "OPC," } else { "" };
    let opc_warm = if need_warm_opc { "OPC,ResolvedSites,ScalarSites,KeySites=proto[9],CodeMeta[20],CodeMeta[14],CodeMeta[28]" } else { "ResolvedSites,ScalarSites,KeySites=CodeMeta[20],CodeMeta[14],CodeMeta[28]" };
    let opc_cold_decl = if need_warm_opc { "" } else { "local OPC;" };
    let art_bind_check = match art_root_slot {
        Some(slot) => format!("if CodeMeta[21]~=Sref[{slot}] then Guard[1]=true;return end;"),
        None => String::new(),
    };
    let pv_open_code = if has_protected {
        let mut pv_rng = emit::Rng::new(seed ^ 0x5056_7c3a_91e4_b2d8);
        let pv_m1 = (pv_rng.next() % 30000) * 2 + 1001;
        let pv_b1 = (pv_rng.next() as u32) | 1;
        let pv_m2 = (pv_rng.next() % 30000) * 2 + 1001;
        let pv_b2 = (pv_rng.next() as u32) | 1;
        let pv_seal_salt = (pv_rng.next() as u32) | 1;
        let [d_k1, d_k2, d_iv0, d_iv1] = emit::pv_domain_salts(seed);
        let mut pv_states = Vec::with_capacity(8);
        while pv_states.len() < 8 {
            let st = (pv_rng.next() % 900_000 + 10_000) as i64;
            if !pv_states.contains(&st) {
                pv_states.push(st);
            }
        }
        let (s0, s_hit, s_key, s_dec, s_mac, s_done, s_trap0, s_trap1) = (
            pv_states[0],
            pv_states[1],
            pv_states[2],
            pv_states[3],
            pv_states[4],
            pv_states[5],
            pv_states[6],
            pv_states[7],
        );
        let xnoise_hit = xtea_noise(&mut pv_rng, None);
        let xnoise_trap0 = xtea_noise(&mut pv_rng, None);
        let xnoise_trap1 = xtea_noise(&mut pv_rng, None);
        let mut pv_cases: Vec<(i64, String)> = vec![
            (
                s0,
                format!(
                    "PvPi=proto[17];PvB=Bxor((PvPi*{pv_m1}+{pv_b1})%4294967296,Root1,VmSmcKey)%4093;\
                     PvS=Bxor((PvPi*{pv_m2}+VmPcKey)%4294967296,Root3,{pv_b2});\
                     PvSeal=Bxor(PvB,PvS,VmPcKey,Root0,{pv_seal_salt});\
                     PvRow=PVault[PvB];PvEnt=PvRow and PvRow[PvS];\
                     if PvEnt then PvSt={s_hit} else PvSt={s_key} end"
                ),
            ),
            (
                s_hit,
                format!(
                    "{xnoise_hit};if not Lisfrz(PvEnt) or PvEnt[2]~=PvSeal then Guard[1]=true;return end;\
                     PvSrc,PvOff,PvLen=PvEnt[1],0,PvEnt[3];PvSt={s_done}"
                ),
            ),
            (
                s_key,
                format!(
                    "if not CodeMeta[8] then local A,B,C,D=Bsun(Fmt4,CodeMeta[6]);local E,F,G,H=xcombw(A,B,C,D,Root0,Root1,Root2,Root3);CodeMeta[8]=frz({{E,F,G,H}});CodeMeta[6]=nil end;\
                     local PvKey=CodeMeta[8];local PvE,PvF,PvG,PvH=PvKey[1],PvKey[2],PvKey[3],PvKey[4];\
                     PvK0,PvK1=xbd(Bxor(PvE,(PvPi*40503)%4294967296),Bxor(PvF,VmPcKey,{d_k1}),PvE,PvF,PvG,PvH);\
                     PvK2,PvK3=xbd(Bxor(PvG,VmSmcKey),Bxor(PvH,PvPi,{d_k2}),PvE,PvF,PvG,PvH);\
                     PvClen=CodeMeta[7];if PvClen<9 then Guard[1]=true;return end;PvPlen=PvClen-8;\
                     PvSt={s_dec}"
                ),
            ),
            (
                s_dec,
                format!(
                    "PvCt=readstr(PAY,co,PvPlen);PvM0,PvM1=Bsun(Fmt2,readstr(PAY,co+PvPlen,8));\
                     PvNonce=Bxor((PvPi*51853)%4294967296,VmPcKey,CodeMeta[3]*65536+CodeMeta[4]*256+CodeMeta[5]);\
                     PvDec=dxd(PvCt,PvNonce,PvK0,PvK1,PvK2,PvK3);\
                     if not PvDec or #PvDec~=PvPlen then Guard[1]=true;return end;\
                     PvSt={s_mac}"
                ),
            ),
            (
                s_mac,
                format!(
                    "PvIv0=Bxor(VmSmcKey,(PvPi*36293)%4294967296,{d_iv0});\
                     PvIv1=Bxor(VmPcKey,(CodeMeta[9]*257+PvPi)%4294967296,{d_iv1});\
                     PvC0,PvC1=xmac(PvDec,PvK0,PvK1,PvK2,PvK3,PvIv0,PvIv1,PvPlen);\
                     PvK0,PvK1,PvK2,PvK3,PvCt=nil,nil,nil,nil,nil;\
                     if PvC0~=PvM0 or PvC1~=PvM1 then PvDec=nil;Guard[1]=true;return end;\
                     local PvBuf=bfs(PvDec);PvDec=nil;\
                     if not PvRow then PvRow={{}};PVault[PvB]=PvRow end;\
                     PvRow[PvS]=frz({{PvBuf,PvSeal,PvPlen}});\
                     PvSrc,PvOff,PvLen=PvBuf,0,PvPlen;PvSt={s_done}"
                ),
            ),
            (s_trap0, format!("{xnoise_trap0};Guard[1]=true;return")),
            (s_trap1, format!("{xnoise_trap1};Guard[1]=true;return")),
        ];
        pv_rng.shuffle(&mut pv_cases);
        let mut pv_dispatch = String::new();
        build_range_dispatch(&mut pv_dispatch, "PvSt", &pv_cases, "Guard[1]=true;return", 12, &mut pv_rng);
        format!(
            "local PvSrc,PvOff,PvLen=PAY,co,CodeMeta[7]\n\
          if KProtected then\n\
            local PvPi,PvB,PvS,PvSeal,PvRow,PvEnt,PvK0,PvK1,PvK2,PvK3,PvClen,PvPlen,PvCt,PvM0,PvM1,PvNonce,PvDec,PvIv0,PvIv1,PvC0,PvC1\n\
            PvSrc=nil;local PvSt={s0}\n\
            while PvSt~={s_done} do\n\
{pv_dispatch}\
            end\n\
            if not PvSrc then Guard[1]=true;return end\n\
          end\n\
          CodeNext=ContextOpen(PvSrc,PvOff,PvLen,CodeMeta[3],CodeMeta[4],CodeMeta[5],VmSmcKey,__LF_UNLOCK_COLUMN)"
        )
    } else {
        "CodeNext=ContextOpen(PAY,co,CodeMeta[7],CodeMeta[3],CodeMeta[4],CodeMeta[5],VmSmcKey,__LF_UNLOCK_COLUMN)".to_string()
    };
    let _ = writeln!(
        vm,
        "  local RawPc=0\n  local PH\n  local KcPc,KcOp,KcId,KcTk;local NextDecode\n  local VCol=CodeMeta[24]\n  local ColdInit=not VCol\n  local {opc_decl}ResolvedSites,ScalarSites,KeySites,NumSites{tail_decl}\n  if VCol then\n    {opc_warm}{tail_warm};if not KProtected then NumSites=NumBank[CodeMeta] end\n  else\n    {art_bind_check}local co=proto[7]\n    local VmPiBias=proto[17]*{cache_proto_factor}\n    local VmOpStride=CodeMeta[9]\n    local VmOpKey=(VmPiBias+{opcode_salt})%255+1\n    local KMask=VmPcKey\n    if not KProtected then KeySites=CodeMeta[28];if not KeySites then KeySites={{}};CodeMeta[28]=KeySites end;if not CodeMeta[30] then CodeMeta[30]=CipherBudget end;ScalarSites=CodeMeta[14];if not ScalarSites then ScalarSites={{}};CodeMeta[14]=ScalarSites end;NumSites=NumBank[CodeMeta];if not NumSites then NumSites={{}};NumBank[CodeMeta]=NumSites end end\n    if not CodeMeta[13] then CodeMeta[13]={{}} end\n    if not CodeMeta[15] then CodeMeta[15],CodeMeta[16]={{}},{{}} end\n    if not CodeMeta[19] then CodeMeta[19]={{}} end\n    ResolvedSites=CodeMeta[20];if not ResolvedSites then ResolvedSites={{}};CodeMeta[20]=ResolvedSites end\n    {tail_cold}{opc_cold_decl}OPC=proto[9]\n    local OpCols=proto[10]\n    if not OPC then\n      local CodeLen=proto[8]\n      OPC=CodeLen>64 and tnew(CodeLen+{row_cap_pad}) or {{}}\n      OpCols=CodeLen>64 and tnew(CodeLen*4) or {{}}\n      proto[9],proto[10]=OPC,OpCols\n    end\n    local ensure=CodeMeta[18]\n    if not ensure then\n      local CodeQ,CodeNext\n      ensure=function(idx)\n        local fr=proto[15];if fr>=idx then return end\n        if not CodeNext then CodeQ={{}};{pv_open_code} end\n        local CodeState,CodeOffset=CodeMeta[1],CodeMeta[2]\n        local Cs0,Cs1,Cs2,Cs3=BCs0,BCs1,BCs2,BCs3\n        while fr<idx do\n          local CodeOK;CodeOK,CodeState,CodeOffset=CodeNext(CodeQ,CodeState,CodeOffset,true);if not CodeOK then Guard[1]=true;return end"
    );
    let _ = writeln!(
        vm,
        "          local VmRow={};CodeMeta[15][fr+1]=VmRow;local VmMask={cache_mask};CodeMeta[13][VmRow]=VmMask;OPC[VmRow]=Bxor((CodeQ[0]+VmOpKey+(fr+1)*VmOpStride)%256,Bband(VmMask,255))",
        row_at("fr+1")
    );
    vm.push_str(
        "          local RowOff=fr*4\n\
          OpCols[RowOff+1]=Bxor(CodeQ[1],VmMask,Cs0)\n\
          OpCols[RowOff+2]=Bxor(CodeQ[2],VmMask,Cs1)\n\
          OpCols[RowOff+3]=Bxor(CodeQ[3],VmMask,Cs2)\n\
          OpCols[RowOff+4]=Bxor(CodeQ[4],VmMask,Cs3)\n",
    );
    let _=writeln!(vm,"          if CodeQ[5] then proto[16][fr+1]=CodeQ[5];CodeQ[5]=nil end;fr=fr+1\n        end\n        CodeMeta[1]=CodeState;CodeMeta[2]=CodeOffset;proto[15]=fr\n      end\n      CodeMeta[18]=ensure\n    end\n    VCol={{[{bk_meta}]=CodeMeta,[{bk_k}]=proto[6],[{bk_caps}]=proto[16],[{bk_skip}]=CodeMeta[19],[{bk_masks}]=CodeMeta[13],[{bk_rows}]=CodeMeta[15],[{bk_ops}]=CodeMeta[16],[{bk_pend}]={{{{}},{{}},{{}},{{}}}},[{bk_art}]=CodeMeta[21]}}\n    CodeMeta[24]=VCol\n  end"
    );
    // Private VM2 + context-checked getK inside RUN (initialized lazily on first cold constant read).
    let service=crate::constants::context_vm2_mode(roblox,seed,macro_layer).replacen("local function VM2(","local function VM2Core(DecoderEnv,",1);
    let (cache,core)=service.split_once("local function VM2Core(").expect("VM2 declaration");
    let core=core.replacen(")\n",")\nif DecoderEnv~=RealEnv then Guard[1]=true;return end\n",1);
    let initialize=format!("if not VM2 then local function VM2Core({core}VM2=function(...) if Guard[1] then return end;return VM2Core(RealEnv,...) end;__LF_STAGE_ENV(VM2,Guard) end");
    let getter=crate::constants::context_decoder_v7(roblox, &crate::constants::slots(seed), "PH", seed);
    let getter=if macro_layer{getter}else{getter.replace("if tag<7 or (tag>=31 and tag<=35) then","if tag<4 or (tag>=31 and tag<=35) then").replace("if (tag<4 or (tag>=31 and tag<=35)) and Chit","if Chit").replace("if Cok and (tag<4 or (tag>=31 and tag<=35)) and ki<4096","if Cok and ki<4096")};
    let getter=getter
        .replace("if not VM2 then InitVM2() end",&initialize)
        .replace("__LF_NUM_SCALE",&num_scale_lit)
        .replacen("local function getK(","getK=function(",1)
        .replace("KToken",&format!("VCol[{bk_tok}]"))
        .replace("local d=K[ki+1]",&format!("local d=VCol[{bk_k}][ki+1]"))
        .replace("local ccap=Caps[RawPc]",&format!("local ccap=VCol[{bk_caps}][RawPc]"));
    vm.push_str(&crate::execution::capsule_preparer(seed,has_synth));
    vm.push_str("local getK\n");
    if let Some((ref p_prelude, _)) = protected_layer {
        vm.push_str(p_prelude);
    }
    if let Some(routing)=&routing {vm.push_str(&routing.prelude);}

    // Warm flat register allocation + single-branch parameter unpack.
    vm.push_str(&format!("  local R,Open=tnew(proto[3]),nil\n  if TableNew then if (ColdInit and not TableProtoReset(proto)) or not TableReset(R) then return end;TableSeen[upvals]=proto end\n  local VCaps,VK\n  if not KProtected then VCaps,VK=VCol[{bk_caps}],VCol[{bk_k}] end\n  local va2,vn\n  if va then local np=proto[1];if proto[2]>=1 and proto[2]<2 then vn=(va.n or #va)-np;if vn<0 then vn=0 end;va2=tnew(vn);if vn>0 then tmove(va,np+1,np+vn,1,va2) end else vn=0 end;if np>0 then tmove(va,1,np,1,R) end;for i=1,va.n or #va do va[i]=nil end;va=nil else vn=0;local np=proto[1];if np>0 then R[1]=A1;if np>1 then R[2]=A2;if np>2 then R[3]=A3;if np>3 then R[4]=A4;if np>4 then R[5]=A5;if np>5 then R[6]=A6;if np>6 then R[7]=A7 end end end end end end end;if KProtected then A1,A2,A3,A4,A5,A6,A7=nil,nil,nil,nil,nil,nil,nil end end\n"));
    let _ = writeln!(
        vm,
        "  local VState=1+VmPcKey\n  local top=1\n  local VmRow,VmMask,VmSite"
    );
    let kind_slot = crate::constants::slots(seed)[0];
    let _ = writeln!(
        vm,
        "  local function FetchK(FKi,FAcc,FStr)\n\
           local CacheSlot,CacheBank,Fr,LastString\n\
           if FStr then\n\
             CacheSlot=FKi+1+FrameShift;CacheBank=CacheSlot%4+1\n\
             Fr=FrameSites and FrameSites[RawPc]\n\
             if Fr and (not Lisfrz(Fr) or Fr[1]~=VmSite or Fr[2]~=CacheSlot) then Guard[1]=true;return nil,2 end\n\
             local Cached=Fr and FrameStrings and FrameStrings[CacheBank][CacheSlot]\n\
             if Cached then if not Lisfrz(Cached) or Cached[5]~=Fr[3] or Lty(Cached[2])~=LTyFn then Guard[1]=true;return nil,2 end;return Cached[2](),0 end\n\
             LastString=VmSite[10] and VmSite[10][1]\n\
           end\n\
           local KValue\n\
           local Fs=FStr and FrameStrings and FrameStrings[CacheBank][CacheSlot]\n\
           if Fs then\n\
             local Fc=VCaps[RawPc]\n\
             if not Lisfrz(Fs) or Fs[1]~=VK[FKi+1] or Fs[3]~=FrameOwner or Fs[4]~=CodeMeta[8] or Lty(Fs[2])~=LTyFn or not Fc or Fc[5]~=FKi then Guard[1]=true;return nil,2 end\n\
             KValue=Fs[2]()\n\
           else\n\
             if VState==KReadyTag then\n\
               local Cr=VCol[{bk_pend}][(RawPc+{bk_relay_salt})%4+1];local Ck=Lbxor(RawPc,VmPcKey,{bk_pend_mask});KValue=Cr[Ck];Cr[Ck]=nil;VState=VCol\n\
             else\n\
               local Ns=FAcc and KeySites and KeySites[RawPc]\n\
               if Ns then\n\
                 if not Lisfrz(Ns) or Ns[1]~=AccessOwner or Ns[2]~=VmSite or Ns[3]~=VCaps[RawPc] or Ns[4]~=VK[FKi+1] then Guard[1]=true;return nil,2 end\n\
                 KValue=AccessChars(Ns,Lbxor(NameRoot,RawPc))\n\
               else\n\
                 local Site=not KProtected and ScalarSites[FKi+CacheIndexBase]\n\
                 if Site then KValue=Site[2]()\n\
                 elseif getK and ValueSites and ValueSites[RawPc] then\n\
                   local VTok=VCol[{bk_tok}];if not VTok then VTok={{}};VCol[{bk_tok}]=VTok end\n\
                   KcPc,KcOp,KcId,KcTk=RawPc,PH,FKi,VTok;KValue=getK();if Guard[1] then return nil,2 end\n\
                 else\n\
                   local VTok=VState[{bk_tok}];if not VTok then VTok={{}};VState[{bk_tok}]=VTok end\n\
                   VState[{bk_permit}]=FAcc and {{RawPc,PH,FKi,VTok,true}} or {{RawPc,PH,FKi,VTok}};VState=true;return nil,1\n\
                 end\n\
               end\n\
             end\n\
             if FStr and not LastString and StringPlan and StringPlan[FKi+1] and Lty(KValue)==LTySt and FrameStringCount<1024 and #KValue<=65536-FrameStringBytes then\n\
               local Fd=VK[FKi+1];local Ft=Lbxor(Fd[{kind_slot}],VmPcKey)\n\
               if (Ft>=7 and Ft<=18) or Ft==36 then\n\
                 if not FrameStrings then FrameStrings={{{{}},{{}},{{}},{{}}}};FrameOwner={{}} end\n\
                 local CacheTicket=(CodeMeta[35] or 0)+1;if CacheTicket>=4503599627370495 then Guard[1]=true;return nil,2 end\n\
                 CodeMeta[35]=CacheTicket;local CacheValue=KValue\n\
                 FrameStrings[CacheBank][CacheSlot]=frz({{Fd,function()return CacheValue end,FrameOwner,CodeMeta[8],CacheTicket,#KValue}})\n\
                 FrameStringCount=FrameStringCount+1;FrameStringBytes=FrameStringBytes+#KValue\n\
               end\n\
             end\n\
           end\n\
           if FStr then\n\
             if not LastString and FrameStrings and FrameStrings[CacheBank][CacheSlot] and not Fr and FrameSiteCount<1024 then\n\
               if not FrameSites then FrameSites={{}} end\n\
               FrameSites[RawPc]=frz({{VmSite,CacheSlot,FrameStrings[CacheBank][CacheSlot][5]}});FrameSiteCount=FrameSiteCount+1\n\
             end\n\
             if LastString and FrameStrings then\n\
               local Dead=FrameStrings[CacheBank][CacheSlot]\n\
               if Dead then FrameStrings[CacheBank][CacheSlot]=nil;FrameStringCount=FrameStringCount-1;FrameStringBytes=FrameStringBytes-Dead[6];if FrameStringCount==0 then FrameStrings=nil end end\n\
             end\n\
           end\n\
           return KValue,0\n\
         end\n\
         local function RetireStr()\n\
           if FrameStrings and VmSite[10] then\n\
             local Dest=VState~=VCol and VState-VmPcKey or RawPc+1\n\
             local DeadSlots=VmSite[10][2][Dest]\n\
             if DeadSlots then\n\
               for Di=1,#DeadSlots do local Ds=DeadSlots[Di]+FrameShift;local Db=FrameStrings[Ds%4+1];local Dead=Db[Ds];if Dead then Db[Ds]=nil;FrameStringCount=FrameStringCount-1;FrameStringBytes=FrameStringBytes-Dead[6] end end\n\
               if FrameStringCount==0 then FrameStrings=nil end\n\
             end\n\
           end\n\
         end"
    );
    if indirect_branches {
        let _ = writeln!(
            vm,
            "  local function ResolveBr(BTok)\n    {}\n    return BTok\n  end",
            crate::cff::resolve("BTok", seed, heavy_cff)
        );
    }
    let cold_call = format!("if not getK then local KMask=VmPcKey;{cache}local VM2\n{getter} end;");

    // Each independent ISA has four schedulers. All preserve the original PH
    // for constant permits and protected dispatch checks; view 3 uses a frozen
    // indirect selector directory rather than an affine comparison.
    let emit_mode=|out:&mut String,mode:u8,arr:&[(i64,u64,String)],indent:usize| {
        build_mode_dispatch(out,mode,arr,mode_bias[(mode&1) as usize],seed,indent);
    };

    if active_dual {
        vm.push_str("  local KPending=false\n  while true do\n");
        let _ = writeln!(
            vm,
            "    if VState==true then local VPerm=VCol[{bk_permit}];VCol[{bk_permit}]=nil;KcPc,KcOp,KcId,KcTk=VPerm[1],VPerm[2],VPerm[3],VPerm[4];{cold_call}local Cr=VCol[{bk_pend}][(RawPc+{bk_relay_salt})%4+1];local Ck=Lbxor(RawPc,VmPcKey,{bk_pend_mask});local Cv=getK();if Guard[1] then return end;{cache_access}Cr[Ck]=Cv;VState=KReadyTag;KPending=true end"
        );
        vm.push_str("    local VmDispatchMode=Bband(VmFlowKey,7)\n");
        let mut first=true;
        for mode in 0..8u8 {
            if mode_mask&(1<<mode)==0 {continue;}
            let _=writeln!(vm,"    {} VmDispatchMode=={mode} then\n      while true do\n        if Guard[1] then return end",if first {"if"}else{"elseif"});
            first=false;
            let next=if mode&1==0 {&next_step0}else{next_step1.as_ref().expect("reachable world 1")};
            let _=writeln!(vm,"        {next}");
            if let Some((_,ref p_step))=protected_layer {let _=writeln!(vm,"        {p_step}");}
            emit_mode(&mut vm,mode,if mode&1==0 {&dispatch0}else{&dispatch1},8);
            vm.push_str("      end\n");
        }
        vm.push_str("    else Guard[1]=true;return end\n  end\nend\n");
    } else if !has_w0 && next_step1.is_some() {
        let ns1 = next_step1.unwrap().replace("@COLD@", &cold_call);
        vm.push_str("  while true do\n    if Guard[1] then return end\n");
        let _ = writeln!(vm, "    {ns1}");
        if let Some((_, ref p_step)) = protected_layer {
            let _ = writeln!(vm, "    {p_step}");
        }
        emit_mode(&mut vm,mode_mask.trailing_zeros() as u8,&dispatch1,4);
        vm.push_str("  end\nend\n");
    } else {
        let ns0 = next_step0.replace("@COLD@", &cold_call);
        vm.push_str("  while true do\n    if Guard[1] then return end\n");
        let _ = writeln!(vm, "    {ns0}");
        if let Some((_, ref p_step)) = protected_layer {
            let _ = writeln!(vm, "    {p_step}");
        }
        if let Some(routing)=&routing {let _=writeln!(vm,"{}",routing.step);}
        emit_mode(&mut vm,if intense {0}else{mode_mask.trailing_zeros() as u8},&dispatch0,4);
        vm.push_str("  end\nend\n");
    }
    let vm=crate::execution::bind_ensure(&vm,seed);
    inline_builtins(&remap_proto_fields(&vm.replace("RUN(","RUN(RealEnv,").replace("GTAB[","RealEnv["), pf), &frame_fields, "VFrame")
}

// ============================================================================
// Isolated VM1 Bootstrap Interpreter (Format 5)
// ============================================================================

fn bootstrap_constant_column(ir_op:usize)->Option<usize> {
    match ir_op {
        op::LOADK|op::DEBUGINFO|op::SETFIELD|op::CMPJMPK=>Some(2),
        op::GETFIELD|op::SELF|op::ADDK|op::SUBK|op::MULK|op::DIVK
        |op::SUBKL|op::MULKL|op::DIVKL|op::GETINDEXK|op::GETUPVALINDEXK
        |op::GETGLOBALFIELD|op::SELFCALL0|op::SELFCALL1R=>Some(3),
        op::ADDUPK|op::SUBUPK|op::MULUPK|op::DIVUPK|op::MULUPKL|op::ADDFIELD=>Some(4),
        _=>None,
    }
}

fn emit_vm_bootstrap(
    opnum: &[i64],
    decoys: &[(i64, String)],
    _scratch_key: &str,
    operand_names: &HashMap<i64, [String; 4]>,
    chain_seed: u32,
    seed: u64,
    pf: &[usize; 18],
    _roblox: bool,
    keys: &crate::crypto::BuildKeys,
    proto_count: usize,
    cell_slot: usize,
    used_ops: &HashSet<usize>,
    v1_op_sbox: &[u8; 256],
    has_encstr: bool,
    guest_environment:bool,
    live_globals:bool,
) -> String {
    let map_seed = (emit::Rng::new(seed ^ 0x51a9_3cf7_0022_bd13).next() as u32) | 1;
    let mut row_rng = emit::Rng::new(seed ^ 0x392e_d164_8c70_f5ab);
    let row_mask = row_rng.next() % 255 + 1;
    let row_bias = row_rng.next() % 112 + 16;
    let row_at = |index: &str| format!("bxor({index},{row_mask})+{row_bias}");
    let current_row = row_at("pc");

    let mut cache_rng = emit::Rng::new(seed ^ 0xb793_208d_6a4e_15cf);
    let cache_row_factor = (cache_rng.next() % 32768) * 2 + 1;
    let cache_proto_factor = (cache_rng.next() % 32768) * 2 + 1;
    let cache_base = cache_rng.next() as u32;
    let cache_salts: [u32; 4] = std::array::from_fn(|_| cache_rng.next() as u32);
    let opcode_salt = cache_rng.next() % 255;
    let v1_op_stride = (cache_rng.next() % 127) * 2 + 1;
    let v1_ph_mult = ((cache_rng.next() % 3999) as u32) * 2 + 2001;
    let v1_ph_bias = ((cache_rng.next() % 900_000) as u32) + 17;
    let v1_ph_xor = ((cache_rng.next() % 3_500_000) as u32) + 4097;
    let v1_ph_salt = (emit::Rng::new(seed ^ 0x62a9_14e7_80cd_3b51).next() as u32) | 1;
    let cipher_outer=keys.vm1_cipher_key();
    let v1_key_xor = (cipher_outer[0] ^ cipher_outer[2] ^ v1_ph_salt) & 0x3F_FFFF;
    let v1_ph_of = |sub_op: u8| -> i64 {
        let lin = (u32::from(sub_op) * v1_ph_mult + v1_ph_bias) % 4_194_304;
        i64::from(lin ^ v1_ph_xor)
    };
    let mut v1_col_perm: [usize; 4] = [0, 1, 2, 3];
    cache_rng.shuffle(&mut v1_col_perm);
    let cache_mask =
        format!("(VmRow*{cache_row_factor}+PI*{cache_proto_factor}+{cache_base})%4294967296");
    let read_operand = |column: &str, slot: usize| {
        format!("({column}[VmRow]-VmMask-{})%4294967296", cache_salts[slot])
    };
    let read_opcode = |row: &str, pc_expr: &str| {
        format!(
            "bxor((((bxor(OPC[{row}],band((({row})*{cache_row_factor}+PI*{cache_proto_factor}+{cache_base})%4294967296,255))-VmOpKey-({pc_expr})*{v1_op_stride})%256)*{v1_ph_mult}+{v1_ph_bias})%4194304,{},V1KeyMask)",
            v1_ph_xor ^ v1_key_xor
        )
    };
    let next_opcode = read_opcode(&current_row, "pc");

    // Per-opcode distinct operand bindings + per-opcode shuffled operand decode order
    // + per-build S_4 column permutation across OPA/OPB/OPC2/OPD.
    let mut perm_rng = emit::Rng::new(seed ^ 0x4c9e_18f2_b73d_05a6);
    let columns = ["OPA", "OPB", "OPC2", "OPD"];
    let mut branch_bindings = |opcode: i64, body: &str, arity: usize| -> String {
        let names = &operand_names[&opcode];
        let replacements: HashMap<&str, String> =
            ["a", "b", "c", "d"].into_iter().zip(names.iter().cloned()).collect();
        let renamed = inline_builtins(body, &replacements, "");
        if arity == 0 {
            return renamed;
        }
        let mut order: Vec<usize> = (0..arity).collect();
        perm_rng.shuffle(&mut order);
        let lhs = order.iter().map(|&idx| names[idx].as_str()).collect::<Vec<_>>().join(",");
        let rhs = order.iter().map(|&idx| {
            let phys = v1_col_perm[idx];
            read_operand(columns[phys], phys)
        }).collect::<Vec<_>>().join(",");
        format!("local {lhs}={rhs}\n      {renamed}")
    };

    let mut v1_state_rng = emit::Rng::new(seed ^ 0x61b2_9d4e_30c7_fa18);
    let mut v1_slots: Vec<i64> = (19..=499).collect();
    v1_state_rng.shuffle(&mut v1_slots);
    let (bk_pc, bk_hash, bk_chk, bk_mode) = (v1_slots[0], v1_slots[1], v1_slots[2], v1_slots[3]);
    let v1_init_hash = (v1_state_rng.next() as u32) | 1;
    let v1_init_chk = (v1_state_rng.next() as u32) | 1;

    let mut frame_rng = emit::Rng::new(seed ^ 0x819e_742b_5fd0_a63c);
    let mut frame_slots: Vec<i64> = (256..2048).collect();
    frame_rng.shuffle(&mut frame_slots);
    // Decode into locals once. A frame lookup in every range-tree comparison
    // costs both time and source bytes; only the sparse stack-top slot remains.
    let frame_names = ["top"];
    let frame_fields: HashMap<&str, String> = frame_names
        .iter()
        .enumerate()
        .map(|(index, &name)| (name, format!("[{}]", frame_slots[index])))
        .collect();
    let mut frame_decoys: Vec<String> = frame_slots[frame_names.len()..frame_names.len() + 4]
        .iter()
        .map(|slot| format!("[{slot}]={}", frame_rng.next() as u32))
        .collect();
    frame_rng.shuffle(&mut frame_decoys);

    let mut poly = emit::Rng::new(seed ^ 0x7c1d_55a3_90fe_2b44);
    let mut literal_rng = emit::Rng::new(seed ^ 0x90bd_17ec_6ad2_c4a3);
    let function_type = emit::styled_lua_string("function", &mut literal_rng);
    let iter_key = emit::styled_lua_string("__iter", &mut literal_rng);
    let scalar_string = emit::styled_lua_string("string", &mut literal_rng);
    let scalar_number = emit::styled_lua_string("number", &mut literal_rng);
    let scalar_boolean = emit::styled_lua_string("boolean", &mut literal_rng);
    let boolexpr = if poly.next() % 2 == 0 { "(b>=1 and b<2)" } else { "(b<2 and b>=1)" };
    let mir = |rng: &mut emit::Rng, x: &str, y: &str| {
        if rng.next() % 2 == 0 { x.to_string() } else { y.to_string() }
    };
    let lt = mir(&mut poly, "(R[b][@CS@]<R[c][@CS@])", "(R[c][@CS@]>R[b][@CS@])");
    let le = mir(&mut poly, "(R[b][@CS@]<=R[c][@CS@])", "(R[c][@CS@]>=R[b][@CS@])");
    let gt = mir(&mut poly, "(R[b][@CS@]>R[c][@CS@])", "(R[c][@CS@]<R[b][@CS@])");
    let ge = mir(&mut poly, "(R[b][@CS@]>=R[c][@CS@])", "(R[c][@CS@]<=R[b][@CS@])");

    let mut handlers: Vec<(usize, String)> = vec![
        (op::MOVE, store("a", "R[b][@CS@]", &mut poly)),
        (op::LOADNIL, store("a", "nil", &mut poly)),
        (op::LOADBOOL, store("a", boolexpr, &mut poly)),
        (op::LOADK, store("a", "getK()", &mut poly)),
        (op::DEBUGINFO,"do local F,N=R[a][@CS@],getK();if F==dinfo then W(a,function(Q,O,...)if Q==1 and O=='n' then return N end;if ty(Q)=='number' then Q=Q+1 end;return F(Q,O,...) end) end end".into()),
        (op::GETGLOBAL, store("a", "GTAB[b]", &mut poly)),
        (op::SETGLOBAL, "STAB[a](R[b][@CS@])".into()),
        (op::GETUPVAL, store("a", "upvals[b+1][@CS@]", &mut poly)),
        (op::SETUPVAL, "upvals[a+1][@CS@]=R[b][@CS@]".into()),
        (op::NEWTABLE, store("a", "{}", &mut poly)),
        (op::GETINDEX, store("a", "R[b][@CS@][R[c][@CS@]]", &mut poly)),
        (op::SETINDEX, "R[a][@CS@][R[b][@CS@]]=R[c][@CS@]".into()),
        (op::GETFIELD, store("a", "R[b][@CS@][getK()]", &mut poly)),
        (op::SETFIELD, "R[a][@CS@][getK()]=R[c][@CS@]".into()),
        (op::SETLIST, "do local t=R[a][@CS@];local s=b;local cnt=c;local fi=d;local e=(cnt>=MULTI) and top or (s+cnt);for i=s,e-1 do t[fi+i-s]=R[i][@CS@] end end".into()),
        (op::SELF, "do local ob=R[b][@CS@];W(a+1,ob);W(a,ob[getK()]) end".into()),
        (op::CONCAT, "do local acc=R[c][@CS@];for i=c-1,b,-1 do acc=R[i][@CS@]..acc end W(a,acc) end".into()),
        (op::JMP, "pc=a".into()),
        (op::TESTJMP, "do local v=R[a][@CS@];local tr=(v~=nil and v~=false);if tr==(b>=1 and b<2) then pc=c end end".into()),
        (op::CALL, "do local f=a;local fn=R[f][@CS@];local argc=(b>=MULTI) and (top-f-1) or b;local args={};for i=1,argc do args[i]=R[f+i][@CS@] end;local res=pack(fn(unpack(args,1,argc)));if c>=MULTI then for i=1,res.n do W(f+i-1,res[i]) end;top=f+res.n else for i=0,c-1 do W(f+i,res[i+1]) end end end".into()),
        (op::RETURN, "do local s=a;local e=(b>=MULTI) and top or (s+b);local out={};local n=0;for i=s,e-1 do n=n+1;out[n]=R[i][@CS@] end;out.n=n;return unpack(out,1,n) end".into()),
        (op::VARARG, "do local dd=a;if b>=MULTI then for i=1,vn do W(dd+i-1,va2[i]) end;top=dd+vn else for i=0,b-1 do W(dd+i,va2[i+1]) end end end".into()),
        (op::CLOSURE, "do local ci=proto[5][b+1];local child=PROTOS[ci+1];local ups={};local ud=child[4];for i=1,#ud do local de=ud[i];if de[1]<1 then ups[i]=R[de[2]] else ups[i]=upvals[de[2]+1] end end;local Fn=function(...) V1Seq=(V1Seq+1)%4294967296;V1Ticket=bxor(V1Seal,V1Seq,child[17]);return RUN(child,child,ups,pack(...),PROTOS,PAY,Guard,RootKey) end;V1Register(Fn,child,ups);W(a,Fn) end".into()),
        (op::FORPREP, "do R[a][@CS@]=R[a][@CS@]-R[a+2][@CS@];pc=b end".into()),
        (op::FORLOOP, "do local v=R[a][@CS@]+R[a+2][@CS@];local lim=R[a+1][@CS@];local st=R[a+2][@CS@];if (st>=0 and v<=lim) or (st<0 and v>=lim) then R[a][@CS@]=v;R[a+3][@CS@]=v;pc=b end end".into()),
        (op::TFORCALL, format!("do local it=R[a][@CS@];if ty(it)~={function_type} then local mt=gm(it);local im=mt and rg(mt,{iter_key});if im then local a2,c2,d2=im(it);R[a][@CS@]=a2;R[a+1][@CS@]=c2;R[a+2][@CS@]=d2 else R[a][@CS@]=nx;R[a+1][@CS@]=it;R[a+2][@CS@]=nil end;it=R[a][@CS@] end;local st=R[a+1][@CS@];local ct=R[a+2][@CS@];local res=pack(it(st,ct));for i=0,b-1 do W(a+3+i,res[i+1]) end end")),
        (op::TFORLOOP, "do local first=R[a+3][@CS@];if first~=nil then R[a+2][@CS@]=first;pc=b end end".into()),
        (op::CLOSEUP, "do for i=a,proto[3]-1 do local c2=R[i];if c2 then R[i]={[@CS@]=c2[@CS@]} end end end".into()),
        (op::CLEARSCALARS, format!("do for i=a,a+b-1 do local c2=R[i];if c2 then local tag=ty(c2[@CS@]);if tag=={scalar_string} or tag=={scalar_number} or tag=={scalar_boolean} then c2[@CS@]=nil end end end end")),
        (op::CLEARONE,format!("do local c2=R[a];if c2 and ty(c2[@CS@])=={scalar_string} then c2[@CS@]=nil end end")),
        (op::RAWFUNC, "do local ci=proto[5][b+1];local child=PROTOS[ci+1];local ups={};local ud=child[4];for i=1,#ud do local de=ud[i];if de[1]<1 then ups[i]=R[de[2]] else ups[i]=upvals[de[2]+1] end end;W(a,PACK[c+1](unpack(ups,1,#ud))) end".into()),
        (op::CRASH, "er(pc)".into()),
        (op::ADD, store("a", "R[b][@CS@]+R[c][@CS@]", &mut poly)),
        (op::SUB, store("a", "R[b][@CS@]-R[c][@CS@]", &mut poly)),
        (op::MUL, store("a", "R[b][@CS@]*R[c][@CS@]", &mut poly)),
        (op::DIV, store("a", "R[b][@CS@]/R[c][@CS@]", &mut poly)),
        (op::IDIV, store("a", "R[b][@CS@]//R[c][@CS@]", &mut poly)),
        (op::MOD, store("a", "R[b][@CS@]%R[c][@CS@]", &mut poly)),
        (op::POW, store("a", "R[b][@CS@]^R[c][@CS@]", &mut poly)),
        (op::EQ, store("a", "(R[b][@CS@]==R[c][@CS@])", &mut poly)),
        (op::NE, store("a", "(R[b][@CS@]~=R[c][@CS@])", &mut poly)),
        (op::LT, store("a", &lt, &mut poly)),
        (op::LE, store("a", &le, &mut poly)),
        (op::GT, store("a", &gt, &mut poly)),
        (op::GE, store("a", &ge, &mut poly)),
        (op::NEG, store("a", "-R[b][@CS@]", &mut poly)),
        (op::NOT, store("a", "not R[b][@CS@]", &mut poly)),
        (op::LEN, store("a", "#R[b][@CS@]", &mut poly)),
        (op::MOVE2, format!("{};{}", store("a", "R[b][@CS@]", &mut poly), store("c", "R[d][@CS@]", &mut poly))),
        (op::ADDK, store("a", "R[b][@CS@]+getK()", &mut poly)),
        (op::SUBK, store("a", "R[b][@CS@]-getK()", &mut poly)),
        (op::MULK, store("a", "R[b][@CS@]*getK()", &mut poly)),
        (op::DIVK, store("a", "R[b][@CS@]/getK()", &mut poly)),
        (op::GETINDEXK, store("a", "R[b][@CS@][getK()]", &mut poly)),
        (op::GETUPVALINDEXK, store("a", "upvals[b+1][@CS@][getK()]", &mut poly)),
        (op::CALL0, store("a", "R[a][@CS@]()", &mut poly)),
        (op::CALL1, store("a", "R[a][@CS@](R[a+1][@CS@])", &mut poly)),
        (op::CALL2, store("a", "R[a][@CS@](R[a+1][@CS@],R[a+2][@CS@])", &mut poly)),
        (op::CALL3, store("a", "R[a][@CS@](R[a+1][@CS@],R[a+2][@CS@],R[a+3][@CS@])", &mut poly)),
        (op::CALL4, store("a", "R[a][@CS@](R[a+1][@CS@],R[a+2][@CS@],R[a+3][@CS@],R[a+4][@CS@])", &mut poly)),
        (op::CALL5, store("a", "R[a][@CS@](R[a+1][@CS@],R[a+2][@CS@],R[a+3][@CS@],R[a+4][@CS@],R[a+5][@CS@])", &mut poly)),
        (op::CALL6, store("a", "R[a][@CS@](R[a+1][@CS@],R[a+2][@CS@],R[a+3][@CS@],R[a+4][@CS@],R[a+5][@CS@],R[a+6][@CS@])", &mut poly)),
        (op::FMA, store("a", "R[b][@CS@]*R[c][@CS@]+R[d][@CS@]", &mut poly)),
        (op::FMS, store("a", "R[b][@CS@]*R[c][@CS@]-R[d][@CS@]", &mut poly)),
        (op::FMAR, store("a", "R[d][@CS@]+R[b][@CS@]*R[c][@CS@]", &mut poly)),
        (op::FMSR, store("a", "R[d][@CS@]-R[b][@CS@]*R[c][@CS@]", &mut poly)),
        (op::SUBKL, store("a", "getK()-R[b][@CS@]", &mut poly)),
        (op::MULKL, store("a", "getK()*R[b][@CS@]", &mut poly)),
        (op::DIVKL, store("a", "getK()/R[b][@CS@]", &mut poly)),
        (op::CMPJMP, "do local m=d;local x,y=R[a][@CS@],R[b][@CS@];local take;if m<2 then take=x<y;if m==1 then take=not take end elseif m<4 then take=x<=y;if m==3 then take=not take end else take=x==y;if m==5 then take=not take end end;if take then pc=c end end".into()),
        (op::CMPJMPK, "do local m,x,y=d,R[a][@CS@],getK();local take;if m<2 then take=x<y;if m==1 then take=not take end elseif m<4 then take=x<=y;if m==3 then take=not take end elseif m<6 then take=x==y;if m==5 then take=not take end elseif m<8 then take=y<x;if m==7 then take=not take end else take=y<=x;if m==9 then take=not take end end;if take then pc=c end end".into()),
        (op::ADDUPK, store("a", "R[b][@CS@]+upvals[c+1][@CS@][getK()]", &mut poly)),
        (op::SUBUPK, store("a", "R[b][@CS@]-upvals[c+1][@CS@][getK()]", &mut poly)),
        (op::MULUPK, store("a", "R[b][@CS@]*upvals[c+1][@CS@][getK()]", &mut poly)),
        (op::DIVUPK, store("a", "R[b][@CS@]/upvals[c+1][@CS@][getK()]", &mut poly)),
        (op::MULUPKL, store("a", "upvals[c+1][@CS@][getK()]*R[b][@CS@]", &mut poly)),
        (op::GETGLOBALFIELD, store("a", "GTAB[b][getK()]", &mut poly)),
        (op::SELFCALL0, "do local ob=R[b][@CS@];W(a,ob[getK()](ob)) end".into()),
        (op::SELFCALL1R, "do local ob=R[b][@CS@];W(a,ob[getK()](ob,R[d][@CS@])) end".into()),
        (op::ADDFIELD, store("a", "R[b][@CS@]+R[c][@CS@][getK()]", &mut poly)),
        (op::ADDINDEX, store("a", "R[b][@CS@]+R[c][@CS@][R[d][@CS@]]", &mut poly)),
        (op::MULINDEX, store("a", "R[b][@CS@]*R[c][@CS@][R[d][@CS@]]", &mut poly)),
        (op::LOADFLOW, store("a", "band(bxor(V1Seal,b),65535)", &mut poly)),
        (op::NOP, "do end".into()),
    ];
    handlers.retain(|(id,_)| used_ops.contains(id));


    let mut entries: Vec<(usize, i64, String)> = handlers
        .iter()
        .map(|(id, body)| (*id, opnum[*id], wrap_reg_indices(&apply_cell_slot(body, cell_slot))))
        .collect();

    for (_, _, body) in &mut entries {
        *body = format!("{body}\n      ensure(pc);if Guard[1] then return end;V1Col[{bk_pc}]=pc;PH={next_opcode};continue");
    }

    let mut vm = String::new();
    vm.push_str("local function RUN(proto, proto, upvals, va, PROTOS, PAY, Guard, RootKey)\n  local V1Tk=V1Ticket;V1Ticket=nil\n  if not V1Authorize(dinfo(2,\"f\"),proto,upvals,RealEnv,PROTOS,PAY,Guard) then return end\n  if Guard[1] or V1Tk==nil or V1Tk~=bxor(V1Seal,V1Seq,proto[17]) then Guard[1]=true;return end\n  local V1Executor=dinfo(1,\"f\")\n");
    let _ = writeln!(vm, "  local VFrame={{{}}}", frame_decoys.join(","));
    vm.push_str("  local OPC,OPA,OPB,OPC2,OPD,pc,PH\n");
    vm.push_str("  local V1Sites=proto[16];if not V1Sites then V1Sites={};proto[16]=V1Sites end\n");
    vm.push_str("  local co = proto[7]\n  local K = proto[6]\n  local PI = proto[17]\n");
    let _ = writeln!(vm, "  local VmOpKey=(PI*{cache_proto_factor}+{opcode_salt})%255+1");
    vm.push_str(&crate::constants::bootstrap_frame_keys(keys, proto_count, seed));
    let decoder=crate::constants::bootstrap_decoder_v1(
        &crate::constants::slots(seed),
        "PH",
        seed,
        has_encstr,
    );
    let decoder=crate::execution::bootstrap_constant_access(&decoder);
    vm.push_str(&decoder);
    vm.push_str(
        "  OPC = proto[9]\n  if OPC then\n    OPA = proto[10]; OPB = proto[11]; OPC2 = proto[12]; OPD = proto[13]\n  else\n    OPC = {}; OPA = {}; OPB = {}; OPC2 = {}; OPD = {}\n    proto[9] = OPC; proto[10] = OPA; proto[11] = OPB; proto[12] = OPC2; proto[13] = OPD\n",
    );
    let m1 = ((chain_seed >> 8) & 127) * 2 + 1;
    let m2 = (chain_seed & 255) | 1;
    vm.push_str("    proto[15]=0\n  end\n");
    let use_columns=used_ops.iter().filter_map(|&ir|bootstrap_constant_column(ir).map(|col|(opnum[ir],col))).collect::<std::collections::BTreeMap<_,_>>();
    let use_column_fields=use_columns.iter().map(|(wire,col)|format!("[{wire}]={col}")).collect::<Vec<_>>().join(",");
    let _=writeln!(vm,"  local V1ReadColumns=frz({{{use_column_fields}}})");
    let _ = writeln!(
        vm,
        "  local function ensure(idx)\n    if dinfo(2,\"f\")~=V1Executor then Guard[1]=true;return end\n    local fr = proto[15]\n    if fr >= idx then return end\n    while fr < idx do\n      local base = co + fr * 17\n      local P = {{}}\n      for k = 0, 16 do\n        P[k] = bxor(readu8(PAY, base + k), (k * {m1} + {m2}) % 256)\n      end"
    );
    let _ = writeln!(vm, "      local VmRow={}", row_at("fr+1"));
    let _ = writeln!(vm, "      local VmMask={cache_mask}");
    let _ = writeln!(vm, "      OPC[VmRow]=bxor((V1OpSBox[P[0]]+VmOpKey+(fr+1)*{v1_op_stride})%256,band(VmMask,255))");
    let _=writeln!(vm,"      local UseColumn=V1ReadColumns[P[0]];if UseColumn then local At=(UseColumn-1)*4+1;V1Sites[fr+1]=frz({{bxor((V1OpSBox[P[0]]*{v1_ph_mult}+{v1_ph_bias})%4194304,{v1_ph_xor}),P[At]+P[At+1]*256+P[At+2]*65536+P[At+3]*16777216}}) end");
    for (slot, _) in ["OPA", "OPB", "OPC2", "OPD"].iter().enumerate() {
        let phys = v1_col_perm[slot];
        let column = columns[phys];
        let byte = slot * 4 + 1;
        let salt = cache_salts[phys];
        let _ = writeln!(
            vm,
            "      {column}[VmRow]=(P[{byte}]+P[{}]*256+P[{}]*65536+P[{}]*16777216+VmMask+{salt})%4294967296",
            byte + 1,
            byte + 2,
            byte + 3
        );
    }
    vm.push_str("      fr = fr + 1\n    end\n    proto[15] = fr\n  end\n");
    vm.push_str(
        "  local nr = proto[3]\n  local MAP = {}\n  for i = 0, nr - 1 do MAP[i] = i end\n",
    );
    let _ = writeln!(vm, "  local ms = {map_seed}");
    vm.push_str(
        "  for i = nr - 1, 1, -1 do\n    ms = bxor(ms, lshift(ms, 13)); ms = bxor(ms, rshift(ms, 17)); ms = bxor(ms, lshift(ms, 5))\n    local j = ms % (i + 1)\n    MAP[i], MAP[j] = MAP[j], MAP[i]\n  end\n  local R = {}\n  for i = 0, nr - 1 do R[i] = {} end\n  local np = proto[1]\n",
    );
    let _ = writeln!(vm, "  for i = 0, np - 1 do R[MAP[i] or i][{cell_slot}] = va[i + 1] end");
    vm.push_str(
        "  local va2 = {}\n  local vn = 0\n  if proto[2]>=1 and proto[2]<2 then\n    vn = (va.n or #va) - np\n    if vn < 0 then vn = 0 end\n    for i = 1, vn do va2[i] = va[np + i] end\n  end\n",
    );
    let _ = writeln!(
        vm,
        "  for i=1,va.n or #va do local tag=ty(va[i]);if tag=={scalar_string} or tag=={scalar_number} or tag=={scalar_boolean} then va[i]=nil end end"
    );
    let _ = writeln!(
        vm,
        "  local function W(i, v) local m = MAP[i] or i; local c = R[m]; if not c then c = {{}}; R[m] = c end; c[{cell_slot}] = v end"
    );
    let _ = writeln!(
        vm,
        "  pc = 1\n  top = 0\n  ensure(1);if Guard[1] then return end\n  PH = {}\n  local V1Col={{[{bk_pc}]=1,[{bk_hash}]={v1_init_hash},[{bk_chk}]={v1_init_chk},[{bk_mode}]=0}}\n  local V1State=V1Col\n  local V1Hash={v1_init_hash}",
        read_opcode(&row_at("1"), "1")
    );

    let mut decoy_branch_rng = emit::Rng::new(seed ^ 0x93b4_01d2_7cf8_6e55);
    let mut real_cover_rng = emit::Rng::new(seed ^ 0x2f18_6c9a_e04d_5b37);
    let mut covered_count = 0usize;
    let mut dispatch: Vec<(i64, String)> = Vec::with_capacity(entries.len() + decoys.len());
    for (ir_op, opcode, body) in entries {
        let body=if live_globals&&matches!(ir_op,op::GETGLOBAL|op::GETGLOBALFIELD){body.replace("GTAB[b]","GTAB[b]()")}else{body};
        let body=if guest_environment&&matches!(ir_op,op::CALL|op::CALL0|op::CALL1|op::CALL2|op::CALL3|op::CALL4|op::CALL5|op::CALL6) {
            crate::guestenv::adapt(&body,false,crate::ast::Expr::Name("gfenv".into()))
        }else{body};
        let kid = match ir_op {
            op::LOADK | op::DEBUGINFO | op::SETFIELD | op::CMPJMPK => Some("b"),
            op::GETFIELD
            | op::SELF
            | op::ADDK
            | op::SUBK
            | op::MULK
            | op::DIVK
            | op::SUBKL
            | op::MULKL
            | op::DIVKL
            | op::GETINDEXK
            | op::GETUPVALINDEXK
            | op::GETGLOBALFIELD
            | op::SELFCALL0
            | op::SELFCALL1R => Some("c"),
            op::ADDUPK | op::SUBUPK | op::MULUPK | op::DIVUPK | op::MULUPKL | op::ADDFIELD => Some("d"),
            _ => None,
        };
        let arity: usize = match ir_op {
            op::CRASH | op::NOP => 0,
            op::CALL0 | op::CALL1 | op::CALL2 | op::CALL3 | op::CALL4 | op::CALL5 | op::CALL6
            | op::LOADNIL | op::NEWTABLE | op::JMP | op::CLOSEUP | op::CLEARONE => 1,
            op::MOVE
            | op::LOADBOOL
            | op::LOADK | op::DEBUGINFO
            | op::GETGLOBAL
            | op::SETGLOBAL
            | op::GETUPVAL
            | op::SETUPVAL
            | op::NEG
            | op::NOT
            | op::LEN
            | op::RETURN
            | op::VARARG
            | op::CLOSURE
            | op::FORPREP
            | op::FORLOOP
            | op::TFORCALL
            | op::TFORLOOP
            | op::CLEARSCALARS
            | op::LOADFLOW => 2,
            op::SETLIST
            | op::MOVE2
            | op::FMA
            | op::FMS
            | op::FMAR
            | op::FMSR
            | op::CMPJMP
            | op::CMPJMPK
            | op::ADDUPK
            | op::SUBUPK
            | op::MULUPK
            | op::DIVUPK
            | op::MULUPKL
            | op::SELFCALL1R
            | op::ADDFIELD
            | op::ADDINDEX
            | op::MULINDEX => 4,
            _ => 3,
        };
        let context = kid.map(|ki| format!("KC={{pc,PH,{ki},KToken}};")).unwrap_or_default();
        let consume =
            if kid.is_some() { "local KValue=getK();if Guard[1] then return end;" } else { "" };
        let body = if kid.is_some() { body.replace("getK()", "KValue") } else { body };
        let mut branch = branch_bindings(opcode, &format!("{context}pc=pc+1\n      {consume}{body}"), arity);
        if covered_count < 16 && (real_cover_rng.next() % 3 != 0) {
            branch = cover_dispatch_block_mode(&mut real_cover_rng, &branch, true);
            covered_count += 1;
        }
        dispatch.push((v1_ph_of(v1_op_sbox[opcode as usize]), branch));
    }
    for (opcode, key) in decoys {
        let branch =
            branch_bindings(*opcode, &format!("Sref:{key}({DECOY_PARAMS});Guard[1]=true;return"), 3);
        dispatch.push((
            v1_ph_of(v1_op_sbox[*opcode as usize]),
            cover_dispatch_block(&mut decoy_branch_rng, &branch),
        ));
    }
    let mut dispatch_rng = emit::Rng::new(seed ^ 0x77c1_2a9b_40fe_8d53);
    dispatch_rng.shuffle(&mut dispatch);
    vm.push_str("  while true do\n    if Guard[1] then return end\n");
    let _ = writeln!(
        vm,
        "    if ty(V1State)==\"table\" then V1Col=V1State end\n\
    if V1Col[{bk_pc}]~=pc or V1Col[{bk_chk}]~={v1_init_chk} then Guard[1]=true;return end\n\
    V1Hash=bxor(rol(V1Hash,5),pc,PH);V1Col[{bk_hash}]=V1Hash\n\
    PH=PH+bxor(V1Col[{bk_hash}],V1Hash)\n\
    local V1M=V1Col[{bk_mode}]%4;V1Col[{bk_mode}]=V1M+1\n\
    if V1M==0 then V1State=V1Col elseif V1M==1 then V1State=V1Hash elseif V1M==2 then V1State=(V1Hash%2==0) else V1State=schar(65+V1Hash%26) end"
    );
    let _ = writeln!(vm, "    local VmRow={current_row};local VmMask={cache_mask}");
    build_dispatch_int(&mut vm, &dispatch, 4, &mut dispatch_rng);
    vm.push_str("  end\nend\n");
    inline_builtins(&remap_proto_fields(&vm.replace("RUN(","RUN(RealEnv,").replace("GTAB[","RealEnv["), pf), &frame_fields, "VFrame")
}

// ============================================================================
// Helpers: proto field remapping, statics hoisting, register wrapping, dispatch
// ============================================================================

fn remap_proto_fields(s: &str, pf: &[usize; 18]) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        let word = if b[i] == b'p' && s[i..].starts_with("proto[") {
            Some(5)
        } else if b[i] == b'c' && s[i..].starts_with("child[") {
            Some(5)
        } else {
            None
        };
        let prev_ok = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
        if let Some(wlen) = word {
            if prev_ok {
                let br = i + wlen;
                let mut j = br + 1;
                while j < b.len() && b[j].is_ascii_digit() {
                    j += 1;
                }
                if j > br + 1 && j < b.len() && b[j] == b']' {
                    let num: usize = s[br + 1..j].parse().unwrap();
                    let phys = if (1..=17).contains(&num) { pf[num] } else { num };
                    out.extend_from_slice(&b[i..br]);
                    out.push(b'[');
                    out.extend_from_slice(phys.to_string().as_bytes());
                    out.push(b']');
                    i = j + 1;
                    continue;
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).expect("vm source is ASCII")
}

fn move_statics(body: &str, map: &[(&str, String)]) -> String {
    let mut s = body.to_string();
    for (name, suffix) in map {
        if !suffix.starts_with(':') {
            s = s.replace(&format!("local {name} = "), &format!("Sref{suffix} = "));
            s = s.replace(&format!("local {name}="), &format!("Sref{suffix}="));
        }
    }
    let m: HashMap<&str, String> = map.iter().map(|(n, k)| (*n, k.clone())).collect();
    inline_builtins(&s, &m, "Sref")
}

fn hoist_static_fns(boot_body: &str, map: &[(&str, String)]) -> (String, Vec<String>) {
    let mut out = boot_body.to_string();
    let mut entries = Vec::new();
    for (name, suffix) in map {
        let Some(key) = suffix.strip_prefix(':') else {
            continue;
        };
        let marker = format!("local function {name}(");
        let start = if out.starts_with(&marker) {
            0
        } else {
            out.find(&format!("\n{marker}"))
                .unwrap_or_else(|| panic!("static helper {name} not found"))
                + 1
        };
        let end = emit::lua_block_end(out.as_bytes(), start + "local ".len());
        let after_open = &out[start + marker.len()..end];
        let comma = if after_open.starts_with(')') { "" } else { "," };
        entries.push(format!("{key}=function(Sref{comma}{after_open}"));
        let remove_end = end + usize::from(out.as_bytes().get(end) == Some(&b'\n'));
        out.replace_range(start..remove_end, "");
    }
    (out, entries)
}

fn inline_builtins(body: &str, bmap: &HashMap<&str, String>, recv: &str) -> String {
    let b = body.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(body.len() + 64);
    let mut i = 0;
    let mut prev: u8 = 0;
    while i < b.len() {
        let c = b[i];
        // Comments are not field-access tokens. In particular, a period at the
        // end of a comment must not suppress the following native capture.
        if c==b'-' && b.get(i+1)==Some(&b'-') {
            let start=i;i+=2;
            if let Some(len)=emit::long_bracket_len(b,i) {i+=len;} else {
                while i<b.len() && b[i]!=b'\n' {i+=1;}
            }
            out.extend_from_slice(&b[start..i]);continue;
        }
        if c == b'[' {
            if let Some(len) = emit::long_bracket_len(b, i) {
                out.extend_from_slice(&b[i..i + len]);
                prev = b']';
                i += len;
                continue;
            }
        }
        if c == b'"' || c == b'\'' {
            let q = c;
            out.push(c);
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
            prev = q;
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let word = &body[start..i];
            if prev != b'.' && prev != b':' {
                if let Some(suffix) = bmap.get(word) {
                    out.extend_from_slice(format!("{recv}{suffix}").as_bytes());
                    prev = b']';
                    continue;
                }
            }
            out.extend_from_slice(word.as_bytes());
            prev = b[i - 1];
            continue;
        }
        if c == b'.' && i + 1 < b.len() && b[i + 1] == b'.' {
            out.push(b'.');
            out.push(b'.');
            prev = b'+';
            i += 2;
            continue;
        }
        out.push(c);
        if !matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
            prev = c;
        }
        i += 1;
    }
    String::from_utf8(out).expect("vm source is ASCII")
}

fn wrap_reg_indices(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(s.len() + 32);
    let mut i = 0;
    while i < b.len() {
        let standalone = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
        if b[i] == b'R' && i + 1 < b.len() && b[i + 1] == b'[' && standalone {
            let mut depth = 0i32;
            let mut k = i + 1;
            loop {
                match b[k] {
                    b'[' => depth += 1,
                    b']' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                k += 1;
            }
            let inner = wrap_reg_indices(&s[i + 2..k]);
            out.extend_from_slice(b"R[MAP[");
            out.extend_from_slice(inner.as_bytes());
            out.extend_from_slice(b"] or ");
            out.extend_from_slice(inner.as_bytes());
            out.push(b']');
            i = k + 1;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).expect("handler bodies are ASCII")
}

/// Varied integer dispatch tree: randomizes integer guard form, comparison
/// operators (`<`, `<=`, `>`, `>=`), split pivots, and leaf shapes so no
/// uniform binary-tree signature exists across builds.
pub(crate) fn build_range_dispatch(
    out: &mut String,
    selector: &str,
    arr: &[(i64, String)],
    fallback: &str,
    indent: usize,
    rng: &mut emit::Rng,
) {
    assert!(!arr.is_empty(), "numeric dispatch must contain handlers");
    let mut sorted = arr.to_vec();
    sorted.sort_unstable_by_key(|(state, _)| *state);
    assert!(
        sorted.windows(2).all(|pair| pair[0].0 != pair[1].0),
        "duplicate numeric dispatch state"
    );
    let pad = " ".repeat(indent);
    // Range trees may compare their selector many times. Snapshot computed
    // selectors once; VM1/VM3 already pass their local decoded opcode PH.
    let simple = !selector.is_empty() && selector.bytes().enumerate().all(|(i,b)|
        b.is_ascii_alphabetic() || b==b'_' || (i>0 && b.is_ascii_digit()));
    let mut cached="DispatchValue".to_string();
    if !simple {
        while selector.contains(&cached) || fallback.contains(&cached) || arr.iter().any(|(_,s)|s.contains(&cached)) {cached.push('_');}
        let _=writeln!(out,"{pad}do local {cached}={selector}");
    }
    let selector=if simple {selector} else {cached.as_str()};
    match rng.next() % 3 {
        0 => {
            let _ = writeln!(out, "{pad}if {selector}%1~=0 then {fallback} else");
        }
        1 => {
            let _ = writeln!(out, "{pad}if {selector}~={selector} or {selector}%1~=0 then {fallback} else");
        }
        _ => {
            let _ = writeln!(out, "{pad}if not ({selector}%1==0) then {fallback} else");
        }
    }
    build_range_node(out, selector, &sorted, fallback, indent + 2, rng, None, None, false);
    let _ = writeln!(out, "{pad}end");
    if !simple {let _=writeln!(out,"{pad}end");}
}

fn build_range_node(
    out: &mut String,
    selector: &str,
    arr: &[(i64, String)],
    fallback: &str,
    indent: usize,
    rng: &mut emit::Rng,
    lower: Option<i64>,
    upper: Option<i64>,
    exact_leaf: bool,
) {
    let pad = " ".repeat(indent);
    if let [(state, body)] = arr {
        let next = state.checked_add(1).expect("numeric dispatch state overflow");
        if exact_leaf && lower != Some(*state) && upper != Some(next) && (rng.next() % 10) == 0 {
            if rng.next() & 1 == 0 {
                let _ = writeln!(out, "{pad}if {selector}=={state} then");
                for line in body.lines() {
                    let line = line.strip_prefix("      ").unwrap_or(line);
                    let _ = writeln!(out, "{pad}  {line}");
                }
                let _ = writeln!(out, "{pad}else {fallback} end");
            } else {
                let _ = writeln!(out, "{pad}if {selector}~={state} then {fallback} else");
                for line in body.lines() {
                    let line = line.strip_prefix("      ").unwrap_or(line);
                    let _ = writeln!(out, "{pad}  {line}");
                }
                let _ = writeln!(out, "{pad}end");
            }
            return;
        }
        let mut checks = Vec::new();
        if lower != Some(*state) {
            if rng.next() % 2 == 0 {
                checks.push(format!("{selector}>={state}"));
            } else {
                checks.push(format!("{selector}>{}", state - 1));
            }
        }
        if upper != Some(next) {
            if rng.next() % 2 == 0 {
                checks.push(format!("{selector}<{next}"));
            } else {
                checks.push(format!("{selector}<={state}"));
            }
        }
        if rng.next() % 2 == 0 {
            checks.reverse();
        }
        for (depth, check) in checks.iter().enumerate() {
            let _ = writeln!(out, "{pad}{}if {check} then", " ".repeat(depth * 2));
        }
        let body_pad = format!("{pad}{}", " ".repeat(checks.len() * 2));
        for line in body.lines() {
            let line = line.strip_prefix("      ").unwrap_or(line);
            let _ = writeln!(out, "{body_pad}{line}");
        }
        for depth in (0..checks.len()).rev() {
            let _ = writeln!(out, "{pad}{}else {fallback} end", " ".repeat(depth * 2));
        }
        return;
    }
    let half = arr.len() / 2;
    let mid = if arr.len() < 6 {
        half
    } else {
        match rng.next() % 3 {
            0 => half - 1,
            1 => half,
            _ => half + 1,
        }
    };
    let pivot = arr[mid].0;
    if arr.len() >= 10 && (rng.next() % 10) == 0 {
        let m1 = arr.len() / 3;
        let m2 = (arr.len() * 2) / 3;
        let p1 = arr[m1].0;
        let p2 = arr[m2].0;
        let s0 = &arr[..m1];
        let s1 = &arr[m1..m2];
        let s2 = &arr[m2..];
        if (rng.next() & 1) == 0 {
            let _ = writeln!(out, "{pad}if {selector}<{p1} then");
            build_range_node(out, selector, s0, fallback, indent + 2, rng, lower, Some(p1), exact_leaf);
            let _ = writeln!(out, "{pad}elseif {selector}<{p2} then");
            build_range_node(out, selector, s1, fallback, indent + 2, rng, Some(p1), Some(p2), exact_leaf);
            let _ = writeln!(out, "{pad}else");
            build_range_node(out, selector, s2, fallback, indent + 2, rng, Some(p2), upper, exact_leaf);
        } else {
            let _ = writeln!(out, "{pad}if {selector}>={p2} then");
            build_range_node(out, selector, s2, fallback, indent + 2, rng, Some(p2), upper, exact_leaf);
            let _ = writeln!(out, "{pad}elseif {selector}>={p1} then");
            build_range_node(out, selector, s1, fallback, indent + 2, rng, Some(p1), Some(p2), exact_leaf);
            let _ = writeln!(out, "{pad}else");
            build_range_node(out, selector, s0, fallback, indent + 2, rng, lower, Some(p1), exact_leaf);
        }
        let _ = writeln!(out, "{pad}end");
        return;
    }
    let prev_pivot = pivot - 1;
    let (left, right) = arr.split_at(mid);
    let flip = (rng.next() & 1) != 0;
    match rng.next() % 4 {
        0 => {
            if flip {
                let _ = writeln!(out, "{pad}if {pivot}>{selector} then");
            } else {
                let _ = writeln!(out, "{pad}if {selector}<{pivot} then");
            }
            build_range_node(out, selector, left, fallback, indent + 2, rng, lower, Some(pivot), exact_leaf);
            let _ = writeln!(out, "{pad}else");
            build_range_node(out, selector, right, fallback, indent + 2, rng, Some(pivot), upper, exact_leaf);
        }
        1 => {
            if flip {
                let _ = writeln!(out, "{pad}if {pivot}<={selector} then");
            } else {
                let _ = writeln!(out, "{pad}if {selector}>={pivot} then");
            }
            build_range_node(out, selector, right, fallback, indent + 2, rng, Some(pivot), upper, exact_leaf);
            let _ = writeln!(out, "{pad}else");
            build_range_node(out, selector, left, fallback, indent + 2, rng, lower, Some(pivot), exact_leaf);
        }
        2 => {
            if flip {
                let _ = writeln!(out, "{pad}if {prev_pivot}>={selector} then");
            } else {
                let _ = writeln!(out, "{pad}if {selector}<={prev_pivot} then");
            }
            build_range_node(out, selector, left, fallback, indent + 2, rng, lower, Some(pivot), exact_leaf);
            let _ = writeln!(out, "{pad}else");
            build_range_node(out, selector, right, fallback, indent + 2, rng, Some(pivot), upper, exact_leaf);
        }
        _ => {
            if flip {
                let _ = writeln!(out, "{pad}if {prev_pivot}<{selector} then");
            } else {
                let _ = writeln!(out, "{pad}if {selector}>{prev_pivot} then");
            }
            build_range_node(out, selector, right, fallback, indent + 2, rng, Some(pivot), upper, exact_leaf);
            let _ = writeln!(out, "{pad}else");
            build_range_node(out, selector, left, fallback, indent + 2, rng, lower, Some(pivot), exact_leaf);
        }
    }
    let _ = writeln!(out, "{pad}end");
}

fn build_dispatch(out: &mut String, arr: &[(i64, String)], indent: usize, rng: &mut emit::Rng) {
    build_range_dispatch(out, "PH", arr, "Guard[1]=true;return", indent, rng);
}

/// Varied binary dispatch tree for guaranteed integer selectors (omits redundant `% 1 ~= 0` fmod
/// and uses a single randomized exact-match check at sparse integer leaves).
#[allow(dead_code)]
fn build_dispatch_int(out: &mut String, arr: &[(i64, String)], indent: usize, rng: &mut emit::Rng) {
    assert!(!arr.is_empty(), "numeric dispatch must contain handlers");
    let mut sorted = arr.to_vec();
    sorted.sort_unstable_by_key(|(state, _)| *state);
    assert!(
        sorted.windows(2).all(|pair| pair[0].0 != pair[1].0),
        "duplicate numeric dispatch state"
    );
    build_range_node(out, "PH", &sorted, "Guard[1]=true;return", indent, rng, None, None, true);
}

/// Build-time frequency-weighted range dispatch tree over randomized 16-bit integer `PH` keys.
/// Keeps all randomized comparison operators and exact leaf checks while placing frequent
/// opcodes shallower in the tree regardless of their randomized key order.
fn build_weighted_dispatch_int(
    out: &mut String,
    arr: &[(i64, u64, String)],
    indent: usize,
    rng: &mut emit::Rng,
) {
    build_weighted_dispatch(out,"PH",arr,"Guard[1]=true;return",indent,rng);
}

fn mode_needs_bias(mask:u8,world:usize)->bool {mask&((1<<(world+2))|(1<<(world+4)))!=0}
fn mode_map_entries(arr:&[(i64,u64,String)],world:usize,seed:u64)->Vec<(i64,i64)> {
    let mut rng=emit::Rng::new(seed^0x6e3d_04a1_bf27_95c8^world as u64);let mut used=HashSet::new();
    arr.iter().map(|(key,_,_)|{let value=loop{let n=(rng.next()&0x3f_ffff)as i64;if used.insert(n){break n;}};(*key,value)}).collect()
}
fn mode_map_source(arr:&[(i64,u64,String)],world:usize,seed:u64)->String {
    let entries=mode_map_entries(arr,world,seed).iter().map(|(key,value)|format!("[{key}]={value}")).collect::<Vec<_>>().join(",");
    format!("local VmModeMap{world}=frz({{{entries}}})\n")
}
fn build_mode_dispatch(out:&mut String,mode:u8,arr:&[(i64,u64,String)],bias:i64,seed:u64,indent:usize) {
    assert!(mode<8);
    let mut rng=emit::Rng::new(seed^0x93a2_71fd_60c8_5be4^u64::from(mode)*0x9e37_79b9);
    let world=mode&1;let view=mode>>1;
    if view==0 {
        build_weighted_dispatch_int(out,arr,indent,&mut rng);
    }else if view==3 {
        let _=writeln!(out,"{}local VmSelect=VmModeMap{world}[PH];if VmSelect==nil then Guard[1]=true;return end"," ".repeat(indent));
        let entries=mode_map_entries(arr,usize::from(world),seed);
        let transformed=arr.iter().zip(entries).map(|((_,weight,body),(_,mapped))|(mapped,*weight,body.clone())).collect::<Vec<_>>();
        build_weighted_dispatch(out,"VmSelect",&transformed,"Guard[1]=true;return",indent,&mut rng);
    }else {
        let expression=if view==1 {format!("VmModeBias{world}-PH")}else{format!("PH+VmModeBias{world}")};
        let _=writeln!(out,"{}local VmSelect={expression}"," ".repeat(indent));
        let transformed=arr.iter().map(|(key,weight,body)|(if view==1 {bias-key}else{bias+key},*weight,body.clone())).collect::<Vec<_>>();
        build_weighted_dispatch(out,"VmSelect",&transformed,"Guard[1]=true;return",indent,&mut rng);
    }
}

/// All callers provide a local integer produced by authenticated opcode decode
/// or bit32.bxor. Keep exact sparse-state fallbacks and seeded branch variation.
pub(crate) fn build_weighted_dispatch(
    out: &mut String,
    selector: &str,
    arr: &[(i64, u64, String)],
    fallback: &str,
    indent: usize,
    rng: &mut emit::Rng,
) {
    assert!(!arr.is_empty(), "numeric dispatch must contain handlers");
    let mut sorted = arr.to_vec();
    sorted.sort_unstable_by_key(|(state, _, _)| *state);
    assert!(
        sorted.windows(2).all(|pair| pair[0].0 != pair[1].0),
        "duplicate numeric dispatch state"
    );
    let used_states: HashSet<i64> = sorted.iter().map(|(s, _, _)| *s).collect();
    build_weighted_node(out, selector, &sorted, fallback, indent, rng, None, None, &used_states);
}

fn build_weighted_node(
    out: &mut String,
    selector: &str,
    arr: &[(i64, u64, String)],
    fallback: &str,
    indent: usize,
    rng: &mut emit::Rng,
    lower: Option<i64>,
    upper: Option<i64>,
    used_states: &HashSet<i64>,
) {
    let pad = " ".repeat(indent);
    if let [(state, _, body)] = arr {
        let next = state.checked_add(1).expect("numeric dispatch state overflow");
        if lower != Some(*state) && upper != Some(next) && (rng.next() % 10) == 0 {
            match rng.next() % 4 {
                0 => {
                    let _ = writeln!(out, "{pad}if {selector}=={state} then");
                    for line in body.lines() {
                        let line = line.strip_prefix("      ").unwrap_or(line);
                        let _ = writeln!(out, "{pad}  {line}");
                    }
                    let _ = writeln!(out, "{pad}else {fallback} end");
                }
                1 => {
                    let _ = writeln!(out, "{pad}if {selector}~={state} then {fallback} else");
                    for line in body.lines() {
                        let line = line.strip_prefix("      ").unwrap_or(line);
                        let _ = writeln!(out, "{pad}  {line}");
                    }
                    let _ = writeln!(out, "{pad}end");
                }
                2 => {
                    let _ = writeln!(out, "{pad}if {state}=={selector} then");
                    for line in body.lines() {
                        let line = line.strip_prefix("      ").unwrap_or(line);
                        let _ = writeln!(out, "{pad}  {line}");
                    }
                    let _ = writeln!(out, "{pad}else {fallback} end");
                }
                _ => {
                    let _ = writeln!(out, "{pad}if {selector}-{state}==0 then");
                    for line in body.lines() {
                        let line = line.strip_prefix("      ").unwrap_or(line);
                        let _ = writeln!(out, "{pad}  {line}");
                    }
                    let _ = writeln!(out, "{pad}else {fallback} end");
                }
            }
            return;
        }
        let mut checks = Vec::new();
        if lower != Some(*state) {
            checks.push(if rng.next() & 1 == 0 {
                format!("{selector}>={state}")
            } else {
                format!("{selector}>{}", state - 1)
            });
        }
        if upper != Some(next) {
            checks.push(if rng.next() & 1 == 0 {
                format!("{selector}<{next}")
            } else {
                format!("{selector}<={state}")
            });
        }
        if rng.next() & 1 == 0 {
            checks.reverse();
        }
        for (depth, check) in checks.iter().enumerate() {
            let _ = writeln!(out, "{pad}{}if {check} then", " ".repeat(depth * 2));
        }
        let body_pad = format!("{pad}{}", " ".repeat(checks.len() * 2));
        for line in body.lines() {
            let line = line.strip_prefix("      ").unwrap_or(line);
            let _ = writeln!(out, "{body_pad}{line}");
        }
        for depth in (0..checks.len()).rev() {
            let _ = writeln!(out, "{pad}{}else {fallback} end", " ".repeat(depth * 2));
        }
        return;
    }
    let total: u64 = arr.iter().map(|(_, w, _)| (*w).max(1)).sum();
    // Peel only genuinely dominant wires. A 15% threshold repeatedly peeled
    // residual subtrees into long chains, penalizing ordinary loop handlers.
    if arr.len() > 4 {
        if let Some((hot_idx, (hot_state, hot_w, hot_body))) =
            arr.iter().enumerate().max_by_key(|(_, (_, w, _))| *w)
        {
            if (*hot_w).max(1).saturating_mul(100) >= total.saturating_mul(35) {
                let rest: Vec<(i64, u64, String)> = arr
                    .iter()
                    .enumerate()
                    .filter(|&(i, _)| i != hot_idx)
                    .map(|(_, item)| item.clone())
                    .collect();
                let _ = writeln!(out, "{pad}if {selector}=={hot_state} then");
                for line in hot_body.lines() {
                    let line = line.strip_prefix("      ").unwrap_or(line);
                    let _ = writeln!(out, "{pad}  {line}");
                }
                let _ = writeln!(out, "{pad}else");
                build_weighted_node(out, selector, &rest, fallback, indent + 2, rng, None, None, used_states);
                let _ = writeln!(out, "{pad}end");
                return;
            }
        }
    }
    // Occasional 3-way if / elseif / else range splits (~10% of larger subtrees) while
    // keeping deep nested `if op < ... then if op > ... then` trees dominant.
    if arr.len() >= 10 && (rng.next() % 10) == 0 {
        let mut m1 = arr.len() / 3;
        let mut m2 = (arr.len() * 2) / 3;
        let target1 = total / 3;
        let target2 = (total * 2) / 3;
        let mut acc = 0u64;
        let mut d1 = u64::MAX;
        let mut d2 = u64::MAX;
        for (idx, (_, w, _)) in arr.iter().enumerate().take(arr.len() - 1) {
            acc += (*w).max(1);
            let c1 = acc.abs_diff(target1);
            if c1 < d1 && idx + 1 < arr.len() - 1 {
                d1 = c1;
                m1 = idx + 1;
            }
            let c2 = acc.abs_diff(target2);
            if c2 < d2 && idx + 1 > m1 {
                d2 = c2;
                m2 = idx + 1;
            }
        }
        if m1 > 0 && m2 > m1 && m2 < arr.len() {
            let p1 = arr[m1].0;
            let p2 = arr[m2].0;
            let s0 = &arr[..m1];
            let s1 = &arr[m1..m2];
            let s2 = &arr[m2..];
            if (rng.next() & 1) == 0 {
                let _ = writeln!(out, "{pad}if {selector}<{p1} then");
                build_weighted_node(out, selector, s0, fallback, indent + 2, rng, lower, Some(p1), used_states);
                let _ = writeln!(out, "{pad}elseif {selector}<{p2} then");
                build_weighted_node(out, selector, s1, fallback, indent + 2, rng, Some(p1), Some(p2), used_states);
                let _ = writeln!(out, "{pad}else");
                build_weighted_node(out, selector, s2, fallback, indent + 2, rng, Some(p2), upper, used_states);
            } else {
                let _ = writeln!(out, "{pad}if {selector}>={p2} then");
                build_weighted_node(out, selector, s2, fallback, indent + 2, rng, Some(p2), upper, used_states);
                let _ = writeln!(out, "{pad}elseif {selector}>={p1} then");
                build_weighted_node(out, selector, s1, fallback, indent + 2, rng, Some(p1), Some(p2), used_states);
                let _ = writeln!(out, "{pad}else");
                build_weighted_node(out, selector, s0, fallback, indent + 2, rng, lower, Some(p1), used_states);
            }
            let _ = writeln!(out, "{pad}end");
            return;
        }
    }
    let mut best_mid = arr.len() / 2;
    let mut best_diff = u64::MAX;
    let mut prefix = 0u64;
    for (idx, (_, w, _)) in arr.iter().enumerate().take(arr.len() - 1) {
        prefix += (*w).max(1);
        let right = total - prefix;
        let diff = prefix.abs_diff(right);
        if diff < best_diff || (diff == best_diff && (rng.next() & 1) == 0) {
            best_diff = diff;
            best_mid = idx + 1;
        }
    }
    let pivot = arr[best_mid].0;
    let prev_pivot = pivot - 1;
    let (left, right) = arr.split_at(best_mid);
    let flip = (rng.next() & 1) != 0;
    match rng.next() % 4 {
        0 => {
            if flip {
                let _ = writeln!(out, "{pad}if {pivot}>{selector} then");
            } else {
                let _ = writeln!(out, "{pad}if {selector}<{pivot} then");
            }
            build_weighted_node(out, selector, left, fallback, indent + 2, rng, lower, Some(pivot), used_states);
            let _ = writeln!(out, "{pad}else");
            build_weighted_node(out, selector, right, fallback, indent + 2, rng, Some(pivot), upper, used_states);
        }
        1 => {
            if flip {
                let _ = writeln!(out, "{pad}if {pivot}<={selector} then");
            } else {
                let _ = writeln!(out, "{pad}if {selector}>={pivot} then");
            }
            build_weighted_node(out, selector, right, fallback, indent + 2, rng, Some(pivot), upper, used_states);
            let _ = writeln!(out, "{pad}else");
            build_weighted_node(out, selector, left, fallback, indent + 2, rng, lower, Some(pivot), used_states);
        }
        2 => {
            if flip {
                let _ = writeln!(out, "{pad}if {prev_pivot}>={selector} then");
            } else {
                let _ = writeln!(out, "{pad}if {selector}<={prev_pivot} then");
            }
            build_weighted_node(out, selector, left, fallback, indent + 2, rng, lower, Some(pivot), used_states);
            let _ = writeln!(out, "{pad}else");
            build_weighted_node(out, selector, right, fallback, indent + 2, rng, Some(pivot), upper, used_states);
        }
        _ => {
            if flip {
                let _ = writeln!(out, "{pad}if {prev_pivot}<{selector} then");
            } else {
                let _ = writeln!(out, "{pad}if {selector}>{prev_pivot} then");
            }
            build_weighted_node(out, selector, right, fallback, indent + 2, rng, Some(pivot), upper, used_states);
            let _ = writeln!(out, "{pad}else");
            build_weighted_node(out, selector, left, fallback, indent + 2, rng, lower, Some(pivot), used_states);
        }
    }
    let _ = writeln!(out, "{pad}end");
}

#[cfg(test)]
mod tests {
    #[test]
    fn compact_cover_gate_preserves_short_circuit_errors_and_return_arity() {
        let reference="if A() then if B() then if not C() then return nil,false,17 else Bait() end else Bait() end end";
        let compact=super::cover_gate("A()","B()","C()","return nil,false,17","Bait()");
        assert_eq!(compact.matches("Bait()").count(),1);
        let fixture=format!(r#"local function Run(Which,AValue,BValue,CValue,Throw)
local Seen={{}}
local function Test(Name,Value)Seen[#Seen+1]=Name;if Name==Throw then error('EXPECTED',0) end;return Value end
local function A()return Test('A',AValue)end
local function B()return Test('B',BValue)end
local function C()return Test('C',CValue)end
local function Bait()Seen[#Seen+1]='BAIT'end
local function Execute()
if Which==1 then {reference} else {compact} end
end
local Result=table.pack(pcall(Execute))
return table.concat(Seen,','),Result
end
for _,A in {{false,true}} do for _,B in {{false,true}} do for _,C in {{false,true}} do
for _,Throw in {{'NONE','A','B','C'}} do
local X,Y=Run(1,A,B,C,Throw);local U,V=Run(2,A,B,C,Throw)
assert(X==U and Y.n==V.n)
for I=1,Y.n do assert(Y[I]==V[I]) end
end end end end
print('COVER_GATE_EQUIVALENCE_OK:32')
"#);
        crate::parser::parse(&fixture).unwrap();
        std::fs::create_dir_all("target/helper-size").unwrap();
        std::fs::write("target/helper-size/cover-gates.luau",fixture).unwrap();
    }
    #[test]
    fn main_cover_removal_preserves_rng_and_leaves_vm1_covers_available() {
        for seed in 0..64 {
            let mut before=crate::emit::Rng::new(seed);
            let mut after=crate::emit::Rng::new(seed);
            let body="R[a]=getK();if Guard[1] then return end";
            let original=super::cover_dispatch_block_mode(&mut before,body,true);
            let lean=super::main_dispatch_cover(&mut after,body);
            assert_eq!(lean,body);
            assert_eq!(before.next(),after.next());
            assert!(original.contains("NoiseLedger") && original.contains(body));
        }
        // Every predicate emitted by opaque_false_on is false throughout its
        // specified u16 domain. All intermediates fit exactly in an f64.
        for value in 0u64..=65535 {
            assert_eq!(value*(value+1)%2,0);
            assert!(value*value<=4294836225);
            assert_eq!((value*2+1)%2,1);
            for divisor in 3..=19 {assert!(value%divisor<divisor);}
            for offset in 5..=35 {assert!((value+offset)%offset<=offset-1);}
        }
    }
    #[test]
    fn eight_dispatch_selector_views_preserve_handlers_and_sparse_failures() {
        let mut fixture=String::from("local frz=table.freeze\n");
        for seed in [1,7,42,9023744658744808297] {
            let mut rng=crate::emit::Rng::new(seed);
            let mut keys=std::collections::BTreeSet::from([1i64,13,2027,4194302]);
            for _ in 0..20 {keys.insert((rng.next()%4194303+1)as i64);}
            let entries=keys.iter().map(|&key|(key,((key%11)+1)as u64,format!("Hit={key}"))).collect::<Vec<_>>();
            for mode in 0..8 {
                let mut body=String::new();super::build_mode_dispatch(&mut body,mode,&entries,6123456,seed,2);
                let map=if mode>>1==3 {super::mode_map_source(&entries,usize::from(mode&1),seed)}else{String::new()};
                fixture.push_str(&format!("do local Guard,Hit={{}},nil;local VmModeBias0,VmModeBias1=6123456,6123456\n{map}local function Dispatch(PH)\n{body}\nend\n"));
                for key in &keys {fixture.push_str(&format!("Hit=nil;Dispatch({key});assert(Hit=={key} and not Guard[1])\n"));}
                for bad in [-1,0,2,12,14,2026,4194303,4194304] {
                    if !keys.contains(&bad) {fixture.push_str(&format!("Guard[1]=nil;Hit=nil;Dispatch({bad});assert(Guard[1] and Hit==nil)\n"));}
                }
                fixture.push_str("end\n");
            }
        }
        fixture.push_str("print('EIGHT_DISPATCH_TREES_OK')\n");
        crate::parser::parse(&fixture).unwrap();
        std::fs::create_dir_all("target/dispatch4").unwrap();
        std::fs::write("target/dispatch4/trees.luau",fixture).unwrap();
    }
    #[test]
    fn builtin_capture_ignores_comment_punctuation_and_quotes() {
        let map=std::collections::HashMap::from([("safe_call",".p".into())]);
        let source="-- Cleanup's period.\nsafe_call(f,t,nil);--[=[safe_call ' .]=]\nsafe_call(f,t,nil);t.safe_call();local s='safe_call'";
        let rewritten=super::inline_builtins(source,&map,"Root");
        assert_eq!(rewritten.matches("Root.p(f,t,nil)").count(),2);
        assert!(rewritten.contains("t.safe_call()"));
        assert!(rewritten.contains("local s='safe_call'"));
        assert!(rewritten.contains("--[=[safe_call ' .]=]"));
        crate::parser::parse(&rewritten).unwrap();
    }
    use super::*;
    use crate::{lower, parser};

    fn emit_src(src: &str) -> String {
        let ast = parser::parse(src).unwrap();
        let proto = lower::lower(&ast).unwrap();
        emit(&proto, 42, false)
    }

    #[test]
    fn emitted_chunk_parses_as_luau() {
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
        ] {
            let emitted = emit_src(src);
            let payloads = crate::lexer::lex(&emitted)
                .unwrap()
                .into_iter()
                .filter_map(|t| match t.tok {
                    crate::token::Tok::LongStr(s) => Some(s),
                    _ => None,
                })
                .collect::<Vec<_>>();
            assert_eq!(payloads.len(), 1, "VM1, VM2, and VM3 must share one root literal");
            assert!(!payloads[0].starts_with(b"LNX{"), "no fixed LNX prefix");
            parser::parse(&emitted)
                .unwrap_or_else(|e| panic!("core2 Luau did not parse: {e}\n--- src: {src}"));
        }
    }

    #[test]
    fn minified_core2_still_parses() {
        let src = "print('a b  c') local x = 1 + 2 print(x)";
        let emitted = emit_src(src);
        let mini = emit::style_integer_literals(&emit::minify(&emitted), 42, true);
        assert!(!mini.contains('\n'), "minified output must be one line");
        parser::parse(&mini).unwrap_or_else(|e| panic!("minified core2 Luau did not parse: {e}"));
    }

    #[test]
    fn internal_names_are_randomized() {
        let out = emit_src("print(1)");
        emit::assert_short_parameters(&out);
        for needle in ["local RUN", "local PROTOS", "function RUN"] {
            assert!(!out.contains(needle), "leaked internal name via {needle:?}");
        }
        parser::parse(&out)
            .unwrap_or_else(|e| panic!("randomized core2 chunk did not parse: {e}"));
    }

    #[test]
    fn opcodes_are_seeded() {
        let ast = parser::parse("print(1)").unwrap();
        let proto = lower::lower(&ast).unwrap();
        assert_ne!(emit(&proto, 1, false), emit(&proto, 2, false));
        assert_eq!(emit(&proto, 7, false), emit(&proto, 7, false));
        for seed in [14, 19, 40] {
            for roblox in [false, true] {
                parser::parse(&emit(&proto, seed, roblox)).unwrap_or_else(|error| {
                    panic!("operand namespace collision at seed {seed}, roblox={roblox}: {error}")
                });
            }
        }
        let handlers: Vec<_> = (1..=8).map(|opcode| (opcode, format!("return {opcode}"))).collect();
        let mut orders = std::collections::HashSet::new();
        for seed in 2..=40 {
            let mut shuffled = handlers.clone();
            emit::Rng::new(seed ^ 0x77c1_2a9b_40fe_8d53).shuffle(&mut shuffled);
            orders.insert(shuffled.iter().map(|(opcode, _)| *opcode).collect::<Vec<_>>());
            let mut branches = String::new();
            let mut range_rng = emit::Rng::new(seed);
            build_dispatch(&mut branches, &shuffled, 2, &mut range_rng);
            assert!(!branches.contains("PH ==") && !branches.contains("PH=="));
            let source = format!(
                "local function route(PH) local er=error;{branches} end;for i=1,8 do print(route(i)) end"
            );
            let program = lower::lower(&parser::parse(&source).unwrap()).unwrap();
            assert_eq!(
                crate::vm_ref::run(&program).unwrap(),
                ["1", "2", "3", "4", "5", "6", "7", "8"]
            );
            let sparse = vec![
                (2, "PH=90;return 20".to_string()),
                (5, "PH=91;return 50".to_string()),
                (9, "PH=92;return 90".to_string()),
            ];
            let mut tree = String::new();
            build_range_dispatch(&mut tree, "PH", &sparse, "return -1", 2, &mut range_rng);
            let source = format!(
                "local function route(PH) {tree} end;for i=0,11 do print(route(i)) end;print(route(2.5));print(route(0/0));print(route(1/0))"
            );
            let program = lower::lower(&parser::parse(&source).unwrap()).unwrap();
            assert_eq!(
                crate::vm_ref::run(&program).unwrap(),
                ["-1", "-1", "20", "-1", "-1", "50", "-1", "-1", "-1", "90", "-1", "-1", "-1", "-1", "-1"]
            );
            let mutating = vec![
                (1, "PH=2;seen=seen+1".to_string()),
                (2, "PH=1;seen=seen+10".to_string()),
            ];
            let mut tree = String::new();
            build_range_dispatch(&mut tree, "PH", &mutating, "return -1", 2, &mut range_rng);
            let source = format!(
                "local function route(PH) local seen=0;{tree};return seen end;print(route(1));print(route(2))"
            );
            let program = lower::lower(&parser::parse(&source).unwrap()).unwrap();
            assert_eq!(crate::vm_ref::run(&program).unwrap(), ["1", "10"]);
        }
        assert!(orders.len() > 1, "different seeds must shuffle branch order");
    }

    #[test]
    fn computed_dispatch_selector_is_read_once() {
        let cases:Vec<_>=(129..139).map(|i|(i,format!("return {i}"))).collect();
        for seed in [1,7,42] {
            let mut out=String::new();
            build_range_dispatch(&mut out,"source[1]",&cases,"return -1",0,&mut emit::Rng::new(seed));
            assert_eq!(out.matches("source[1]").count(),1);
            let src=format!("local reads=0;local source=setmetatable({{}},{{__index=function() reads+=1;return 135 end}});local function f() {out} end;print(f(),reads)");
            let p=lower::lower(&parser::parse(&src).unwrap()).unwrap();
            assert_eq!(crate::vm_ref::run(&p).unwrap(),["135\t1"]);
        }
    }
}
