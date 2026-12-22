//! Anti-deobfuscation passes over the AST (phase 5).
//!
//! `opaque_predicates` wraps every function body (and the main chunk) in a
//! branch whose condition is a build-time constant comparison — e.g.
//! `A ~= B` with `A ≠ B`, always true at run time. The encrypted constants add
//! a decoding dependency, but an analyst can recover them or trace the branch
//! and remove the dead arm. These gates diversify structure; they are not
//! integrity checks, authentication or an extraction-prevention boundary.
//! Behavior neutrality is verified separately from any protection claim.
//!
//! The pass runs on the AST before lowering, so it reuses register allocation,
//! jump patching, and both back ends (reference VM + emitter) for free.

use crate::ast::{Block, Expr, Func, Stat, TableItem};
use crate::ir::{BinOp, Insn, Proto};

/// A small SplitMix64 so this pass is deterministic per seed, independent of
/// the emitter's RNG stream.
struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed ^ 0xa0761d6478bd642f)
    }
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = (self.next() % (i as u64 + 1)) as usize;
            v.swap(i, j);
        }
    }
}

/// Conservative backward-edge coverage in linear time, also valid after block
/// shuffling. False positives suppress optional expansion, never instructions,
/// source conditions, expiry checkpoints or runtime integrity checks.
fn loop_sites(p:&Proto)->Vec<bool> {
    let n=p.code.len();let mut delta=vec![0i64;n+1];
    for (pc,insn) in p.code.iter().enumerate() {
        let target=match insn {
            Insn::Jmp{target}|Insn::TestJmp{target,..}|Insn::CmpJmp{target,..}
            |Insn::CmpJmpK{target,..}|Insn::ForLoop{target,..}|Insn::TForLoop{target,..}=>Some(*target as usize),
            _=>None,
        };
        if let Some(t)=target {if t<=pc {delta[t]+=1;delta[pc+1]-=1;}}
    }
    let mut depth=0;delta[..n].iter().map(|d|{depth+=d;depth>0}).collect()
}

// ---- application control-flow flattening --------------------------------

/// Shuffle whole basic blocks and route fallthrough through the interpreter's
/// state dispatcher. The codec turns branch destinations into computed tokens.
pub fn flatten(proto: &mut Proto, seed: u64) {
    flatten_cff(proto,seed,false);
}

pub fn flatten_cff(proto:&mut Proto,seed:u64,heavy:bool) {
    let mut rng = Rng::new(seed ^ 0x0fa7_7e2d_9c11_3355);
    flatten_dispatch_blocks(proto, &mut rng,heavy);
}

/// CFF at basic-block granularity keeps straight-line fused operations intact.
/// All original edges and instructions survive; fallthrough becomes dispatch.
fn flatten_dispatch_blocks(p:&mut Proto,rng:&mut Rng,heavy:bool) {
    for child in &mut p.protos {flatten_dispatch_blocks(child,rng,heavy);}
    if p.indirect_branches {return;}
    p.indirect_branches=true;p.heavy_cff=heavy;
    let n=p.code.len();if n==0{return;}
    let original_blocks=crate::codec::basic_blocks(p);
    let repeated=if heavy {loop_sites(p)}else{Vec::new()};
    let mut blocks=Vec::new();
    for (mut start,end) in original_blocks {
        while start<end {
            // Existing compound IR operations stay atomic. Larger loop groups
            // limit repeated routing; no condition or check is discarded.
            let width=if !heavy {end-start}else if repeated[start] {16+(rng.next()%9)as usize}else{3+(rng.next()%4)as usize};
            let next=(start+width).min(end);blocks.push((start,next));start=next;
        }
    }
    let mut order=(0..blocks.len()).collect::<Vec<_>>();rng.shuffle(&mut order);
    if heavy && order.len()>1 {
        // Select among seeded layouts instead of adding more runtime branches.
        // Penalize source-adjacent blocks and a physically obvious entry block.
        let score=|v:&[usize]|v.windows(2).filter(|w|w[1]==w[0]+1).count()+usize::from(v.first()==Some(&0));
        let mut best=score(&order);
        for _ in 0..4 {let mut candidate=order.clone();rng.shuffle(&mut candidate);let value=score(&candidate);if value<best {order=candidate;best=value;}}
    }
    let fallthrough=|end:usize|end<n&&!matches!(p.code[end-1],Insn::Return{..}|Insn::Jmp{..}|Insn::ForPrep{..}|Insn::Crash);
    let mut old2new=vec![0u32;n];let mut pos=1u32;
    for &i in &order {let(start,end)=blocks[i];for pc in start..end{old2new[pc]=pos;pos+=1;}if fallthrough(end){pos+=1;}}
    let mut code=Vec::with_capacity(pos as usize);code.push(Insn::Jmp{target:old2new[0]});
    for i in order {
        let(start,end)=blocks[i];
        for pc in start..end {let mut ins=p.code[pc].clone();remap_target(&mut ins,&old2new);code.push(ins);}
        if fallthrough(end){code.push(Insn::Jmp{target:old2new[end]});}
    }
    p.code=code;p.remap_origins(&old2new);
}

fn flatten_proto(proto: &mut Proto, rng: &mut Rng) {
    for child in proto.protos.iter_mut() {
        flatten_proto(child, rng);
    }
    if proto.hardened_layer {
        return;
    }
    flatten_proto_self(proto, rng);
}

fn flatten_proto_self(proto: &mut Proto, rng: &mut Rng) {
    let n = proto.code.len();
    if n <= 2 {
        return;
    }
    // An instruction that never falls through to the next index.
    let is_term = |insn: &Insn| {
        matches!(insn, Insn::Return { .. } | Insn::Jmp { .. } | Insn::ForPrep { .. } | Insn::Crash)
    };

    // Random physical order of the original indices.
    let mut order: Vec<usize> = (0..n).collect();
    rng.shuffle(&mut order);

    // new index 0 is a jump into the logical entry; each block is the original
    // instruction plus, when it falls through, a jump to its logical successor.
    let mut old2new = vec![0u32; n];
    let mut pos = 1u32;
    for &k in &order {
        old2new[k] = pos;
        pos += 1 + if is_term(&proto.code[k]) { 0 } else { 1 };
    }

    let mut nc: Vec<Insn> = Vec::with_capacity(pos as usize);
    nc.push(Insn::Jmp { target: old2new[0] });
    for &k in &order {
        let mut insn = proto.code[k].clone();
        remap_target(&mut insn, &old2new);
        let term = is_term(&proto.code[k]);
        nc.push(insn);
        if !term {
            // every non-terminator ends with an explicit jump to k+1 (the final
            // instruction is always a Return, so k+1 is always in range)
            nc.push(Insn::Jmp { target: old2new[k + 1] });
        }
    }
    proto.code = nc;
    proto.remap_origins(&old2new);
}

/// Apply extra AST-level branch inversion and two rounds of opaque predicates
/// to every `LF_PROTECT_VIRTUALIZE(function(...) ... end)` body (even in fast preset).
pub fn harden_protected_ast(block: &mut Block, seed: u64) {
    let mut s = seed ^ 0x5d4c_8a91_7b02_ef36;
    crate::compact::block(block, &mut |e| {
        if let Expr::Call(callee, args) = e {
            if matches!(&**callee, Expr::Name(n) if n == "LF_PROTECT_VIRTUALIZE") {
                if let [Expr::Function(func)] = args.as_mut_slice() {
                    s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
                    invert_branches(&mut func.body, s);
                    opaque_predicates(&mut func.body, s ^ 0x31a9_5c02_77de_44b1);
                    opaque_predicates(&mut func.body, s ^ 0x82b4_7e19_10f3_a6c5);
                }
            }
        }
    });
}

/// Flatten non-loop prototypes (e.g., VM1 anti-tamper check functions) into
/// single-instruction shuffled control flow while leaving loop-heavy helpers fast.
pub fn flatten_cold_protos(proto: &mut Proto, seed: u64) {
    let mut rng = Rng::new(seed ^ 0x5c3e_8912_7a4f_d0b6);
    fn has_loop(p: &Proto) -> bool {
        for (pc, insn) in p.code.iter().enumerate() {
            let tgt = match insn {
                Insn::Jmp { target }
                | Insn::TestJmp { target, .. }
                | Insn::CmpJmp { target, .. }
                | Insn::CmpJmpK { target, .. }
                | Insn::ForLoop { target, .. }
                | Insn::TForLoop { target, .. } => Some(*target as usize),
                _ => None,
            };
            if let Some(t) = tgt {
                if t <= pc {
                    return true;
                }
            }
        }
        false
    }
    fn visit(p: &mut Proto, rng: &mut Rng) {
        for child in &mut p.protos {
            visit(child, rng);
        }
        if !has_loop(p) && p.code.len() <= 80 {
            flatten_proto_self(p, rng);
        }
    }
    visit(proto, &mut rng);
}

/// Apply maximum-obfuscation IR hardening to every prototype marked by `LF_PROTECT_VIRTUALIZE`:
/// splits integer literals into 2-op arithmetic, upgrades non-global strings to FIPS-197 AES-128
/// `EncStr` and numbers to uncached `EncNum`, permutes virtual registers, shuffles bounded
/// basic blocks, injects bait/decoy islands + live `LoadFlow` algebraic opaque guards,
/// inverts IR conditional branches, and shuffles the constant pool. Optional literal
/// expansion stays out of repeated loop sites; cipher strength and expiry are unchanged.
pub fn harden_protected_protos(proto: &mut Proto, seed: u64) {
    let mut flat_rng = Rng::new(seed ^ 0x71e8_4a20_9c53_db17);
    let mut junk_rng = Rng::new(seed ^ 0x3c91_f604_e2a8_5d7b);
    let mut split_rng = Rng::new(seed ^ 0x9a24_7f18_c53d_e061);
    fn split_protected_ints(p: &mut Proto, rng: &mut Rng, max_splits: usize) {
        let n = p.code.len();
        if n == 0 || p.consts.len() >= 60000 || max_splits == 0 {
            return;
        }
        let mut old2new = vec![0u32; n];
        let mut nc = Vec::with_capacity(n + 16);
        let mut changed = false;
        let mut splits = 0usize;
        let hot=loop_sites(p);
        for pc in 0..n {
            old2new[pc] = nc.len() as u32;
            if !hot[pc] && splits < max_splits && p.consts.len() < 60000 {
                if let Insn::LoadK { dst, k } = p.code[pc] {
                    if let Some(&crate::ir::Const::Num(v)) = p.consts.get(k as usize) {
                        if v.is_finite() && v.fract() == 0.0 && v != 0.0 && v.abs() <= 1_000_000.0 {
                            let mag = ((rng.next() % 8191) + 29) as f64;
                            let delta = if (rng.next() & 1) == 0 { mag } else { -mag };
                            match rng.next() % 3 {
                                0 => {
                                    let ka = p.consts.len() as u32;
                                    p.consts.push(crate::ir::Const::Num(v - delta));
                                    let kb = p.consts.len() as u32;
                                    p.consts.push(crate::ir::Const::Num(delta));
                                    nc.push(Insn::LoadK { dst, k: ka });
                                    nc.push(Insn::BinopK { op: BinOp::Add, dst, lhs: dst, k: kb });
                                }
                                1 => {
                                    let ka = p.consts.len() as u32;
                                    p.consts.push(crate::ir::Const::Num(v + delta));
                                    let kb = p.consts.len() as u32;
                                    p.consts.push(crate::ir::Const::Num(delta));
                                    nc.push(Insn::LoadK { dst, k: ka });
                                    nc.push(Insn::BinopK { op: BinOp::Sub, dst, lhs: dst, k: kb });
                                }
                                _ => {
                                    let ka = p.consts.len() as u32;
                                    p.consts.push(crate::ir::Const::Num(-v));
                                    nc.push(Insn::LoadK { dst, k: ka });
                                    nc.push(Insn::Unop { op: crate::ir::UnOp::Neg, dst, src: dst });
                                }
                            }
                            splits += 1;
                            changed = true;
                            continue;
                        }
                    }
                }
            }
            nc.push(p.code[pc].clone());
        }
        if changed {
            for insn in &mut nc {
                remap_target(insn, &old2new);
            }
            p.code = nc;
            p.remap_origins(&old2new);
        }
    }
    fn visit(p: &mut Proto, flat_rng: &mut Rng, junk_rng: &mut Rng, split_rng: &mut Rng, seed: u64) {
        for child in &mut p.protos {
            visit(child, flat_rng, junk_rng, split_rng, seed ^ 0x9e37_79b9_7f4a_7c15);
        }
        if !p.hardened_layer {
            return;
        }
        let orig_len = p.code.len();
        split_protected_ints(p, split_rng, 64);
        if orig_len <= 256 {
            split_protected_ints(p, split_rng, 64);
        }
        let mut global_slots = std::collections::HashSet::new();
        for insn in &p.code {
            match insn {
                Insn::GetGlobal { name, .. }
                | Insn::SetGlobal { name, .. }
                | Insn::GetGlobalField { name, .. } => {
                    global_slots.insert(*name as usize);
                }
                _ => {}
            }
        }
        for (kid, c) in p.consts.iter_mut().enumerate() {
            if global_slots.contains(&kid) {
                continue;
            }
            match c {
                crate::ir::Const::Str(s) => {
                    let bytes = std::mem::take(s);
                    *c = crate::ir::Const::EncStr(bytes);
                }
                crate::ir::Const::Num(n) => {
                    *c = crate::ir::Const::EncNum(*n);
                }
                _ => {}
            }
        }
        shuffle_registers(p, seed ^ 0x41a3_c729_80de_5f11);
        // Keep straight-line operations available to program-specific compound
        // handlers. Single-instruction flattening multiplied UNLOCK/router work
        // and prevented trace fusion without adding an integrity boundary. All
        // source/inserted guards, shuffled order and decoy islands remain.
        let width = 4 + (flat_rng.next() % 4) as usize;
        insert_junk_proto_self(p, junk_rng, width, 5);
        invert_ir_branches(p, seed ^ 0x87e2_15b4_39c6_a0d2);
        shuffle_consts(p, seed ^ 0x2f68_d103_74b9_c5e4);
    }
    visit(proto, &mut flat_rng, &mut junk_rng, &mut split_rng, seed);
}

// ---- bytecode junk insertion (core2, opt-out via --legacy) ----------------

/// Shuffle bounded basic blocks and scatter unreachable instruction islands.
/// All incoming edges land after bait, and fall-through edges are explicit.
/// This removes the old skip-jump tax on roughly one third of real instructions
/// while making physical order differ from execution order in default builds.
/// No executed junk writes a register: multi-result calls can use every slot.
pub fn insert_junk(proto: &mut Proto, seed: u64) {
    insert_junk_window(proto, seed, 3, 8);
}

pub fn insert_junk_window(proto: &mut Proto, seed: u64, min_block: usize, span: usize) {
    let mut rng = Rng::new(seed ^ 0x4d2b_8f10_77ce_a931);
    insert_junk_proto(proto, &mut rng, min_block.max(1), span.max(1));
}

fn insert_junk_proto(proto: &mut Proto, rng: &mut Rng, min_block: usize, span: usize) {
    for child in proto.protos.iter_mut() {
        insert_junk_proto(child, rng, min_block, span);
    }
    if proto.hardened_layer {
        return;
    }
    insert_junk_proto_self(proto, rng, min_block, span);
}

fn insert_junk_proto_self(proto: &mut Proto, rng: &mut Rng, min_block: usize, span: usize) {
    let n = proto.code.len();
    if n == 0 || proto.num_regs == 0 {
        return;
    }
    let nr = proto.num_regs;
    let terminal=|i:&Insn|matches!(i,Insn::Return{..}|Insn::Jmp{..}|Insn::ForPrep{..}|Insn::Crash);
    let mut leaders=vec![false;n];leaders[0]=true;
    for (pc,insn) in proto.code.iter().enumerate() {
        let target=match insn {
            Insn::Jmp{target}|Insn::TestJmp{target,..}|Insn::CmpJmp{target,..}|Insn::CmpJmpK{target,..}|Insn::ForPrep{target,..}
            |Insn::ForLoop{target,..}|Insn::TForLoop{target,..}=>Some(*target as usize),
            _=>None,
        };
        if let Some(target)=target {leaders[target]=true;}
        if (target.is_some() || terminal(insn)) && pc+1<n {leaders[pc+1]=true;}
    }
    let mut blocks=Vec::new();
    let mut start=0;
    while start<n {
        let bound=(start+min_block+(rng.next()%(span as u64)) as usize).min(n);
        let end=(start+1..bound).find(|&pc|leaders[pc]).unwrap_or(bound);
        let count = if min_block >= 16 {
            if rng.next() % 4 == 0 { 1 + rng.next() % 2 } else { 0 }
        } else if rng.next() % 2 == 0 {
            1 + rng.next() % 4
        } else {
            0
        };
        let bait=(0..count).map(|_|bogus_insn(nr,rng)).collect::<Vec<_>>();
        blocks.push((start,end,bait));start=end;
    }
    let use_flow_guard = nr < 65000 && !blocks.is_empty() && n >= 32;
    let guard_variant = (rng.next() % 5) as u8;
    let guard_len = if !use_flow_guard {
        1usize
    } else {
        match guard_variant {
            0 | 3 => 4,
            1 | 4 => 5,
            _ => 6,
        }
    };
    let dead_bait: Vec<Insn> = if use_flow_guard {
        let dcnt = (2 + (rng.next() % 4)) as usize;
        let mut d: Vec<Insn> = (0..dcnt).map(|_| bogus_insn(nr, rng)).collect();
        d.push(Insn::Return { start: 0, count: 0 });
        d
    } else {
        Vec::new()
    };
    let dead_slot = if use_flow_guard {
        (rng.next() as usize) % (blocks.len() + 1)
    } else {
        usize::MAX
    };
    rng.shuffle(&mut blocks);
    let mut old2new=vec![0u32;n];let mut length=guard_len;
    let mut dead_pc = 0u32;
    for bi in 0..=blocks.len() {
        if bi == dead_slot {
            dead_pc = length as u32;
            length += dead_bait.len();
        }
        if bi < blocks.len() {
            let (start,end,bait) = &blocks[bi];
            length+=bait.len();
            for pc in *start..*end {old2new[pc]=length as u32;length+=1;}
            if !terminal(&proto.code[end-1]) {length+=1;}
        }
    }
    let mut nc=Vec::with_capacity(length);
    if use_flow_guard {
        let t0 = nr;
        let t1 = nr + 1;
        proto.num_regs = nr + 2;
        let mask = (rng.next() as u32) & 0xFFFF;
        match guard_variant {
            0 => {
                // x^2 < x is impossible for every integer x in [0, 65535].
                nc.push(Insn::LoadFlow { dst: t0, mask });
                nc.push(Insn::Binop { op: BinOp::Mul, dst: t1, lhs: t0, rhs: t0 });
                nc.push(Insn::CmpJmp { lhs: t1, rhs: t0, target: dead_pc, mode: 0 });
                nc.push(Insn::Jmp { target: old2new[0] });
            }
            1 => {
                // x^2 < 0 is impossible for every real number x.
                nc.push(Insn::LoadFlow { dst: t0, mask });
                nc.push(Insn::Binop { op: BinOp::Sub, dst: t1, lhs: t0, rhs: t0 });
                nc.push(Insn::Binop { op: BinOp::Mul, dst: t0, lhs: t0, rhs: t0 });
                nc.push(Insn::CmpJmp { lhs: t0, rhs: t1, target: dead_pc, mode: 0 });
                nc.push(Insn::Jmp { target: old2new[0] });
            }
            2 => {
                // x^2 + x < 0 is impossible for every integer x in [0, 65535].
                nc.push(Insn::LoadFlow { dst: t0, mask });
                nc.push(Insn::Binop { op: BinOp::Mul, dst: t1, lhs: t0, rhs: t0 });
                nc.push(Insn::Binop { op: BinOp::Add, dst: t1, lhs: t1, rhs: t0 });
                nc.push(Insn::Binop { op: BinOp::Sub, dst: t0, lhs: t0, rhs: t0 });
                nc.push(Insn::CmpJmp { lhs: t1, rhs: t0, target: dead_pc, mode: 0 });
                nc.push(Insn::Jmp { target: old2new[0] });
            }
            3 => {
                // x + x < x is impossible for every non-negative integer x in [0, 65535].
                nc.push(Insn::LoadFlow { dst: t0, mask });
                nc.push(Insn::Binop { op: BinOp::Add, dst: t1, lhs: t0, rhs: t0 });
                nc.push(Insn::CmpJmp { lhs: t1, rhs: t0, target: dead_pc, mode: 0 });
                nc.push(Insn::Jmp { target: old2new[0] });
            }
            _ => {
                // x * x - x < 0 is impossible for every integer x in [0, 65535].
                nc.push(Insn::LoadFlow { dst: t0, mask });
                nc.push(Insn::Fms { dst: t1, a: t0, b: t0, c: t0 });
                nc.push(Insn::Binop { op: BinOp::Sub, dst: t0, lhs: t0, rhs: t0 });
                nc.push(Insn::CmpJmp { lhs: t1, rhs: t0, target: dead_pc, mode: 0 });
                nc.push(Insn::Jmp { target: old2new[0] });
            }
        }
    } else {
        nc.push(Insn::Jmp{target:old2new[0]});
    }
    for bi in 0..=blocks.len() {
        if bi == dead_slot {
            nc.extend(dead_bait.iter().cloned());
        }
        if bi < blocks.len() {
            let (start,end,ref bait) = blocks[bi];
            nc.extend(bait.iter().cloned());
            for pc in start..end {
                let mut insn=proto.code[pc].clone();remap_target(&mut insn,&old2new);nc.push(insn);
            }
            if !terminal(&proto.code[end-1]) {
                nc.push(Insn::Jmp{target:old2new[end]});
            }
        }
    }
    proto.code = nc;
    proto.remap_origins(&old2new);
}

/// Turn cold (non-loop) and `LF_PROTECT_VIRTUALIZE` unconditional `Jmp`s into live
/// `LoadFlow` algebraic opaque-predicate 2-way branches whose dead arm targets a
/// plausible decoy island. Defeats linear CFG recovery even if bytecode is disassembled,
/// with zero loop-body overhead.
pub fn trampoline_cold_jmps(proto: &mut Proto, seed: u64) {
    let mut rng = Rng::new(seed ^ 0x6e41_b3c2_8d05_7fa9);
    fn has_loop(p: &Proto) -> bool {
        for (pc, insn) in p.code.iter().enumerate() {
            let tgt = match insn {
                Insn::Jmp { target }
                | Insn::TestJmp { target, .. }
                | Insn::CmpJmp { target, .. }
                | Insn::CmpJmpK { target, .. }
                | Insn::ForLoop { target, .. }
                | Insn::TForLoop { target, .. } => Some(*target as usize),
                _ => None,
            };
            if let Some(t) = tgt {
                if t <= pc {
                    return true;
                }
            }
        }
        false
    }
    let mut non_prot_budget = 40usize;
    fn visit(p: &mut Proto, rng: &mut Rng, non_prot_budget: &mut usize) {
        for child in &mut p.protos {
            visit(child, rng, non_prot_budget);
        }
        let n = p.code.len();
        if n < 4 || p.num_regs >= 238 {
            return;
        }
        if !p.hardened_layer && (has_loop(p) || *non_prot_budget == 0) {
            return;
        }
        let mut jmp_sites: Vec<usize> = (1..n)
            .filter(|&pc| matches!(p.code[pc], Insn::Jmp { .. }))
            .collect();
        if jmp_sites.is_empty() {
            return;
        }
        rng.shuffle(&mut jmp_sites);
        let limit = if p.hardened_layer { 24 } else { *non_prot_budget -= 1; 2 };
        jmp_sites.truncate(limit);
        let selected: std::collections::HashSet<usize> = jmp_sites.into_iter().collect();

        let t0 = p.num_regs;
        let t1 = p.num_regs + 1;
        p.num_regs += 2;

        // First compute new PCs for every original instruction.
        let mut old2new = vec![0u32; n];
        let mut variants: std::collections::HashMap<usize, u8> = std::collections::HashMap::new();
        let mut pos = 0u32;
        for pc in 0..n {
            old2new[pc] = pos;
            if selected.contains(&pc) {
                let v = (rng.next() % 4) as u8;
                variants.insert(pc, v);
                pos += match v {
                    0 | 1 => 4,
                    _ => 5,
                };
            } else {
                pos += 1;
            }
        }
        let dead_pc = pos;
        let dcnt = (rng.next() % 3 + 3) as usize;
        let mut nc = Vec::with_capacity(dead_pc as usize + dcnt + 1);
        for pc in 0..n {
            if let Some(&v) = variants.get(&pc) {
                let target = match p.code[pc] {
                    Insn::Jmp { target } => old2new[target as usize],
                    _ => unreachable!(),
                };
                let mask = (rng.next() as u32) & 0xFFFF;
                match v {
                    0 => {
                        nc.push(Insn::LoadFlow { dst: t0, mask });
                        nc.push(Insn::Binop { op: BinOp::Mul, dst: t1, lhs: t0, rhs: t0 });
                        nc.push(Insn::CmpJmp { lhs: t1, rhs: t0, target: dead_pc, mode: 0 });
                        nc.push(Insn::Jmp { target });
                    }
                    1 => {
                        nc.push(Insn::LoadFlow { dst: t0, mask });
                        nc.push(Insn::Binop { op: BinOp::Add, dst: t1, lhs: t0, rhs: t0 });
                        nc.push(Insn::CmpJmp { lhs: t1, rhs: t0, target: dead_pc, mode: 0 });
                        nc.push(Insn::Jmp { target });
                    }
                    2 => {
                        nc.push(Insn::LoadFlow { dst: t0, mask });
                        nc.push(Insn::Binop { op: BinOp::Sub, dst: t1, lhs: t0, rhs: t0 });
                        nc.push(Insn::Binop { op: BinOp::Mul, dst: t0, lhs: t0, rhs: t0 });
                        nc.push(Insn::CmpJmp { lhs: t0, rhs: t1, target: dead_pc, mode: 0 });
                        nc.push(Insn::Jmp { target });
                    }
                    _ => {
                        nc.push(Insn::LoadFlow { dst: t0, mask });
                        nc.push(Insn::Fms { dst: t1, a: t0, b: t0, c: t0 });
                        nc.push(Insn::Binop { op: BinOp::Sub, dst: t0, lhs: t0, rhs: t0 });
                        nc.push(Insn::CmpJmp { lhs: t1, rhs: t0, target: dead_pc, mode: 0 });
                        nc.push(Insn::Jmp { target });
                    }
                }
            } else {
                let mut insn = p.code[pc].clone();
                remap_target(&mut insn, &old2new);
                nc.push(insn);
            }
        }
        for _ in 0..dcnt {
            nc.push(bogus_insn(t0, rng));
        }
        nc.push(Insn::Crash);
        p.code = nc;
        p.remap_origins(&old2new);
    }
    visit(proto, &mut rng, &mut non_prot_budget);
}

/// Internal bytecode-level encrypt/decrypt for `LF_ENCSTR` and `LF_ENCNUM` constants:
/// - `Const::EncNum(v)` is split into bit-exact encrypted `EncNum` shares (affine, power-of-2
///   scale+offset, negated affine, or `LoadFlow`-coupled zero-identity) reconstructed by VM
///   arithmetic instructions at runtime, so VM2 never yields the plaintext number directly.
/// - `Const::EncStr(bytes)` (len >= 4) is split into 2..3 independently AES-128/XTEA-encrypted
///   `EncStr` chunks reassembled via `Concat` in dedicated scratch registers that are immediately
///   wiped by `ClearScalars` (preserving protected-VM lease expiry).
pub fn encrypt_macro_consts_in_bytecode(proto: &mut Proto, seed: u64) {
    let mut rng = Rng::new(seed ^ 0x9c4e_21a7_5b38_d06f);
    fn visit(p: &mut Proto, rng: &mut Rng) {
        for child in &mut p.protos {
            visit(child, rng);
        }
        let n = p.code.len();
        if n == 0 || p.consts.len() >= 58000 {
            return;
        }
        let has_macro_load = p.code.iter().any(|insn| {
            if let Insn::LoadK { k, .. } = *insn {
                matches!(
                    p.consts.get(k as usize),
                    Some(crate::ir::Const::EncNum(_)) | Some(crate::ir::Const::EncStr(_))
                )
            } else {
                false
            }
        });
        if !has_macro_load {
            return;
        }
        let mut scratch_base: Option<u16> = None;
        let mut ensure_scratch = |p: &mut Proto, need: u16| -> Option<u16> {
            if let Some(b) = scratch_base {
                return Some(b);
            }
            if p.num_regs.saturating_add(need) > 240 {
                return None;
            }
            let b = p.num_regs;
            p.num_regs += need;
            scratch_base = Some(b);
            Some(b)
        };

        let mut old2new = vec![0u32; n];
        let mut nc = Vec::with_capacity(n + 32);
        let mut changed = false;
        let mut num_expanded = 0usize;
        let mut str_expanded = 0usize;
        const MAX_NUM_EXPAND: usize = 96;
        const MAX_STR_EXPAND: usize = 64;
        let hot=if p.hardened_layer {loop_sites(p)} else {vec![false;n]};

        for pc in 0..n {
            old2new[pc] = nc.len() as u32;
            if !hot[pc] && p.consts.len() < 59500 {
                if let Insn::LoadK { dst, k } = p.code[pc] {
                    match p.consts.get(k as usize).cloned() {
                        Some(crate::ir::Const::EncNum(v))
                            if num_expanded < MAX_NUM_EXPAND && v.is_finite() && v != 0.0 && v.abs() <= 1e12 =>
                        {
                            num_expanded += 1;
                            const SCALES: &[(f64, f64)] = &[
                                (-32.0, -0.03125),
                                (-16.0, -0.0625),
                                (-8.0, -0.125),
                                (-4.0, -0.25),
                                (-2.0, -0.5),
                                (2.0, 0.5),
                                (4.0, 0.25),
                                (8.0, 0.125),
                                (16.0, 0.0625),
                                (32.0, 0.03125),
                            ];
                            let is_exact_int = v.fract() == 0.0;
                            let mag = ((rng.next() % 16381) + 37) as f64;
                            let k1 = if (rng.next() & 1) == 0 { mag } else { -mag };
                            let mode = rng.next() % 4;
                            if !is_exact_int {
                                // Non-integer floats: use ONLY bit-exact exponent-only power-of-2
                                // scaling / negation / LoadFlow zero-identity so zero mantissa bits
                                // are ever rounded (verified bit-for-bit via to_bits()).
                                let (s, inv) = SCALES[(rng.next() as usize) % SCALES.len()];
                                let enc = v * s;
                                if enc.is_finite() && (enc * inv).to_bits() == v.to_bits() {
                                    match mode {
                                        0 => {
                                            let c_enc = p.consts.len() as u32;
                                            p.consts.push(crate::ir::Const::EncNum(enc));
                                            let c_inv = p.consts.len() as u32;
                                            p.consts.push(crate::ir::Const::EncNum(inv));
                                            nc.push(Insn::LoadK { dst, k: c_enc });
                                            nc.push(Insn::BinopK { op: BinOp::Mul, dst, lhs: dst, k: c_inv });
                                            changed = true;
                                            continue;
                                        }
                                        1 => {
                                            let c_enc = p.consts.len() as u32;
                                            p.consts.push(crate::ir::Const::EncNum(-enc));
                                            let c_inv = p.consts.len() as u32;
                                            p.consts.push(crate::ir::Const::EncNum(inv));
                                            nc.push(Insn::LoadK { dst, k: c_enc });
                                            nc.push(Insn::BinopK { op: BinOp::Mul, dst, lhs: dst, k: c_inv });
                                            nc.push(Insn::Unop { op: crate::ir::UnOp::Neg, dst, src: dst });
                                            changed = true;
                                            continue;
                                        }
                                        2 => {
                                            let (s2, inv2) = SCALES[(rng.next() as usize) % SCALES.len()];
                                            let enc2 = enc * s2;
                                            if enc2.is_finite() && ((enc2 * inv2) * inv).to_bits() == v.to_bits() {
                                                let c_enc = p.consts.len() as u32;
                                                p.consts.push(crate::ir::Const::EncNum(enc2));
                                                let c_inv2 = p.consts.len() as u32;
                                                p.consts.push(crate::ir::Const::EncNum(inv2));
                                                let c_inv1 = p.consts.len() as u32;
                                                p.consts.push(crate::ir::Const::EncNum(inv));
                                                nc.push(Insn::LoadK { dst, k: c_enc });
                                                nc.push(Insn::BinopK { op: BinOp::Mul, dst, lhs: dst, k: c_inv2 });
                                                nc.push(Insn::BinopK { op: BinOp::Mul, dst, lhs: dst, k: c_inv1 });
                                                changed = true;
                                                continue;
                                            }
                                        }
                                        _ => {
                                            if let Some(sb) = ensure_scratch(p, 3) {
                                                let t0 = sb;
                                                let t1 = sb + 1;
                                                let mask = (rng.next() as u32) & 0xFFFF;
                                                let c_enc = p.consts.len() as u32;
                                                p.consts.push(crate::ir::Const::EncNum(enc));
                                                let c_inv = p.consts.len() as u32;
                                                p.consts.push(crate::ir::Const::EncNum(inv));
                                                nc.push(Insn::LoadK { dst, k: c_enc });
                                                nc.push(Insn::LoadFlow { dst: t0, mask });
                                                nc.push(Insn::Binop { op: BinOp::Mul, dst: t1, lhs: t0, rhs: t0 });
                                                nc.push(Insn::Binop { op: BinOp::Sub, dst: t1, lhs: t1, rhs: t1 });
                                                nc.push(Insn::Binop { op: BinOp::Add, dst, lhs: dst, rhs: t1 });
                                                nc.push(Insn::BinopK { op: BinOp::Mul, dst, lhs: dst, k: c_inv });
                                                nc.push(Insn::ClearScalars { start: sb, count: 2 });
                                                changed = true;
                                                continue;
                                            }
                                        }
                                    }
                                }
                            } else {
                                match mode {
                                    0 if ((v + k1) - k1).to_bits() == v.to_bits() => {
                                        let c_enc = p.consts.len() as u32;
                                        p.consts.push(crate::ir::Const::EncNum(v + k1));
                                        let c_key = p.consts.len() as u32;
                                        p.consts.push(crate::ir::Const::EncNum(k1));
                                        nc.push(Insn::LoadK { dst, k: c_enc });
                                        nc.push(Insn::BinopK { op: BinOp::Sub, dst, lhs: dst, k: c_key });
                                        changed = true;
                                        continue;
                                    }
                                    1 => {
                                        let (s, inv) = SCALES[(rng.next() as usize) % SCALES.len()];
                                        let enc = (v - k1) * s;
                                        if enc.is_finite() && (enc * inv + k1).to_bits() == v.to_bits() {
                                            let c_enc = p.consts.len() as u32;
                                            p.consts.push(crate::ir::Const::EncNum(enc));
                                            let c_inv = p.consts.len() as u32;
                                            p.consts.push(crate::ir::Const::EncNum(inv));
                                            let c_key = p.consts.len() as u32;
                                            p.consts.push(crate::ir::Const::EncNum(k1));
                                            nc.push(Insn::LoadK { dst, k: c_enc });
                                            nc.push(Insn::BinopK { op: BinOp::Mul, dst, lhs: dst, k: c_inv });
                                            nc.push(Insn::BinopK { op: BinOp::Add, dst, lhs: dst, k: c_key });
                                            changed = true;
                                            continue;
                                        }
                                    }
                                    2 if (-((-v + k1) - k1)).to_bits() == v.to_bits() => {
                                        let c_enc = p.consts.len() as u32;
                                        p.consts.push(crate::ir::Const::EncNum(-v + k1));
                                        let c_key = p.consts.len() as u32;
                                        p.consts.push(crate::ir::Const::EncNum(k1));
                                        nc.push(Insn::LoadK { dst, k: c_enc });
                                        nc.push(Insn::BinopK { op: BinOp::Sub, dst, lhs: dst, k: c_key });
                                        nc.push(Insn::Unop { op: crate::ir::UnOp::Neg, dst, src: dst });
                                        changed = true;
                                        continue;
                                    }
                                    _ if ((v - k1) + k1).to_bits() == v.to_bits() => {
                                        if let Some(sb) = ensure_scratch(p, 3) {
                                            let t0 = sb;
                                            let t1 = sb + 1;
                                            let mask = (rng.next() as u32) & 0xFFFF;
                                            let c_enc = p.consts.len() as u32;
                                            p.consts.push(crate::ir::Const::EncNum(v - k1));
                                            let c_key = p.consts.len() as u32;
                                            p.consts.push(crate::ir::Const::EncNum(k1));
                                            nc.push(Insn::LoadK { dst, k: c_enc });
                                            nc.push(Insn::LoadFlow { dst: t0, mask });
                                            nc.push(Insn::Binop { op: BinOp::Mul, dst: t1, lhs: t0, rhs: t0 });
                                            nc.push(Insn::Binop { op: BinOp::Sub, dst: t1, lhs: t1, rhs: t1 });
                                            nc.push(Insn::Binop { op: BinOp::Add, dst, lhs: dst, rhs: t1 });
                                            nc.push(Insn::BinopK { op: BinOp::Add, dst, lhs: dst, k: c_key });
                                            nc.push(Insn::ClearScalars { start: sb, count: 2 });
                                            changed = true;
                                            continue;
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        Some(crate::ir::Const::EncStr(bytes)) if str_expanded < MAX_STR_EXPAND && bytes.len() >= 4 => {
                            if let Some(sb) = ensure_scratch(p, 3) {
                                str_expanded += 1;
                                let len = bytes.len();
                                let chunks: Vec<Vec<u8>> = if len >= 9 {
                                    let c1 = 1 + (rng.next() as usize % (len / 2).max(1));
                                    let rem = len - c1;
                                    let c2 = c1 + 1 + (rng.next() as usize % (rem - 1).max(1));
                                    vec![
                                        bytes[..c1].to_vec(),
                                        bytes[c1..c2].to_vec(),
                                        bytes[c2..].to_vec(),
                                    ]
                                } else {
                                    let c1 = 1 + (rng.next() as usize % (len - 1));
                                    vec![bytes[..c1].to_vec(), bytes[c1..].to_vec()]
                                };
                                let count = chunks.len() as u16;
                                for (idx, chunk) in chunks.into_iter().enumerate() {
                                    let ck = p.consts.len() as u32;
                                    p.consts.push(crate::ir::Const::EncStr(chunk));
                                    nc.push(Insn::LoadK { dst: sb + idx as u16, k: ck });
                                }
                                nc.push(Insn::Concat {
                                    dst,
                                    start: sb,
                                    end: sb + count - 1,
                                });
                                nc.push(Insn::ClearScalars { start: sb, count });
                                changed = true;
                                continue;
                            }
                        }
                        _ => {}
                    }
                }
            }
            nc.push(p.code[pc].clone());
        }
        if changed {
            for insn in &mut nc {
                remap_target(insn, &old2new);
            }
            p.code = nc;
            p.remap_origins(&old2new);
        }
    }
    visit(proto, &mut rng);
}

/// A bogus instruction for a dead (jumped-over) block. Never executed, so it
/// may reference any register; kept to structurally valid non-control-flow forms
/// that pass LOAD's strict verifier without stray jump targets or constant slots.
fn bogus_insn(nr: u16, rng: &mut Rng) -> Insn {
    let r = |rng: &mut Rng| (rng.next() % nr as u64) as u16;
    match rng.next() % 16 {
        0 => Insn::LoadNil { dst: r(rng) },
        1 => Insn::LoadBool { dst: r(rng), val: rng.next() % 2 == 0 },
        2 => Insn::Move { dst: r(rng), src: r(rng) },
        3 => Insn::NewTable { dst: r(rng) },
        4 => Insn::Binop { op: BinOp::Add, dst: r(rng), lhs: r(rng), rhs: r(rng) },
        5 => Insn::Binop { op: BinOp::Sub, dst: r(rng), lhs: r(rng), rhs: r(rng) },
        6 => Insn::Binop { op: BinOp::Mul, dst: r(rng), lhs: r(rng), rhs: r(rng) },
        7 => Insn::Binop { op: BinOp::Eq, dst: r(rng), lhs: r(rng), rhs: r(rng) },
        8 => Insn::Unop { op: crate::ir::UnOp::Neg, dst: r(rng), src: r(rng) },
        9 => Insn::Unop { op: crate::ir::UnOp::Not, dst: r(rng), src: r(rng) },
        10 => Insn::Move2 { dst1: r(rng), src1: r(rng), dst2: r(rng), src2: r(rng) },
        11 => Insn::LoadFlow { dst: r(rng), mask: (rng.next() as u32) & 0xFFFF },
        12 => Insn::Fma { dst: r(rng), a: r(rng), b: r(rng), c: r(rng) },
        13 => Insn::Fms { dst: r(rng), a: r(rng), b: r(rng), c: r(rng) },
        14 => Insn::GetIndex { dst: r(rng), tbl: r(rng), key: r(rng) },
        _ => Insn::AddIndex { dst: r(rng), lhs: r(rng), tbl: r(rng), key: r(rng) },
    }
}

/// Split cold non-loop integer `LoadK` constants into 2-instruction arithmetic
/// (`LoadK a; BinopK Add/Sub b` or `LoadK -v; Unop Neg`), overwriting single-use
/// constant slots in-place so the original literal is completely absent from `consts`
/// with minimal constant-pool growth and zero hot-loop overhead.
pub fn split_cold_int_consts(proto: &mut Proto, seed: u64) {
    let mut flat = Vec::new();
    crate::emit::flatten(proto, &mut flat);
    let call_depths = crate::codec::proto_call_depths(&flat);
    drop(flat);
    let mut rng = Rng::new(seed ^ 0x4e8c_1a73_d205_9b61);
    let mut next_id = 0usize;
    let mut remaining_budget = 48usize;
    fn visit(
        p: &mut Proto,
        call_depths: &[u32],
        next_id: &mut usize,
        remaining_budget: &mut usize,
        rng: &mut Rng,
    ) {
        let my_id = *next_id;
        *next_id += 1;
        for child in p.protos.iter_mut() {
            visit(child, call_depths, next_id, remaining_budget, rng);
        }
        if p.hardened_layer
            || *remaining_budget == 0
            || call_depths.get(my_id).copied().unwrap_or(0) > 0
        {
            return;
        }
        let n = p.code.len();
        if n == 0 || p.consts.len() >= 64000 {
            return;
        }
        let mut loop_depth = vec![0u32; n];
        for (pc, insn) in p.code.iter().enumerate() {
            let tgt = match insn {
                Insn::Jmp { target }
                | Insn::TestJmp { target, .. }
                | Insn::CmpJmp { target, .. }
                | Insn::CmpJmpK { target, .. }
                | Insn::ForLoop { target, .. }
                | Insn::TForLoop { target, .. } => Some(*target as usize),
                _ => None,
            };
            if let Some(t) = tgt {
                if t <= pc && pc < n {
                    for d in &mut loop_depth[t..=pc] {
                        *d = (*d).saturating_add(1);
                    }
                }
            }
        }
        // Count constant-slot references so single-use slots can be overwritten in-place.
        let mut ref_counts = vec![0u32; p.consts.len()];
        let mut bump = |k: u32| {
            if let Some(c) = ref_counts.get_mut(k as usize) {
                *c = c.saturating_add(1);
            }
        };
        for insn in &p.code {
            match *insn {
                Insn::LoadK { k, .. }
                | Insn::BinopK { k, .. }
                | Insn::GetIndexK { k, .. }
                | Insn::GetUpvalIndexK { k, .. }
                | Insn::BinopKL { k, .. }
                | Insn::CmpJmpK { k, .. }
                | Insn::BinopUpvalK { k, .. } => bump(k),
                Insn::DebugInfo { name, .. }
                | Insn::GetGlobal { name, .. }
                | Insn::SetGlobal { name, .. }
                | Insn::GetField { name, .. }
                | Insn::SetField { name, .. }
                | Insn::SelfOp { name, .. } => bump(name),
                Insn::GetGlobalField { name, field, .. } => {
                    bump(name);
                    bump(field);
                }
                Insn::SelfCall0 { field, .. }
                | Insn::SelfCall1R { field, .. }
                | Insn::AddField { field, .. } => bump(field),
                _ => {}
            }
        }
        let mut num_index: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
        for (i, c) in p.consts.iter().enumerate() {
            if let crate::ir::Const::Num(v) = *c {
                if ref_counts[i] > 1 {
                    num_index.entry(v.to_bits()).or_insert(i as u32);
                }
            }
        }
        // Share 2 per-prototype random non-zero deltas to minimize new constant entries.
        let proto_deltas: [f64; 2] = std::array::from_fn(|_| {
            let mag = ((rng.next() % 4079) + 17) as f64;
            if (rng.next() & 1) == 0 { mag } else { -mag }
        });
        let mut old2new = vec![0u32; n];
        let mut nc = Vec::with_capacity(n + 8);
        let mut splits = 0usize;
        let max_splits = 6usize.min(*remaining_budget);
        let mut get_or_push_num = |consts: &mut Vec<crate::ir::Const>, v: f64| -> u32 {
            let bits = v.to_bits();
            if let Some(&idx) = num_index.get(&bits) {
                return idx;
            }
            let idx = consts.len() as u32;
            consts.push(crate::ir::Const::Num(v));
            num_index.insert(bits, idx);
            idx
        };
        for pc in 0..n {
            old2new[pc] = nc.len() as u32;
            if loop_depth[pc] == 0 && splits < max_splits && p.consts.len() < 64000 {
                if let Insn::LoadK { dst, k } = p.code[pc] {
                    if let Some(&crate::ir::Const::Num(v)) = p.consts.get(k as usize) {
                        if v.is_finite()
                            && v.fract() == 0.0
                            && v != 0.0
                            && v.abs() <= 1_000_000.0
                            && (rng.next() % 5) < 2
                        {
                            let inplace = ref_counts.get(k as usize).copied().unwrap_or(2) == 1;
                            let delta = proto_deltas[(rng.next() & 1) as usize];
                            match rng.next() % 3 {
                                0 => {
                                    let a = v - delta;
                                    let ka = if inplace {
                                        p.consts[k as usize] = crate::ir::Const::Num(a);
                                        k
                                    } else {
                                        get_or_push_num(&mut p.consts, a)
                                    };
                                    let kb = get_or_push_num(&mut p.consts, delta);
                                    nc.push(Insn::LoadK { dst, k: ka });
                                    nc.push(Insn::BinopK { op: BinOp::Add, dst, lhs: dst, k: kb });
                                }
                                1 => {
                                    let a = v + delta;
                                    let ka = if inplace {
                                        p.consts[k as usize] = crate::ir::Const::Num(a);
                                        k
                                    } else {
                                        get_or_push_num(&mut p.consts, a)
                                    };
                                    let kb = get_or_push_num(&mut p.consts, delta);
                                    nc.push(Insn::LoadK { dst, k: ka });
                                    nc.push(Insn::BinopK { op: BinOp::Sub, dst, lhs: dst, k: kb });
                                }
                                _ => {
                                    let ka = if inplace {
                                        p.consts[k as usize] = crate::ir::Const::Num(-v);
                                        k
                                    } else {
                                        get_or_push_num(&mut p.consts, -v)
                                    };
                                    nc.push(Insn::LoadK { dst, k: ka });
                                    nc.push(Insn::Unop { op: crate::ir::UnOp::Neg, dst, src: dst });
                                }
                            }
                            splits += 1;
                            *remaining_budget = remaining_budget.saturating_sub(1);
                            continue;
                        }
                    }
                }
            }
            nc.push(p.code[pc].clone());
        }
        if splits > 0 {
            for insn in &mut nc {
                remap_target(insn, &old2new);
            }
            p.code = nc;
            p.remap_origins(&old2new);
        }
    }
    visit(proto, &call_depths, &mut next_id, &mut remaining_budget, &mut rng);
}

/// Zero-overhead per-prototype virtual register permutation.
/// Preserves parameter slots, contiguous call/vararg/loop/concat/setlist windows,
/// `CloseUpvals` threshold ordering, and child `ParentLocal` capture indices.
pub fn shuffle_registers(proto: &mut Proto, seed: u64) {
    let mut rng = Rng::new(seed ^ 0x8b2f_51c4_903e_7d1a);
    fn visit(p: &mut Proto, rng: &mut Rng) {
        for child in p.protos.iter_mut() {
            visit(child, rng);
        }
        let nr = p.num_regs as usize;
        if nr <= 1 {
            return;
        }
        let mut pinned = vec![false; nr];
        let mut pin_range = |start: usize, end: usize| {
            for r in start.min(nr)..end.min(nr) {
                pinned[r] = true;
            }
        };
        pin_range(0, p.num_params as usize);
        let mut close_thresholds: Vec<usize> = Vec::new();
        for insn in &p.code {
            match *insn {
                Insn::Call { func, nargs, nres } => {
                    let f = func as usize;
                    if nargs == crate::ir::MULTI || nres == crate::ir::MULTI {
                        pin_range(f, nr);
                    } else {
                        let span = (nargs as usize + 1).max(nres as usize).max(1);
                        pin_range(f, f + span);
                    }
                }
                Insn::Call1 { func } => pin_range(func as usize, func as usize + 2),
                Insn::Call2 { func } => pin_range(func as usize, func as usize + 3),
                Insn::Call3 { func } => pin_range(func as usize, func as usize + 4),
                Insn::Call4 { func } => pin_range(func as usize, func as usize + 5),
                Insn::Call5 { func } => pin_range(func as usize, func as usize + 6),
                Insn::Call6 { func } => pin_range(func as usize, func as usize + 7),
                Insn::Return { start, count } => {
                    let s = start as usize;
                    if count == crate::ir::MULTI {
                        pin_range(s, nr);
                    } else if count >= 2 {
                        pin_range(s, s + count as usize);
                    }
                }
                Insn::Vararg { dst, want } => {
                    let d = dst as usize;
                    if want == crate::ir::MULTI {
                        pin_range(d, nr);
                    } else if want >= 2 {
                        pin_range(d, d + want as usize);
                    }
                }
                Insn::SetList { start, count, .. } => {
                    let s = start as usize;
                    if count == crate::ir::MULTI {
                        pin_range(s, nr);
                    } else if count >= 2 {
                        pin_range(s, s + count as usize);
                    }
                }
                Insn::SelfOp { dst, .. } => pin_range(dst as usize, dst as usize + 2),
                Insn::Concat { start, end, .. } => pin_range(start as usize, end as usize + 1),
                Insn::ForPrep { base, .. } | Insn::ForLoop { base, .. } => {
                    pin_range(base as usize, base as usize + 4);
                }
                Insn::TForCall { base, nvars } => {
                    pin_range(base as usize, base as usize + 3 + nvars as usize);
                }
                Insn::TForLoop { base, .. } => pin_range(base as usize, base as usize + 4),
                Insn::ClearScalars { start, count } if count >= 2 => {
                    pin_range(start as usize, start as usize + count as usize);
                }
                Insn::CloseUpvals { from } => close_thresholds.push(from as usize),
                _ => {}
            }
        }
        close_thresholds.sort_unstable();
        close_thresholds.dedup();

        let mut buckets: Vec<Vec<usize>> = vec![Vec::new(); close_thresholds.len() + 1];
        for r in 0..nr {
            if !pinned[r] {
                let b = close_thresholds.partition_point(|&t| t <= r);
                buckets[b].push(r);
            }
        }
        let mut perm: Vec<u16> = (0..nr as u16).collect();
        let mut moved = false;
        for bucket in &buckets {
            if bucket.len() < 2 {
                continue;
            }
            let mut shuffled = bucket.clone();
            rng.shuffle(&mut shuffled);
            for (&src, &dst) in bucket.iter().zip(shuffled.iter()) {
                perm[src] = dst as u16;
                if src != dst {
                    moved = true;
                }
            }
        }
        if !moved {
            return;
        }
        let map = |r: &mut crate::ir::Reg| {
            *r = perm[*r as usize];
        };
        for insn in p.code.iter_mut() {
            match insn {
                Insn::Move { dst, src } | Insn::Unop { dst, src, .. } => { map(dst); map(src); }
                Insn::LoadNil { dst }
                | Insn::LoadBool { dst, .. }
                | Insn::LoadK { dst, .. }
                | Insn::DebugInfo { dst, .. }
                | Insn::GetGlobal { dst, .. }
                | Insn::GetUpval { dst, .. }
                | Insn::NewTable { dst }
                | Insn::Vararg { dst, .. }
                | Insn::Closure { dst, .. }
                | Insn::RawFunc { dst, .. }
                | Insn::GetUpvalIndexK { dst, .. }
                | Insn::GetGlobalField { dst, .. }
                | Insn::LoadFlow { dst, .. } => map(dst),
                Insn::SetGlobal { src, .. }
                | Insn::SetUpval { src, .. }
                | Insn::TestJmp { src, .. } => map(src),
                Insn::GetIndex { dst, tbl, key } => { map(dst); map(tbl); map(key); }
                Insn::SetIndex { tbl, key, val } => { map(tbl); map(key); map(val); }
                Insn::GetField { dst, tbl, .. } | Insn::GetIndexK { dst, tbl, .. } => {
                    map(dst); map(tbl);
                }
                Insn::SetField { tbl, val, .. } => { map(tbl); map(val); }
                Insn::SetList { tbl, start, .. } => { map(tbl); map(start); }
                Insn::SelfOp { dst, obj, .. } => { map(dst); map(obj); }
                Insn::Binop { dst, lhs, rhs, .. } => { map(dst); map(lhs); map(rhs); }
                Insn::Concat { dst, start, end } => { map(dst); map(start); map(end); }
                Insn::Call { func, .. }
                | Insn::Call0 { func }
                | Insn::Call1 { func }
                | Insn::Call2 { func }
                | Insn::Call3 { func }
                | Insn::Call4 { func }
                | Insn::Call5 { func }
                | Insn::Call6 { func } => map(func),
                Insn::Return { start, .. } | Insn::ClearScalars { start, .. } => map(start),
                Insn::ForPrep { base, .. }
                | Insn::ForLoop { base, .. }
                | Insn::TForCall { base, .. }
                | Insn::TForLoop { base, .. } => map(base),
                Insn::Move2 { dst1, src1, dst2, src2 } => {
                    map(dst1); map(src1); map(dst2); map(src2);
                }
                Insn::BinopK { dst, lhs, .. } | Insn::BinopUpvalK { dst, lhs, .. } => {
                    map(dst); map(lhs);
                }
                Insn::BinopKL { dst, rhs, .. } => { map(dst); map(rhs); }
                Insn::Fma { dst, a, b, c }
                | Insn::Fms { dst, a, b, c }
                | Insn::FmaR { dst, a, b, c }
                | Insn::FmsR { dst, a, b, c } => { map(dst); map(a); map(b); map(c); }
                Insn::CmpJmp { lhs, rhs, .. } => { map(lhs); map(rhs); }
                Insn::CmpJmpK { lhs, .. } => map(lhs),
                Insn::SelfCall0 { func, obj, .. } => { map(func); map(obj); }
                Insn::SelfCall1R { func, obj, arg, .. } => { map(func); map(obj); map(arg); }
                Insn::AddField { dst, lhs, tbl, .. } => { map(dst); map(lhs); map(tbl); }
                Insn::AddIndex { dst, lhs, tbl, key } | Insn::MulIndex { dst, lhs, tbl, key } => {
                    map(dst); map(lhs); map(tbl); map(key);
                }
                Insn::Jmp { .. } | Insn::CloseUpvals { .. } | Insn::Crash => {}
            }
        }
        for child in p.protos.iter_mut() {
            for uv in child.upvals.iter_mut() {
                if let crate::ir::Upval::ParentLocal(reg) = uv {
                    map(reg);
                }
            }
        }
    }
    visit(proto, &mut rng);
}

/// Zero-overhead IR conditional branch polarity inversion.
/// Flips `(CmpJmp | CmpJmpK | TestJmp) + Jmp` pairs by exact logical negation
/// (`mode ^= 1` / `!want`, IEEE-754 and metamethod exact) and swaps their targets.
pub fn invert_ir_branches(proto: &mut Proto, seed: u64) {
    let mut rng = Rng::new(seed ^ 0x6d31_e904_a75c_2f8b);
    fn visit(p: &mut Proto, rng: &mut Rng) {
        for child in p.protos.iter_mut() {
            visit(child, rng);
        }
        let n = p.code.len();
        if n < 2 {
            return;
        }
        let mut leaders = vec![false; n];
        leaders[0] = true;
        for insn in &p.code {
            let tgt = match insn {
                Insn::Jmp { target }
                | Insn::TestJmp { target, .. }
                | Insn::CmpJmp { target, .. }
                | Insn::CmpJmpK { target, .. }
                | Insn::ForPrep { target, .. }
                | Insn::ForLoop { target, .. }
                | Insn::TForLoop { target, .. } => Some(*target as usize),
                _ => None,
            };
            if let Some(t) = tgt {
                if t < n {
                    leaders[t] = true;
                }
            }
        }
        for i in 0..(n - 1) {
            if leaders[i + 1] {
                continue;
            }
            let Insn::Jmp { target: fall_target } = p.code[i + 1] else {
                continue;
            };
            if (rng.next() & 1) != 0 {
                continue;
            }
            let swapped = match &mut p.code[i] {
                Insn::TestJmp { want, target, .. } => {
                    *want = !*want;
                    let old = *target;
                    *target = fall_target;
                    Some(old)
                }
                Insn::CmpJmp { mode, target, .. } => {
                    *mode ^= 1;
                    let old = *target;
                    *target = fall_target;
                    Some(old)
                }
                Insn::CmpJmpK { mode, target, .. } => {
                    *mode ^= 1;
                    let old = *target;
                    *target = fall_target;
                    Some(old)
                }
                _ => None,
            };
            if let Some(old_target) = swapped {
                p.code[i + 1] = Insn::Jmp { target: old_target };
            }
        }
    }
    visit(proto, &mut rng);
}

pub(crate) fn constant_indices(insn:&mut Insn,mut map:impl FnMut(&mut u32)) {
            match insn {
                Insn::LoadK { k, .. }
                | Insn::BinopK { k, .. }
                | Insn::GetIndexK { k, .. }
                | Insn::GetUpvalIndexK { k, .. }
                | Insn::BinopKL { k, .. }
                | Insn::CmpJmpK { k, .. }
                | Insn::BinopUpvalK { k, .. } => map(k),
                Insn::DebugInfo { name, .. }
                | Insn::GetGlobal { name, .. }
                | Insn::SetGlobal { name, .. }
                | Insn::GetField { name, .. }
                | Insn::SetField { name, .. }
                | Insn::SelfOp { name, .. } => map(name),
                Insn::GetGlobalField { name, field, .. } => {
                    map(name);
                    map(field);
                }
                Insn::SelfCall0 { field, .. }
                | Insn::SelfCall1R { field, .. }
                | Insn::AddField { field, .. } => map(field),
                _ => {}
            }
}

/// Zero-overhead per-prototype constant pool permutation.
/// Breaks sequential source-order constant table correlation across builds.
pub fn shuffle_consts(proto: &mut Proto, seed: u64) {
    let mut rng = Rng::new(seed ^ 0x3f9a_07c2_e148_5b6d);
    fn visit(p: &mut Proto, rng: &mut Rng) {
        for child in p.protos.iter_mut() {
            visit(child, rng);
        }
        let nc = p.consts.len();
        if nc < 2 {
            return;
        }
        let mut order: Vec<usize> = (0..nc).collect();
        rng.shuffle(&mut order);
        let mut old2new = vec![0u32; nc];
        let old_consts = std::mem::take(&mut p.consts);
        let mut new_consts = Vec::with_capacity(nc);
        for (new_idx, &old_idx) in order.iter().enumerate() {
            old2new[old_idx] = new_idx as u32;
            new_consts.push(old_consts[old_idx].clone());
        }
        p.consts = new_consts;
        let map = |k: &mut u32| {
            *k = old2new[*k as usize];
        };
        for insn in p.code.iter_mut() {constant_indices(insn,map);}

    }
    visit(proto, &mut rng);
}

/// Convert every `LoadBool` instruction into `LoadK` referencing a dedicated
/// per-site `Const::Bool` slot so every boolean constant is encrypted with its
/// own unique 128-bit key and decrypted on-demand through VM2.
pub fn encrypt_booleans(proto: &mut Proto) {
    for child in proto.protos.iter_mut() {
        encrypt_booleans(child);
    }
    for insn in proto.code.iter_mut() {
        if let Insn::LoadBool { dst, val } = *insn {
            if proto.consts.len() < 65000 {
                let k = proto.consts.len() as u32;
                proto.consts.push(crate::ir::Const::Bool(val));
                *insn = Insn::LoadK { dst, k };
            }
        }
    }
}

/// Post-lowering multi-pass peephole fusion into custom bytecode super-instructions
/// (`Move2`, `BinopK`, `BinopKL`, `Fma`/`Fms`/`FmaR`/`FmsR`, `CmpJmp`/`CmpJmpK`,
/// `GetUpvalIndexK`, `BinopUpvalK`, `Call0..Call6`). Preserves exact Luau semantics
/// including metamethod evaluation order and captured upvalues, while diversifying
/// the ISA and dramatically reducing hot-loop dispatch count.
pub fn fuse_custom_ops(proto: &mut Proto) {
    for child in proto.protos.iter_mut() {
        fuse_custom_ops(child);
    }
    for _pass in 0..4 {
        let before = proto.code.len();
        if !fuse_custom_ops_once(proto) && proto.code.len() == before {
            break;
        }
    }
}

fn fuse_custom_ops_once(proto: &mut Proto) -> bool {
    let n = proto.code.len();
    if n < 2 {
        return false;
    }
    let mut leaders = vec![false; n];
    leaders[0] = true;
    for insn in &proto.code {
        let target = match insn {
            Insn::Jmp { target }
            | Insn::TestJmp { target, .. }
            | Insn::CmpJmp { target, .. }
            | Insn::CmpJmpK { target, .. }
            | Insn::ForPrep { target, .. }
            | Insn::ForLoop { target, .. }
            | Insn::TForLoop { target, .. } => Some(*target as usize),
            _ => None,
        };
        if let Some(t) = target {
            if t < n {
                leaders[t] = true;
            }
        }
    }
    let mut captured = vec![false; proto.num_regs as usize];
    for child in &proto.protos {
        for uv in &child.upvals {
            if let crate::ir::Upval::ParentLocal(reg) = uv {
                if let Some(slot) = captured.get_mut(*reg as usize) {
                    *slot = true;
                }
            }
        }
    }

    let live = crate::lifetime::live_in(proto);
    let is_dead_after = |pc_after: usize, reg: u16| -> bool {
        if pc_after >= n {
            return true;
        }
        let r = reg as usize;
        live[pc_after].get(r / 64).copied().unwrap_or(0) & (1u64 << (r % 64)) == 0
    };

    let mut old2new = vec![0u32; n];
    let mut nc = Vec::with_capacity(n);
    let mut changed = false;
    let mut i = 0;
    while i < n {
        old2new[i] = nc.len() as u32;
        if i+2<n && !leaders[i+1] && !leaders[i+2] {
            if let (Insn::GetUpval{dst:object,up},Insn::LoadK{dst:key,k},Insn::GetIndex{dst,tbl,key:index})=
                (&proto.code[i],&proto.code[i+1],&proto.code[i+2]) {
                if object==tbl && key==index && object!=key
                    && !captured.get(*object as usize).copied().unwrap_or(true)
                    && !captured.get(*key as usize).copied().unwrap_or(true)
                    && (*dst==*object || is_dead_after(i+3,*object))
                    && (*dst==*key || is_dead_after(i+3,*key)) {
                    old2new[i+1]=nc.len() as u32;old2new[i+2]=nc.len() as u32;
                    nc.push(Insn::GetUpvalIndexK{dst:*dst,up:*up,k:*k});i+=3;changed=true;continue;
                }
            }
            if let (
                Insn::SelfOp { dst: f, obj, name: field },
                Insn::Move { dst: arg_slot, src: arg },
                Insn::Call { func, nargs: 2, nres: 1 } | Insn::Call2 { func },
            ) = (&proto.code[i], &proto.code[i + 1], &proto.code[i + 2])
            {
                if f == func
                    && *arg_slot == *f + 2
                    && *arg != *f
                    && *arg != *f + 1
                    && !captured.get(*f as usize).copied().unwrap_or(true)
                    && !captured.get((*f + 1) as usize).copied().unwrap_or(true)
                    && !captured.get((*f + 2) as usize).copied().unwrap_or(true)
                    && is_dead_after(i + 3, *f + 1)
                    && is_dead_after(i + 3, *f + 2)
                {
                    old2new[i + 1] = nc.len() as u32;
                    old2new[i + 2] = nc.len() as u32;
                    nc.push(Insn::SelfCall1R { func: *f, obj: *obj, field: *field, arg: *arg });
                    i += 3;
                    changed = true;
                    continue;
                }
            }
        }
        if i + 1 < n && !leaders[i + 1] {
            // Propagate Move2 into the following instruction when both temp destinations die.
            if let Insn::Move2{dst1,src1,dst2,src2}=proto.code[i] {
                if dst1!=src2 && [dst1,src1,dst2,src2].iter().all(|r|!captured.get(*r as usize).copied().unwrap_or(true)) {
                    let mut next=proto.code[i+1].clone();let mut used=false;let mut output=None;
                    let mut read=|r:&mut u16| {if *r==dst2 {*r=src2;used=true;} else if *r==dst1 {*r=src1;used=true;}};
                    match &mut next {
                        Insn::Binop{dst,lhs,rhs,..}=>{read(lhs);read(rhs);output=Some(*dst);},
                        Insn::BinopK{dst,lhs,..}=>{read(lhs);output=Some(*dst);},
                        Insn::BinopKL{dst,rhs,..}=>{read(rhs);output=Some(*dst);},
                        Insn::BinopUpvalK{dst,lhs,..}=>{read(lhs);output=Some(*dst);},
                        Insn::Unop{dst,src,..}=>{read(src);output=Some(*dst);},
                        Insn::Fma{dst,a,b,c}|Insn::Fms{dst,a,b,c}|Insn::FmaR{dst,a,b,c}|Insn::FmsR{dst,a,b,c}=>{read(a);read(b);read(c);output=Some(*dst);},
                        Insn::GetIndex{dst,tbl,key}=>{read(tbl);read(key);output=Some(*dst);},
                        Insn::GetIndexK{dst,tbl,..}|Insn::GetField{dst,tbl,..}=>{read(tbl);output=Some(*dst);},
                        Insn::SelfCall0{func,obj,..}=>{read(obj);output=Some(*func);},
                        Insn::SelfCall1R{func,obj,arg,..}=>{read(obj);read(arg);output=Some(*func);},
                        Insn::AddField{dst,lhs,tbl,..}=>{read(lhs);read(tbl);output=Some(*dst);},
                        Insn::AddIndex{dst,lhs,tbl,key}|Insn::MulIndex{dst,lhs,tbl,key}=>{read(lhs);read(tbl);read(key);output=Some(*dst);},
                        Insn::CmpJmp{lhs,rhs,..}=>{read(lhs);read(rhs);},
                        Insn::CmpJmpK{lhs,..}=>{read(lhs);},
                        Insn::TestJmp{src,..}=>{read(src);},
                        Insn::SetIndex{tbl,key,val}=>{read(tbl);read(key);read(val);},
                        Insn::SetField{tbl,val,..}=>{read(tbl);read(val);},
                        _=>{},
                    }
                    if used && (output==Some(dst1)||is_dead_after(i+2,dst1)) && (output==Some(dst2)||is_dead_after(i+2,dst2)) {
                        let target_ok = match &next {
                            Insn::CmpJmp{target,..}|Insn::CmpJmpK{target,..}|Insn::TestJmp{target,..} =>
                                is_dead_after(*target as usize, dst1) && is_dead_after(*target as usize, dst2),
                            _ => true,
                        };
                        if target_ok {
                            old2new[i+1]=nc.len() as u32;nc.push(next);i+=2;changed=true;continue;
                        }
                    }
                }
            }
            // Propagate Move into the following instruction when the temp destination dies.
            if let Insn::Move{dst:copy,src}=proto.code[i] {
                if !captured.get(copy as usize).copied().unwrap_or(true)
                    && !captured.get(src as usize).copied().unwrap_or(true) {
                    let mut next=proto.code[i+1].clone();
                    let mut used=false;let mut output=None;
                    let mut read=|r:&mut u16|if *r==copy {*r=src;used=true;};
                    match &mut next {
                        Insn::Binop{dst,lhs,rhs,..}=>{read(lhs);read(rhs);output=Some(*dst);},
                        Insn::BinopK{dst,lhs,..}=>{read(lhs);output=Some(*dst);},
                        Insn::BinopKL{dst,rhs,..}=>{read(rhs);output=Some(*dst);},
                        Insn::BinopUpvalK{dst,lhs,..}=>{read(lhs);output=Some(*dst);},
                        Insn::Unop{dst,src,..}=>{read(src);output=Some(*dst);},
                        Insn::Fma{dst,a,b,c}|Insn::Fms{dst,a,b,c}|Insn::FmaR{dst,a,b,c}|Insn::FmsR{dst,a,b,c}=>{read(a);read(b);read(c);output=Some(*dst);},
                        Insn::GetIndex{dst,tbl,key}=>{read(tbl);read(key);output=Some(*dst);},
                        Insn::GetIndexK{dst,tbl,..}|Insn::GetField{dst,tbl,..}=>{read(tbl);output=Some(*dst);},
                        Insn::SelfCall0{func,obj,..}=>{read(obj);output=Some(*func);},
                        Insn::SelfCall1R{func,obj,arg,..}=>{read(obj);read(arg);output=Some(*func);},
                        Insn::AddField{dst,lhs,tbl,..}=>{read(lhs);read(tbl);output=Some(*dst);},
                        Insn::AddIndex{dst,lhs,tbl,key}|Insn::MulIndex{dst,lhs,tbl,key}=>{read(lhs);read(tbl);read(key);output=Some(*dst);},
                        Insn::CmpJmp{lhs,rhs,..}=>{read(lhs);read(rhs);},
                        Insn::CmpJmpK{lhs,..}=>{read(lhs);},
                        Insn::TestJmp{src,..}=>{read(src);},
                        Insn::SetIndex{tbl,key,val}=>{read(tbl);read(key);read(val);},
                        Insn::SetField{tbl,val,..}=>{read(tbl);read(val);},
                        Insn::Return{start,count:1}=>{read(start);},
                        _=>{},
                    }
                    if used && (output==Some(copy) || is_dead_after(i+2,copy)) {
                        let target_ok = match &next {
                            Insn::CmpJmp{target,..}|Insn::CmpJmpK{target,..}|Insn::TestJmp{target,..} =>
                                is_dead_after(*target as usize, copy),
                            _ => true,
                        };
                        if target_ok {
                            old2new[i+1]=nc.len() as u32;nc.push(next);i+=2;changed=true;continue;
                        }
                    }
                }
            }
            // Result-copy fusion: `Op(tmp, ...); Move(dst, tmp)` -> `Op(dst, ...)` when `tmp` dies.
            if let Insn::Move { dst: final_dst, src: tmp } = proto.code[i + 1] {
                if final_dst != tmp
                    && !captured.get(tmp as usize).copied().unwrap_or(true)
                    && !captured.get(final_dst as usize).copied().unwrap_or(true)
                    && is_dead_after(i + 2, tmp)
                {
                    let mut fused = proto.code[i].clone();
                    let redirected = match &mut fused {
                        Insn::LoadK { dst, .. }
                        | Insn::LoadNil { dst }
                        | Insn::LoadBool { dst, .. }
                        | Insn::GetGlobal { dst, .. }
                        | Insn::GetGlobalField { dst, .. }
                        | Insn::SelfCall0 { func: dst, .. }
                        | Insn::SelfCall1R { func: dst, .. }
                        | Insn::AddField { dst, .. }
                        | Insn::AddIndex { dst, .. }
                        | Insn::MulIndex { dst, .. }
                        | Insn::GetUpval { dst, .. }
                        | Insn::NewTable { dst }
                        | Insn::GetIndex { dst, .. }
                        | Insn::GetField { dst, .. }
                        | Insn::GetIndexK { dst, .. }
                        | Insn::GetUpvalIndexK { dst, .. }
                        | Insn::Binop { dst, .. }
                        | Insn::BinopK { dst, .. }
                        | Insn::BinopKL { dst, .. }
                        | Insn::BinopUpvalK { dst, .. }
                        | Insn::Unop { dst, .. }
                        | Insn::Concat { dst, .. }
                        | Insn::Fma { dst, .. }
                        | Insn::Fms { dst, .. }
                        | Insn::FmaR { dst, .. }
                        | Insn::FmsR { dst, .. }
                            if *dst == tmp =>
                        {
                            *dst = final_dst;
                            true
                        }
                        _ => false,
                    };
                    if redirected {
                        old2new[i + 1] = nc.len() as u32;
                        nc.push(fused);
                        i += 2;
                        changed = true;
                        continue;
                    }
                }
            }
            match (&proto.code[i], &proto.code[i + 1]) {
                (
                    Insn::Move { dst: d1, src: s1 },
                    Insn::Move { dst: d2, src: s2 },
                ) if *d1 != *s2 => {
                    old2new[i + 1] = nc.len() as u32;
                    nc.push(Insn::Move2 { dst1: *d1, src1: *s1, dst2: *d2, src2: *s2 });
                    i += 2;
                    changed = true;
                    continue;
                }
                (
                    Insn::LoadK { dst: tmp, k },
                    Insn::Binop { op, dst, lhs, rhs },
                ) if *rhs == *tmp
                    && *lhs != *tmp
                    && !captured.get(*tmp as usize).copied().unwrap_or(true)
                    && (*dst == *tmp || is_dead_after(i + 2, *tmp))
                    && matches!(op, BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div)
                    && matches!(
                        proto.consts.get(*k as usize),
                        Some(crate::ir::Const::Num(_) | crate::ir::Const::EncNum(_))
                    ) =>
                {
                    old2new[i + 1] = nc.len() as u32;
                    nc.push(Insn::BinopK { op: *op, dst: *dst, lhs: *lhs, k: *k });
                    i += 2;
                    changed = true;
                    continue;
                }
                (
                    Insn::LoadK { dst: tmp, k },
                    Insn::Binop { op, dst, lhs, rhs },
                ) if *lhs == *tmp
                    && *rhs != *tmp
                    && !captured.get(*tmp as usize).copied().unwrap_or(true)
                    && (*dst == *tmp || is_dead_after(i + 2, *tmp))
                    && matches!(op, BinOp::Sub | BinOp::Mul | BinOp::Div)
                    && matches!(
                        proto.consts.get(*k as usize),
                        Some(crate::ir::Const::Num(_) | crate::ir::Const::EncNum(_))
                    ) =>
                {
                    old2new[i + 1] = nc.len() as u32;
                    nc.push(Insn::BinopKL { op: *op, dst: *dst, k: *k, rhs: *rhs });
                    i += 2;
                    changed = true;
                    continue;
                }
                (
                    Insn::GetGlobal { dst: tmp, name },
                    Insn::GetField { dst, tbl, name: field },
                ) if *tbl == *tmp
                    && !captured.get(*tmp as usize).copied().unwrap_or(true)
                    && (*dst == *tmp || is_dead_after(i + 2, *tmp)) =>
                {
                    old2new[i + 1] = nc.len() as u32;
                    nc.push(Insn::GetGlobalField { dst: *dst, name: *name, field: *field });
                    i += 2;
                    changed = true;
                    continue;
                }
                (
                    Insn::SelfOp { dst: f, obj, name: field },
                    Insn::Call { func, nargs: 1, nres: 1 } | Insn::Call1 { func },
                ) if f == func
                    && !captured.get((*f + 1) as usize).copied().unwrap_or(true)
                    && is_dead_after(i + 2, *f + 1) =>
                {
                    old2new[i + 1] = nc.len() as u32;
                    nc.push(Insn::SelfCall0 { func: *f, obj: *obj, field: *field });
                    i += 2;
                    changed = true;
                    continue;
                }
                (
                    Insn::GetField { dst: tmp, tbl, name: field },
                    Insn::Binop { op: BinOp::Add, dst, lhs, rhs },
                ) if *rhs == *tmp
                    && *lhs != *tmp
                    && !captured.get(*tmp as usize).copied().unwrap_or(true)
                    && (*dst == *tmp || is_dead_after(i + 2, *tmp)) =>
                {
                    old2new[i + 1] = nc.len() as u32;
                    nc.push(Insn::AddField { dst: *dst, lhs: *lhs, tbl: *tbl, field: *field });
                    i += 2;
                    changed = true;
                    continue;
                }
                (
                    Insn::GetIndex { dst: tmp, tbl, key },
                    Insn::Binop { op: BinOp::Add, dst, lhs, rhs },
                ) if *rhs == *tmp
                    && *lhs != *tmp
                    && !captured.get(*tmp as usize).copied().unwrap_or(true)
                    && (*dst == *tmp || is_dead_after(i + 2, *tmp)) =>
                {
                    old2new[i + 1] = nc.len() as u32;
                    nc.push(Insn::AddIndex { dst: *dst, lhs: *lhs, tbl: *tbl, key: *key });
                    i += 2;
                    changed = true;
                    continue;
                }
                (
                    Insn::GetIndex { dst: tmp, tbl, key },
                    Insn::Binop { op: BinOp::Mul, dst, lhs, rhs },
                ) if *rhs == *tmp
                    && *lhs != *tmp
                    && !captured.get(*tmp as usize).copied().unwrap_or(true)
                    && (*dst == *tmp || is_dead_after(i + 2, *tmp)) =>
                {
                    old2new[i + 1] = nc.len() as u32;
                    nc.push(Insn::MulIndex { dst: *dst, lhs: *lhs, tbl: *tbl, key: *key });
                    i += 2;
                    changed = true;
                    continue;
                }
                (
                    Insn::LoadK { dst: tmp, k },
                    Insn::GetIndex { dst, tbl, key },
                ) if *key == *tmp
                    && *tbl != *tmp
                    && !captured.get(*tmp as usize).copied().unwrap_or(true)
                    && (*dst == *tmp || is_dead_after(i + 2, *tmp)) =>
                {
                    old2new[i + 1] = nc.len() as u32;
                    nc.push(Insn::GetIndexK { dst: *dst, tbl: *tbl, k: *k });
                    i += 2;
                    changed = true;
                    continue;
                }
                (
                    Insn::GetUpvalIndexK { dst: tmp, up, k },
                    Insn::Binop { op, dst, lhs, rhs },
                ) if *rhs == *tmp
                    && *lhs != *tmp
                    && !captured.get(*tmp as usize).copied().unwrap_or(true)
                    && (*dst == *tmp || is_dead_after(i + 2, *tmp))
                    && matches!(op, BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div) =>
                {
                    old2new[i + 1] = nc.len() as u32;
                    nc.push(Insn::BinopUpvalK { op: *op, dst: *dst, lhs: *lhs, up: *up, k: *k, rhs_upval: true });
                    i += 2;
                    changed = true;
                    continue;
                }
                (
                    Insn::GetUpvalIndexK { dst: tmp, up, k },
                    Insn::Binop { op: BinOp::Mul, dst, lhs, rhs },
                ) if *lhs == *tmp
                    && *rhs != *tmp
                    && !captured.get(*tmp as usize).copied().unwrap_or(true)
                    && (*dst == *tmp || is_dead_after(i + 2, *tmp)) =>
                {
                    old2new[i + 1] = nc.len() as u32;
                    nc.push(Insn::BinopUpvalK { op: BinOp::Mul, dst: *dst, lhs: *rhs, up: *up, k: *k, rhs_upval: false });
                    i += 2;
                    changed = true;
                    continue;
                }
                (
                    Insn::Binop { op: BinOp::Mul, dst: tmp, lhs: a, rhs: b },
                    Insn::Binop { op: BinOp::Add, dst, lhs, rhs },
                ) if !captured.get(*tmp as usize).copied().unwrap_or(true)
                    && (*dst == *tmp || is_dead_after(i + 2, *tmp))
                    && ((*lhs == *tmp && *rhs != *tmp) || (*rhs == *tmp && *lhs != *tmp)) =>
                {
                    old2new[i + 1] = nc.len() as u32;
                    if *lhs == *tmp {
                        nc.push(Insn::Fma { dst: *dst, a: *a, b: *b, c: *rhs });
                    } else {
                        nc.push(Insn::FmaR { dst: *dst, a: *a, b: *b, c: *lhs });
                    }
                    i += 2;
                    changed = true;
                    continue;
                }
                (
                    Insn::Binop { op: BinOp::Mul, dst: tmp, lhs: a, rhs: b },
                    Insn::Binop { op: BinOp::Sub, dst, lhs, rhs },
                ) if !captured.get(*tmp as usize).copied().unwrap_or(true)
                    && (*dst == *tmp || is_dead_after(i + 2, *tmp))
                    && ((*lhs == *tmp && *rhs != *tmp) || (*rhs == *tmp && *lhs != *tmp)) =>
                {
                    old2new[i + 1] = nc.len() as u32;
                    if *lhs == *tmp {
                        nc.push(Insn::Fms { dst: *dst, a: *a, b: *b, c: *rhs });
                    } else {
                        nc.push(Insn::FmsR { dst: *dst, a: *a, b: *b, c: *lhs });
                    }
                    i += 2;
                    changed = true;
                    continue;
                }
                (
                    Insn::Binop { op, dst: tmp, lhs, rhs },
                    Insn::TestJmp { src, want, target },
                ) if *src == *tmp
                    && !captured.get(*tmp as usize).copied().unwrap_or(true)
                    && is_dead_after(i + 2, *tmp)
                    && is_dead_after(*target as usize, *tmp)
                    && matches!(op, BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge | BinOp::Eq | BinOp::Ne) =>
                {
                    let (a, b, mode) = match (op, *want) {
                        (BinOp::Lt, true) => (*lhs, *rhs, 0u8),
                        (BinOp::Lt, false) => (*lhs, *rhs, 1u8),
                        (BinOp::Gt, true) => (*rhs, *lhs, 0u8),
                        (BinOp::Gt, false) => (*rhs, *lhs, 1u8),
                        (BinOp::Le, true) => (*lhs, *rhs, 2u8),
                        (BinOp::Le, false) => (*lhs, *rhs, 3u8),
                        (BinOp::Ge, true) => (*rhs, *lhs, 2u8),
                        (BinOp::Ge, false) => (*rhs, *lhs, 3u8),
                        (BinOp::Eq, true) | (BinOp::Ne, false) => (*lhs, *rhs, 4u8),
                        (BinOp::Eq, false) | (BinOp::Ne, true) => (*lhs, *rhs, 5u8),
                        _ => unreachable!(),
                    };
                    old2new[i + 1] = nc.len() as u32;
                    nc.push(Insn::CmpJmp { lhs: a, rhs: b, target: *target, mode });
                    i += 2;
                    changed = true;
                    continue;
                }
                (
                    Insn::LoadK { dst: tmp, k },
                    Insn::CmpJmp { lhs, rhs, target, mode },
                ) if ((*rhs == *tmp && *lhs != *tmp) || (*lhs == *tmp && *rhs != *tmp))
                    && !captured.get(*tmp as usize).copied().unwrap_or(true)
                    && is_dead_after(i + 2, *tmp)
                    && is_dead_after(*target as usize, *tmp) =>
                {
                    old2new[i + 1] = nc.len() as u32;
                    if *rhs == *tmp {
                        nc.push(Insn::CmpJmpK { lhs: *lhs, k: *k, target: *target, mode: *mode });
                    } else {
                        let kmode = match *mode {
                            0 => 6,
                            1 => 7,
                            2 => 8,
                            3 => 9,
                            4 => 4,
                            _ => 5,
                        };
                        nc.push(Insn::CmpJmpK { lhs: *rhs, k: *k, target: *target, mode: kmode });
                    }
                    i += 2;
                    changed = true;
                    continue;
                }
                _ => {}
            }
        }
        // Specialize hot fixed-arity single-result calls (zero table/pack allocation!).
        match &proto.code[i] {
            Insn::Call { func, nargs: 0, nres: 1 } => { nc.push(Insn::Call0 { func: *func }); changed = true; }
            Insn::Call { func, nargs: 1, nres: 1 } => { nc.push(Insn::Call1 { func: *func }); changed = true; }
            Insn::Call { func, nargs: 2, nres: 1 } => { nc.push(Insn::Call2 { func: *func }); changed = true; }
            Insn::Call { func, nargs: 3, nres: 1 } => { nc.push(Insn::Call3 { func: *func }); changed = true; }
            Insn::Call { func, nargs: 4, nres: 1 } => { nc.push(Insn::Call4 { func: *func }); changed = true; }
            Insn::Call { func, nargs: 5, nres: 1 } => { nc.push(Insn::Call5 { func: *func }); changed = true; }
            Insn::Call { func, nargs: 6, nres: 1 } => { nc.push(Insn::Call6 { func: *func }); changed = true; }
            other => nc.push(other.clone()),
        }
        i += 1;
    }
    for insn in &mut nc {
        remap_target(insn, &old2new);
    }
    proto.code = nc;
    proto.remap_origins(&old2new);
    changed
}

/// Remap an instruction's jump target through the old->new index map.
fn remap_target(insn: &mut Insn, old2new: &[u32]) {
    let t = match insn {
        Insn::Jmp { target }
        | Insn::TestJmp { target, .. }
        | Insn::CmpJmp { target, .. }
        | Insn::CmpJmpK { target, .. }
        | Insn::ForPrep { target, .. }
        | Insn::ForLoop { target, .. }
        | Insn::TForLoop { target, .. } => target,
        _ => return,
    };
    *t = old2new[*t as usize];
}

/// Wrap every function body and the main chunk in one opaque-predicate branch.
pub fn opaque_predicates(block: &mut Block, seed: u64) {
    let mut rng = Rng::new(seed ^ 0x5bd1_e995_1234_abcd);
    process_block(block, &mut rng);
    wrap(block, &mut rng);
}

/// Recurse into every nested function within `block` (without wrapping `block`
/// itself — only function bodies and the main chunk are wrapped, by `wrap`).
fn process_block(block: &mut Block, rng: &mut Rng) {
    for stat in block.iter_mut() {
        process_stat(stat, rng);
    }
}

fn process_func(func: &mut Func, rng: &mut Rng) {
    process_block(&mut func.body, rng);
    if func.body.len() >= 6 {
        wrap(&mut func.body, rng);
    }
}

/// Replace `*body` with `if <opaque true> then <body> else <junk> end`.
fn wrap(body: &mut Block, rng: &mut Rng) {
    let original = std::mem::take(body);
    let guard = opaque_true(rng);
    let mut junk = junk_block(rng);junk.insert(0,Stat::Line(0));
    body.push(Stat::If { arms: vec![(guard, original)], else_body: Some(junk) });
}

/// Diverse always-true pure-Luau predicates (no global dependencies).
/// Constants inside each predicate are encrypted independently in VM2.
fn opaque_true(rng: &mut Rng) -> Expr {
    match rng.next() % 5 {
        0 => {
            let a = (rng.next() % 1_000_000) as f64 + 1.0;
            let b = a + 1.0 + (rng.next() % 97) as f64;
            Expr::Binop("~=".into(), Box::new(Expr::Num(a)), Box::new(Expr::Num(b)))
        }
        1 => {
            // (k * (k + 1)) % 2 == 0 is always true for exact integers k < 2^25
            let k = ((rng.next() % 500_000) + 13) as f64;
            let prod = Expr::Binop(
                "*".into(),
                Box::new(Expr::Num(k)),
                Box::new(Expr::Paren(Box::new(Expr::Binop(
                    "+".into(),
                    Box::new(Expr::Num(k)),
                    Box::new(Expr::Num(1.0)),
                )))),
            );
            let rem = Expr::Binop("%".into(), Box::new(Expr::Paren(Box::new(prod))), Box::new(Expr::Num(2.0)));
            Expr::Binop("==".into(), Box::new(rem), Box::new(Expr::Num(0.0)))
        }
        2 => {
            // (a - b) * (a - b) >= 0 is always true for real numbers
            let a = ((rng.next() % 50_000) + 7) as f64;
            let b = ((rng.next() % 50_000) + 3) as f64;
            let diff = Expr::Paren(Box::new(Expr::Binop("-".into(), Box::new(Expr::Num(a)), Box::new(Expr::Num(b)))));
            let sq = Expr::Binop("*".into(), Box::new(diff.clone()), Box::new(diff));
            Expr::Binop(">=".into(), Box::new(sq), Box::new(Expr::Num(0.0)))
        }
        3 => {
            // (a * a + b) > 0 is always true for positive integers with zero table allocation
            let x = ((rng.next() % 40_000) + 1) as f64;
            let y = ((rng.next() % 40_000) + 1) as f64;
            let sq = Expr::Binop("*".into(), Box::new(Expr::Num(x)), Box::new(Expr::Num(x)));
            let sum = Expr::Paren(Box::new(Expr::Binop("+".into(), Box::new(sq), Box::new(Expr::Num(y)))));
            Expr::Binop(">".into(), Box::new(sum), Box::new(Expr::Num(0.0)))
        }
        _ => {
            // (a + b) ~= c with c = a + b + d, d >= 1
            let a = ((rng.next() % 200_000) + 5) as f64;
            let b = ((rng.next() % 200_000) + 11) as f64;
            let c = a + b + ((rng.next() % 41) + 1) as f64;
            let sum = Expr::Paren(Box::new(Expr::Binop("+".into(), Box::new(Expr::Num(a)), Box::new(Expr::Num(b)))));
            Expr::Binop("~=".into(), Box::new(sum), Box::new(Expr::Num(c)))
        }
    }
}

/// Randomly invert simple `if cond then A else B end` branches into
/// `if not (cond) then B else A end` before lowering, diversifying CFGs per build.
pub fn invert_branches(block: &mut Block, seed: u64) {
    let mut rng = Rng::new(seed ^ 0x91e4_2c07_55b3_881a);
    invert_block(block, &mut rng);
}

fn invert_block(block: &mut Block, rng: &mut Rng) {
    for stat in block.iter_mut() {
        match stat {
            Stat::If { arms, else_body } => {
                for (_, b) in arms.iter_mut() {
                    invert_block(b, rng);
                }
                if let Some(eb) = else_body.as_mut() {
                    invert_block(eb, rng);
                }
                if arms.len() == 1 && else_body.is_some() && rng.next() % 2 == 0 {
                    let mut eb = else_body.take().unwrap();
                    std::mem::swap(&mut arms[0].1, &mut eb);
                    let old_cond = std::mem::replace(&mut arms[0].0, Expr::Nil);
                    arms[0].0 = Expr::Unop("not".into(), Box::new(Expr::Paren(Box::new(old_cond))));
                    *else_body = Some(eb);
                }
            }
            Stat::LocalFunction(_, f) | Stat::FunctionDecl { func: f, .. } => invert_block(&mut f.body, rng),
            Stat::Do(b) | Stat::While { body: b, .. } | Stat::Repeat { body: b, .. }
            | Stat::NumericFor { body: b, .. } | Stat::GenericFor { body: b, .. } => invert_block(b, rng),
            Stat::Local(_, exprs) | Stat::Return(exprs) => exprs.iter_mut().for_each(|e| invert_expr(e, rng)),
            Stat::Assign(a, b) => {
                a.iter_mut().for_each(|e| invert_expr(e, rng));
                b.iter_mut().for_each(|e| invert_expr(e, rng));
            }
            Stat::CompoundAssign { target, value, .. } => {
                invert_expr(target, rng);
                invert_expr(value, rng);
            }
            Stat::Call(e) => invert_expr(e, rng),
            Stat::Line(_) | Stat::Break | Stat::Continue => {}
        }
    }
}

fn invert_expr(e: &mut Expr, rng: &mut Rng) {
    if matches!(crate::macros::as_macro_call(e), Some(("LF_NO_VIRTUALIZE"|"LF_NOVM_VIRTUALIZE", _))) {
        return;
    }
    match e {
        Expr::Function(f) => invert_block(&mut f.body, rng),
        Expr::Index(a, b) | Expr::Binop(_, a, b) => { invert_expr(a, rng); invert_expr(b, rng); }
        Expr::Field(a, _) | Expr::Unop(_, a) | Expr::Paren(a) => invert_expr(a, rng),
        Expr::Call(f, args) | Expr::Method(f, _, args) => {
            invert_expr(f, rng);
            args.iter_mut().for_each(|a| invert_expr(a, rng));
        }
        Expr::Table(items) => {
            for item in items {
                match item {
                    TableItem::Positional(v) | TableItem::Named(_, v) => invert_expr(v, rng),
                    TableItem::Keyed(k, v) => { invert_expr(k, rng); invert_expr(v, rng); }
                }
            }
        }
        Expr::IfElse { cond, then_, else_ } | Expr::IfLet { value:cond, then_, else_, .. } => {
            invert_expr(cond, rng); invert_expr(then_, rng); invert_expr(else_, rng);
        }
        _ => {}
    }
}

/// Dead junk for the `else` arm: a few isolated local declarations with
/// arithmetic. Never executed; an equivalence-preserving lifter may remove it. Names use a
/// reserved prefix and live in the arm's own scope, so they never collide.
fn junk_block(rng: &mut Rng) -> Block {
    let count = 1 + (rng.next() % 3) as usize; // 1..=3 statements
    let mut out = Block::new();
    for i in 0..count {
        let x = (rng.next() % 100_000) as f64;
        let y = (rng.next() % 100_000) as f64 + 1.0;
        let op = ["+", "-", "*"][(rng.next() % 3) as usize];
        out.push(Stat::Local(
            vec![format!("_oj{i}")],
            vec![Expr::Binop(op.into(), Box::new(Expr::Num(x)), Box::new(Expr::Num(y)))],
        ));
    }
    out
}

// ---- recursion into nested functions --------------------------------------

fn process_stat(stat: &mut Stat, rng: &mut Rng) {
    match stat {
        Stat::Local(_, exprs) | Stat::Return(exprs) => exprs.iter_mut().for_each(|e| process_expr(e, rng)),
        Stat::LocalFunction(_, func) => process_func(func, rng),
        Stat::FunctionDecl { func, .. } => process_func(func, rng),
        Stat::Assign(targets, values) => {
            targets.iter_mut().for_each(|e| process_expr(e, rng));
            values.iter_mut().for_each(|e| process_expr(e, rng));
        }
        Stat::CompoundAssign { target, value, .. } => {
            process_expr(target, rng);
            process_expr(value, rng);
        }
        Stat::Call(e) => process_expr(e, rng),
        Stat::Do(b) => process_block(b, rng),
        Stat::While { cond, body } => {
            process_expr(cond, rng);
            process_block(body, rng);
        }
        Stat::Repeat { body, cond } => {
            process_block(body, rng);
            process_expr(cond, rng);
        }
        Stat::If { arms, else_body } => {
            for (c, b) in arms.iter_mut() {
                process_expr(c, rng);
                process_block(b, rng);
            }
            if let Some(b) = else_body {
                process_block(b, rng);
            }
        }
        Stat::NumericFor { start, end, step, body, .. } => {
            process_expr(start, rng);
            process_expr(end, rng);
            if let Some(s) = step {
                process_expr(s, rng);
            }
            process_block(body, rng);
        }
        Stat::GenericFor { exprs, body, .. } => {
            exprs.iter_mut().for_each(|e| process_expr(e, rng));
            process_block(body, rng);
        }
        Stat::Line(_) | Stat::Break | Stat::Continue => {}
    }
}

fn process_expr(e: &mut Expr, rng: &mut Rng) {
    if matches!(crate::macros::as_macro_call(e), Some(("LF_NO_VIRTUALIZE"|"LF_NOVM_VIRTUALIZE", _))) {
        return;
    }
    match e {
        Expr::Function(func) => process_func(func, rng),
        Expr::Nil | Expr::Bool(_) | Expr::Num(_) | Expr::Str(_) | Expr::Vararg | Expr::Name(_) => {}
        Expr::Index(a, b) => {
            process_expr(a, rng);
            process_expr(b, rng);
        }
        Expr::Field(a, _) => process_expr(a, rng),
        Expr::Call(f, args) => {
            process_expr(f, rng);
            args.iter_mut().for_each(|e| process_expr(e, rng));
        }
        Expr::Method(obj, _, args) => {
            process_expr(obj, rng);
            args.iter_mut().for_each(|e| process_expr(e, rng));
        }
        Expr::Table(items) => {
            for item in items.iter_mut() {
                match item {
                    TableItem::Positional(v) | TableItem::Named(_, v) => process_expr(v, rng),
                    TableItem::Keyed(k, v) => {
                        process_expr(k, rng);
                        process_expr(v, rng);
                    }
                }
            }
        }
        Expr::Unop(_, a) => process_expr(a, rng),
        Expr::Binop(_, a, b) => {
            process_expr(a, rng);
            process_expr(b, rng);
        }
        Expr::IfElse { cond, then_, else_ } | Expr::IfLet { value:cond, then_, else_, .. } => {
            process_expr(cond, rng);
            process_expr(then_, rng);
            process_expr(else_, rng);
        }
        Expr::Paren(inner) => process_expr(inner, rng),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{lower, parser, vm_ref};

    /// The pass must not change observable behavior: the reference VM output is
    /// identical with and without opaque predicates.
    fn run(src: &str, protect: bool) -> Vec<String> {
        let mut block = parser::parse(src).unwrap();
        if protect {
            opaque_predicates(&mut block, 1234);
        }
        let mut proto = lower::lower(&block).unwrap();
        if protect { crate::lifetime::release_dead_scalars(&mut proto); }
        vm_ref::run(&proto).unwrap()
    }

    #[test]
    fn behavior_is_unchanged() {
        for src in [
            "local function f(...) return ... end;local a,b,c=f(1,nil,3);print(a);print(b);print(c);print(f(f(4,5,6)))",
            "local x='old';local function write() x={value=9} end;write();local y=x;print(y.value)",
            "local saved={};for i=1,4 do local text='v'..i;saved[i]=function() return text end end;for i=1,4 do print(saved[i]()) end",
            "local function recurse(n) if n==0 then return 'end' end;return recurse(n-1) end;print(recurse(30))",
            "local x='live';local stop=false;repeat local next=x..'x';x=next;stop=#x>8 until stop;print(x)",
            "local f=LF_NO_VIRTUALIZE(function(n) return n+1 end);local x='captured';local g=LF_NO_VIRTUALIZE(function() return x end);print(f(5));print(g())",
            "local function zero() return end;local function spread(...) print(select('#',...)) end;spread(1,zero());spread(zero())",
        ] {
            assert_eq!(run(src, false), run(src, true), "lifetime mismatch: {src}");
            let mut proto = lower::lower(&parser::parse(src).unwrap()).unwrap();
            let expected = vm_ref::run(&proto).unwrap();
            crate::lifetime::release_dead_scalars(&mut proto);
            let once = proto.clone();
            crate::lifetime::release_dead_scalars(&mut proto);
            assert_eq!(once, proto);
            flatten(&mut proto, 42);
            insert_junk(&mut proto, 7);
            assert_eq!(vm_ref::run(&proto).unwrap(), expected);
        }
        // The complete supplied script must be preserved, including ordinary
        // statements and initializer calls. There is no reserved data slot.
        let own_source = "local data={17};if data[1]~=17 then error('own check') end";
        let expected = parser::parse(own_source).unwrap();
        let mut actual = Vec::new();
        crate::antitamper::prepend_runtime(&mut actual,own_source).unwrap();
        assert_eq!(actual, vec![Stat::Do(expected)]);
        lower::lower(&actual).unwrap();
        let mut marker = parser::parse("print('USER_BODY')").unwrap();
        crate::antitamper::prepend_runtime(&mut marker,
            "print('ANTI_BEFORE');local data={print('ANTI_INITIALIZER')};local function after() print('ANTI_AFTER') end;after()"
        ).unwrap();
        let marker_proto = lower::lower(&marker).unwrap();
        assert_eq!(vm_ref::run(&marker_proto).unwrap(), vec!["ANTI_BEFORE", "ANTI_INITIALIZER", "ANTI_AFTER", "USER_BODY"]);
        let emitted = crate::core2::emit(&marker_proto, 1, false);
        assert!(!emitted.contains("ANTI_BEFORE"));
        assert!(!emitted.contains("ANTI_AFTER"));
        assert!(crate::antitamper::prepend_runtime(&mut Vec::new(), "local =").is_err());
        let global = lower::lower(&parser::parse("print(LF_RANDOM == nil)").unwrap()).unwrap();
        assert_eq!(vm_ref::run(&global).unwrap(), vec!["true"]);
        // Opaque obfuscation must stop at the raw-function boundary,
        // including nested functions and loops inside the exposed function.
        let source = "local count=0;local raw=LF_NO_VIRTUALIZE(function(amount) for i=1,amount do count+=i end return function() return count end end);print(raw(3)())";
        let plain = lower::lower(&parser::parse(source).unwrap()).unwrap();
        for seed in 2..=40 {
            let mut block = parser::parse(source).unwrap();
            opaque_predicates(&mut block, seed);
            crate::antitamper::prepend_runtime(&mut block, "local own_check=17;if own_check~=17 then error('own') end").unwrap();
            assert!(matches!(block.first(), Some(Stat::Do(_))));
            let protected = lower::lower(&block).unwrap();
            assert_eq!(protected.raw_packs, plain.raw_packs);
            assert_eq!(vm_ref::run(&protected).unwrap(), vm_ref::run(&plain).unwrap());
        }
        for src in [
            "print(1 + 2 * 3)",
            "local function f(a,b) return a+b end print(f(3,4))",
            "local t={1,2,3} local s=0 for _,v in t do s+=v end print(s)",
            "local function c() local n=0 return function() n+=1 return n end end local g=c() print(g(),g(),g())",
            "local s=0 for i=1,5 do if i%2==0 then continue end s+=i end print(s)",
            "local o={} function o:m(x) self.x=x end o:m(5) print(o.x)",
        ] {
            assert_eq!(run(src, false), run(src, true), "mismatch for: {src}");
        }
    }

    #[test]
    fn flatten_is_behavior_neutral() {
        for src in [
            "print(1 + 2 * 3)",
            "local function f(a,b) return a+b end print(f(3,4))",
            "local s=0 for i=1,10 do if i%2==0 then continue end s+=i end print(s)",
            "local function c() local n=0 return function() n+=1 return n end end local g=c() print(g(),g(),g())",
            "local i=0 while i<5 do i+=1 end print(i)",
            "local t={1,2,3} local s=0 for _,v in t do s+=v end print(s)",
            "local function fib(n) if n<2 then return n end return fib(n-1)+fib(n-2) end print(fib(10))",
        ] {
            let block = parser::parse(src).unwrap();
            let plain = lower::lower(&block).unwrap();
            let mut flat = lower::lower(&block).unwrap();
            flatten(&mut flat, 999);
            assert_eq!(
                vm_ref::run(&plain).unwrap(),
                vm_ref::run(&flat).unwrap(),
                "flatten changed behavior for: {src}"
            );
            for seed in [1,42,9023744658744808297] {
                let mut heavy=plain.clone();flatten_cff(&mut heavy,seed,true);
                assert!(heavy.indirect_branches&&heavy.heavy_cff);
                assert_eq!(vm_ref::run(&plain).unwrap(),vm_ref::run(&heavy).unwrap(),"heavy CFF changed behavior: seed {seed}: {src}");
            }
            for seed in 2..=40 {
                let mut shuffled=plain.clone();
                insert_junk(&mut shuffled,seed);
                assert_eq!(vm_ref::run(&shuffled).unwrap(),vm_ref::run(&plain).unwrap(),"block shuffle changed behavior: seed {seed}: {src}");
            }
        }
    }

    #[test]
    fn fusion_preserves_branch_values_and_metamethod_order() {
        for source in [
            "local s='[C]';print(s~='[C]' and s~='C');print((s~='[C]' and s~='C') or false)",
            "local a,b=2,3;print((a<b and false) or (a>b and 'bad'));if a<b then print('yes') end",
            "local function f(...) return ... end;local a,b,c=nil,3,4;print(f(),f(a),f(a,b),f(a,b,c));local function recurse(n) if n<1 then return 1 end;return n*recurse(n-1) end;print(recurse(6))",
            "local t={11,22};local function read() return t[1],t[2] end;print(read());t={33,44};print(read())",
        ] {
            let original=lower::lower(&parser::parse(source).unwrap()).unwrap();
            let expected=vm_ref::run(&original).unwrap();
            let mut fused=original.clone();
            fuse_custom_ops(&mut fused);
            assert_eq!(vm_ref::run(&fused).unwrap(),expected,"fusion changed {source}");
            crate::lifetime::release_dead_scalars(&mut fused);
            assert_eq!(vm_ref::run(&fused).unwrap(),expected,"lifetime changed {source}");
        }
    }

    #[test]
    fn injects_a_branch() {
        let mut block = parser::parse("print(1)").unwrap();
        opaque_predicates(&mut block, 1);
        // The main chunk is now a single wrapping `if`.
        assert_eq!(block.len(), 1);
        assert!(matches!(block[0], Stat::If { .. }));
        // Explicit extraction test: remove a recognized generated outer gate.
        // The separately prepended integrity check must remain byte-for-byte
        // identical in the AST, and program output must remain equivalent.
        for seed in 2..=40 {
            let mut block=parser::parse("if 2<3 then print('REAL') else error('business') end").unwrap();
            opaque_predicates(&mut block,seed);
            crate::antitamper::prepend_runtime(&mut block,"if type(print)~='function' then error('tampered') end").unwrap();
            let original_check=block[0].clone();
            let Stat::If{mut arms,..}=block.remove(1) else {panic!("missing generated outer gate")};
            let (guard,body)=arms.remove(0);
            let probe=vec![Stat::If {arms:vec![(guard,parser::parse("print('GUARD_TRUE')").unwrap())],else_body:None}];
            assert_eq!(vm_ref::run(&lower::lower(&probe).unwrap()).unwrap(),vec!["GUARD_TRUE"]);
            block.extend(body);
            assert_eq!(block[0],original_check,"guard extraction altered the integrity preamble");
            let proto=lower::lower(&block).unwrap();
            assert_eq!(vm_ref::run(&proto).unwrap(),vec!["REAL"]);
        }
    }

    #[test]
    fn compiler_bytecode_obfuscation_passes_are_behavior_neutral() {
        for src in [
            "local a,b,c=17,25,42;local function f(x,y) local z=x+y+100;return z,z-17 end;local p,q=f(a,b);print(p,q,c)",
            "local saved={};for i=1,5 do local tag='v'..(i*10);saved[i]=function() return tag end end;for i=1,5 do print(saved[i]()) end",
            "local function varf(...) local t={...};return #t,t[1],t[#t] end;print(varf(10,20,30,40))",
            "local nan=0/0;print(nan<1,nan<=1,not (nan<1),nan==nan,nan~=nan)",
            "local t={a=10,b=20};function t:add(v) return self.a+self.b+v end;print(t:add(5))",
            "local function rec(n) if n<=1 then return 1 end;return n*rec(n-1) end;print(rec(7))",
        ] {
            let block = parser::parse(src).unwrap();
            let plain = lower::lower(&block).unwrap();
            let expected = vm_ref::run(&plain).unwrap();
            for seed in [1u64, 7, 42, 987127365] {
                let mut obf = plain.clone();
                encrypt_booleans(&mut obf);
                for _ in 0..3 { fuse_custom_ops(&mut obf); }
                split_cold_int_consts(&mut obf, seed);
                shuffle_registers(&mut obf, seed);
                crate::lifetime::release_dead_scalars(&mut obf);
                insert_junk(&mut obf, seed);
                invert_ir_branches(&mut obf, seed);
                shuffle_consts(&mut obf, seed);
                assert_eq!(
                    vm_ref::run(&obf).unwrap(),
                    expected,
                    "compiler bytecode obf mismatch (seed {seed}): {src}"
                );
            }
        }
    }
}
