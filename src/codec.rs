//! Version 7 polymorphic custom bytecode codec.
//!
//! Features:
//! - Polymorphic multi-ID opcode splitting: 16 hot/common IR opcodes each map to 2
//!   distinct wire opcodes with independent handler shapes and operand permutations.
//! - Full 0..=255 wire opcode space + non-contiguous 16-bit dispatch keys.
//! - Per-opcode S_4 (24-way) operand permutation composed with per-prototype S_4
//!   operand permutation.
//! - Per-prototype wire layout and capsule wrapping key stored encrypted INSIDE the
//!   VM3 payload (never plaintext in BOOT).
//! - Use-site 16-byte constant key capsules encrypted with 27-round SPECK64/128-CTR
//!   under combine(proto_wrap_key, VmK12) for EVERY number, boolean, and string!
use crate::{
    crypto::BuildKeys,
    emit::{self, op, Rng},
    ir::{Const, Insn, Proto},
};
use std::collections::{HashMap,HashSet};

/// IR opcodes that receive two polymorphic wire opcode IDs and two distinct handlers.
/// Unreachable wire IDs are pruned per program before emitting the VM dispatch tree.
pub const SPLIT_OPS: &[usize] = &[
    op::MOVE,
    op::LOADK,
    op::GETGLOBAL,
    op::GETUPVAL,
    op::ADD,
    op::SUB,
    op::MUL,
    op::ADDK,
    op::SUBK,
    op::MULK,
    op::GETINDEX,
    op::GETINDEXK,
    op::SETINDEX,
    op::GETFIELD,
    op::SETFIELD,
    op::JMP,
    op::TESTJMP,
    op::CMPJMP,
    op::FORLOOP,
    op::CALL,
    op::CALL1,
    op::RETURN,
];

/// Compute the exact 4-element permutation of [1, 2, 3, 4] matching ContextReader.luau.
pub fn perm4_from_index(index: u8) -> [usize; 4] {
    let mut pm = [1usize, 2, 3, 4];
    let mut rm = (index % 24) as usize;
    for k in (2..=4).rev() {
        let sw = rm % k;
        rm /= k;
        pm.swap(k - 1, sw);
    }
    pm
}

/// Inverse of perm4_from_index: maps 0-based logical slot (0..4) -> 0-based wire order index (0..4)
/// such that when ContextReader stores wire_val[wire_i] into CodeQ[pm[wire_i]],
/// CodeQ[1..=4] holds the exact wire-opcode-permuted operands.
fn inv_perm4(pm: [usize; 4]) -> [usize; 4] {
    let mut inv = [0usize; 4];
    for (wire_i, &col_1based) in pm.iter().enumerate() {
        inv[col_1based - 1] = wire_i;
    }
    inv
}

/// Per-build polymorphic SMC block keystream parameters: Marsaglia full-period
/// xorshift32 triple, non-linear odd additive step (breaks GF(2) linearity), and
/// randomized column rotations.
#[derive(Clone, Copy, Debug)]
pub struct SmcParams {
    pub s1: u32,
    pub s2: u32,
    pub s3: u32,
    pub add: u32,
    pub rot_c: u32,
    pub rot_d: u32,
}

impl SmcParams {
    const TRIPLES: [(u32, u32, u32); 8] = [
        (13, 17, 5),
        (13, 7, 17),
        (5, 17, 13),
        (7, 9, 8),
        (5, 13, 6),
        (9, 7, 18),
        (15, 17, 13),
        (11, 7, 15),
    ];

    pub fn derive(seed: u64) -> Self {
        let mut rng = Rng::new(seed ^ 0x6f2a_81c3_4d0e_97b5);
        let (s1, s2, s3) = Self::TRIPLES[(rng.next() as usize) % Self::TRIPLES.len()];
        let add = ((rng.next() as u32) | 1).wrapping_mul(0x9e37_79b1) | 1;
        let rot_c = ((rng.next() % 25) as u32) + 3; // 3..=27
        let rot_d = ((rng.next() % 25) as u32) + 3; // 3..=27
        Self { s1, s2, s3, add, rot_c, rot_d }
    }

    #[inline]
    pub fn step(self, mut s: u32) -> u32 {
        s ^= s << self.s1;
        s ^= s >> self.s2;
        s ^= s << self.s3;
        s
    }
}

/// Exact logical operand arity for every IR opcode (0..=4).
pub(crate) fn op_arity(ir_op: usize) -> usize {
    match ir_op {
        op::CRASH | op::NOP => 0,
        op::CALL0 | op::CALL1 | op::CALL2 | op::CALL3 | op::CALL4 | op::CALL5 | op::CALL6
        | op::LOADNIL | op::NEWTABLE | op::CLOSEUP | op::CLEARONE => 1,
        op::MOVE
        | op::JMP
        | op::LOADBOOL
        | op::LOADK
        | op::DEBUGINFO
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
        | op::TFORCALL
        | op::CLEARSCALARS
        | op::LOADFLOW => 2,
        op::SETLIST
        | op::TESTJMP
        | op::UNLOCK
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
    }
}

/// Whether logical operand `slot` of `ir_op` can carry the 32-bit `MULTI` sentinel (`0xFFFF_FFFF`).
/// `MULTI`-capable slots use XOR wire masking; all other slots use additive wire biasing.
pub fn is_multi_slot(ir_op: usize, slot: usize) -> bool {
    matches!(
        (ir_op, slot),
        (op::CALL, 1) | (op::CALL, 2) | (op::RETURN, 1) | (op::VARARG, 1) | (op::SETLIST, 2)
    )
}

/// Per-build polymorphic ISA mapping between IR opcodes, wire opcode bytes,
/// sparse 22-bit dispatch keys, per-wire-opcode S_4 operand permutations,
/// and per-wire-opcode operand biases/masks.
pub struct IsaTable {
    /// For each IR op (0..op::COUNT), its 1 or 2 wire opcode bytes.
    pub ir_wires: Vec<Vec<u8>>,
    /// Active wire opcodes: (wire_byte, ir_op, variant_0_or_1, wire_perm).
    /// `wire_perm[logical_slot]` gives the 0-based column index (0..=3)
    /// where logical operand `logical_slot` is stored for this wire opcode.
    pub active: Vec<(u8, usize, u8, [usize; 4])>,
    /// Unused wire bytes reserved for decoy handlers.
    pub decoy_wires: Vec<u8>,
    /// Per-wire-byte logical operand bias/mask `[0..4]` (0 for `UNLOCK`).
    pub wire_biases: [[u32; 4]; 256],
    /// Per-build bijective 22-bit dispatch ID transform:
    /// `ph(wire) = ((wire * ph_mult + ph_bias) % 4194304) ^ ph_xor`
    pub ph_mult: u32,
    pub ph_bias: u32,
    pub ph_xor: u32,
}

impl IsaTable {
    pub fn build(seed: u64, decoy_count: usize) -> Self {
        Self::build_configured(seed, decoy_count, None, true, 0)
    }

    pub fn build_world(
        seed: u64,
        decoy_count: usize,
        unlock_seed_col: Option<usize>,
        variant_id: u8,
    ) -> Self {
        Self::build_configured(seed, decoy_count, unlock_seed_col, false, variant_id)
    }

    fn build_configured(
        seed: u64,
        decoy_count: usize,
        unlock_seed_col: Option<usize>,
        enable_split: bool,
        fixed_variant: u8,
    ) -> Self {
        let mut rng = Rng::new(seed ^ 0x51d2_a9f3_6c84_01bd);
        let mut pool: Vec<u8> = (0u8..=255).collect();
        rng.shuffle(&mut pool);
        let mut cursor = 0usize;
        let mut ir_wires = vec![Vec::new(); op::COUNT];
        let mut active = Vec::with_capacity(op::COUNT + if enable_split { SPLIT_OPS.len() } else { 0 });
        let mut wire_biases = [[0u32; 4]; 256];
        for ir_op in 0..op::COUNT {
            let variants = if enable_split && SPLIT_OPS.contains(&ir_op) { 2u8 } else { 1u8 };
            for v_idx in 0..variants {
                let variant = if enable_split { v_idx } else { fixed_variant };
                let wire = pool[cursor];
                cursor += 1;
                let mut perm = [0usize, 1, 2, 3];
                // Full 24-way S_4 operand column permutation for every wire opcode.
                rng.shuffle(&mut perm);
                if ir_op == op::UNLOCK {
                    if let Some(pin_col) = unlock_seed_col {
                        if let Some(pos) = perm.iter().position(|&c| c == pin_col) {
                            perm.swap(2, pos);
                        }
                    }
                } else {
                    let arity = op_arity(ir_op);
                    for slot in 0..arity {
                        // Compact 7-bit non-zero per-wire biases keep small operands in
                        // 1-2 byte varints (saving ~800 KB on large scripts like infy.luau)
                        // while still hiding every active operand column with 112^arity variants.
                        wire_biases[wire as usize][slot] = ((rng.next() % 112) as u32) + 9;
                    }
                }
                ir_wires[ir_op].push(wire);
                active.push((wire, ir_op, variant, perm));
            }
        }
        let decoy_wires = pool[cursor..].iter().take(decoy_count).copied().collect();
        let ph_mult = ((rng.next() % 3999) as u32) * 2 + 2001; // odd in 2001..=9997
        let ph_bias = ((rng.next() % 900_000) as u32) + 17;
        let ph_xor = ((rng.next() % 3_500_000) as u32) + 4097;
        Self { ir_wires, active, decoy_wires, wire_biases, ph_mult, ph_bias, ph_xor }
    }

    pub fn ph_of(&self, wire: u8) -> i64 {
        let lin = (u32::from(wire) * self.ph_mult + self.ph_bias) % 4_194_304;
        i64::from(lin ^ self.ph_xor)
    }

    pub fn wire_bias(&self, wire: u8) -> [u32; 4] {
        self.wire_biases[wire as usize]
    }

    pub fn pick_wire(&self, ir_op: usize, seed: u64, pi: u32, pc: usize) -> (u8, [usize; 4]) {
        let choices = &self.ir_wires[ir_op];
        let wire = if choices.len() == 1 {
            choices[0]
        } else {
            let h = seed
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                ^ (u64::from(pi).wrapping_mul(0xbf58_476d_1ce4_e5b9))
                ^ ((pc as u64).wrapping_mul(0x94d0_49bb_1331_11eb));
            choices[(h as usize) % choices.len()]
        };
        let perm = self
            .active
            .iter()
            .find(|(w, _, _, _)| *w == wire)
            .map(|(_, _, _, p)| *p)
            .unwrap();
        (wire, perm)
    }

    pub fn wire_perm(&self, wire: u8) -> [usize; 4] {
        self.active
            .iter()
            .find(|(w, _, _, _)| *w == wire)
            .map(|(_, _, _, p)| *p)
            .unwrap()
    }

    pub fn unlock_wire(&self) -> u8 {
        self.ir_wires[op::UNLOCK][0]
    }

    pub fn nop_wire(&self) -> u8 {
        self.ir_wires[op::NOP][0]
    }
}

/// Exact selected wire IDs at final physical PCs, including UNLOCK rows.
pub fn used_wires(flat:&[emit::FlatProto],isa:&IsaTable,seed:u64)->HashSet<u8> {
    wire_weights(flat, isa, seed).into_keys().collect()
}

/// Static dispatch weights per active wire opcode using loop-nest and call-graph
/// depth estimation so hot inner-loop instructions sit shallowest in the tree.
pub fn wire_weights(flat: &[emit::FlatProto], isa: &IsaTable, seed: u64) -> HashMap<u8, u64> {
    wire_weights_world(flat, isa, &crate::synth::SynthTable::empty(), None, 0, seed)
}

/// Per-world dispatch weights accounting for CFG world assignment and
/// synthesized superinstruction trace fusion (absorbed tail slots are never dispatched).
pub fn wire_weights_world(
    flat: &[emit::FlatProto],
    isa: &IsaTable,
    synth: &crate::synth::SynthTable,
    world_plans: Option<&[FlowPlan]>,
    world: usize,
    seed: u64,
) -> HashMap<u8, u64> {
    let mut globals = HashMap::new();
    for fp in flat {
        for c in &fp.proto.consts {
            if let Const::Str(s) = c {
                globals.insert(String::from_utf8_lossy(s).into_owned(), 1);
            }
        }
    }
    // 1. Compute per-instruction loop depth via backward edges in each prototype.
    let mut loop_depths: Vec<Vec<u32>> = Vec::with_capacity(flat.len());
    for fp in flat {
        let n = fp.proto.code.len();
        let mut depths = vec![0u32; n];
        for (pc, insn) in fp.proto.code.iter().enumerate() {
            let target = match insn {
                Insn::Jmp { target }
                | Insn::TestJmp { target, .. }
                | Insn::CmpJmp { target, .. }
                | Insn::CmpJmpK { target, .. }
                | Insn::ForLoop { target, .. }
                | Insn::TForLoop { target, .. } => Some(*target as usize),
                _ => None,
            };
            if let Some(t) = target {
                if t <= pc && pc < n {
                    for d in &mut depths[t..=pc] {
                        *d = (*d).saturating_add(1);
                    }
                }
            }
        }
        loop_depths.push(depths);
    }

    // 2. Track which local register / upvalue holds which prototype closure, then
    //    propagate caller loop depth to callees across the static call graph.
    let mut reg_proto: Vec<HashMap<u16, usize>> = vec![HashMap::new(); flat.len()];
    for (pi, fp) in flat.iter().enumerate() {
        for insn in &fp.proto.code {
            if let Insn::Closure { dst, idx } = insn {
                if let Some(&child_pi) = fp.children.get(*idx as usize) {
                    reg_proto[pi].insert(*dst, child_pi);
                }
            }
        }
    }
    let mut parent_of = vec![None; flat.len()];
    for (pi, fp) in flat.iter().enumerate() {
        for &c in &fp.children {
            parent_of[c] = Some(pi);
        }
    }
    let mut upval_proto: Vec<HashMap<u16, usize>> = vec![HashMap::new(); flat.len()];
    for _ in 0..4 {
        for (pi, fp) in flat.iter().enumerate() {
            let Some(parent) = parent_of[pi] else { continue };
            for (ui, uv) in fp.proto.upvals.iter().enumerate() {
                let resolved = match uv {
                    crate::ir::Upval::ParentLocal(r) => reg_proto[parent].get(r).copied(),
                    crate::ir::Upval::ParentUpval(pu) => upval_proto[parent].get(pu).copied(),
                };
                if let Some(target_pi) = resolved {
                    upval_proto[pi].insert(ui as u16, target_pi);
                }
            }
        }
    }
    let mut call_edges: Vec<(usize, usize, u32)> = Vec::new();
    for (pi, fp) in flat.iter().enumerate() {
        let mut live_fn: HashMap<u16, usize> = HashMap::new();
        for (pc, insn) in fp.proto.code.iter().enumerate() {
            match insn {
                Insn::Closure { dst, idx } => {
                    if let Some(&c) = fp.children.get(*idx as usize) {
                        live_fn.insert(*dst, c);
                    }
                }
                Insn::GetUpval { dst, up } => {
                    if let Some(&c) = upval_proto[pi].get(up) {
                        live_fn.insert(*dst, c);
                    } else {
                        live_fn.remove(dst);
                    }
                }
                Insn::Move { dst, src } => {
                    if let Some(&c) = live_fn.get(src) {
                        live_fn.insert(*dst, c);
                    } else {
                        live_fn.remove(dst);
                    }
                }
                Insn::Move2 { dst1, src1, dst2, src2 } => {
                    if let Some(&c) = live_fn.get(src1) {
                        live_fn.insert(*dst1, c);
                    } else {
                        live_fn.remove(dst1);
                    }
                    if let Some(&c) = live_fn.get(src2) {
                        live_fn.insert(*dst2, c);
                    } else {
                        live_fn.remove(dst2);
                    }
                }
                Insn::Call { func, .. }
                | Insn::Call0 { func }
                | Insn::Call1 { func }
                | Insn::Call2 { func }
                | Insn::Call3 { func }
                | Insn::Call4 { func }
                | Insn::Call5 { func }
                | Insn::Call6 { func } => {
                    if let Some(&callee) = live_fn.get(func) {
                        call_edges.push((pi, callee, loop_depths[pi][pc]));
                    }
                    live_fn.remove(func);
                }
                _ => {}
            }
        }
    }
    let mut base_depth = vec![0u32; flat.len()];
    for _ in 0..6 {
        let mut changed = false;
        for &(caller, callee, edge_depth) in &call_edges {
            let cand = (base_depth[caller] + edge_depth).min(5);
            if cand > base_depth[callee] {
                base_depth[callee] = cand;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let identity = (0..op::COUNT as i64).collect::<Vec<_>>();
    let mut weights: HashMap<u8, u64> = HashMap::new();
    for (pi, fp) in flat.iter().enumerate() {
        let n = fp.proto.code.len();
        let mut reachable = vec![false; n];
        if n > 0 {
            let mut stack = vec![0usize];
            reachable[0] = true;
            while let Some(pc) = stack.pop() {
                let mut push = |to: usize| {
                    if to < n && !reachable[to] {
                        reachable[to] = true;
                        stack.push(to);
                    }
                };
                match &fp.proto.code[pc] {
                    Insn::Return { .. } | Insn::Crash => {}
                    Insn::Jmp { target } | Insn::ForPrep { target, .. } => push(*target as usize),
                    Insn::TestJmp { target, .. }
                    | Insn::CmpJmp { target, .. }
                    | Insn::CmpJmpK { target, .. }
                    | Insn::ForLoop { target, .. }
                    | Insn::TForLoop { target, .. } => {
                        push(pc + 1);
                        push(*target as usize);
                    }
                    _ => push(pc + 1),
                }
            }
        }
        let bdepth = base_depth[pi];
        let blocks = basic_blocks(fp.proto);
        let mut phys_pc = 0usize;
        for (bi, &(start, end)) in blocks.iter().enumerate() {
            let in_world = match world_plans {
                Some(plans) => ((plans[pi].block_keys[bi] & 1) as usize) == world,
                None => true,
            };
            if in_world {
                *weights.entry(isa.unlock_wire()).or_default() += 1;
                let matches = synth.match_block(fp.proto, start, end, &globals);
                for (off, i) in (start..end).enumerate() {
                    let pc = phys_pc + 1 + off;
                    let w = if !reachable[i] {
                        1u64
                    } else {
                        let depth = (bdepth + loop_depths[pi][i]).min(5);
                        1u64 << (depth * 3)
                    };
                    match matches[off] {
                        crate::synth::SlotMatch::Normal => {
                            let id = emit::serialize(
                                &fp.proto.code[i],
                                &identity,
                                &fp.proto.consts,
                                &globals,
                            )[0] as usize;
                            let mult = if id == op::JMP { 1u64 } else { w };
                            let wire = isa.pick_wire(id, seed, pi as u32, pc).0;
                            *weights.entry(wire).or_default() += mult;
                        }
                        crate::synth::SlotMatch::Head(si) => {
                            let sop = &synth.ops[si];
                            let mult = w.saturating_mul(sop.steps.len() as u64);
                            *weights.entry(sop.wire).or_default() += mult;
                        }
                        crate::synth::SlotMatch::Tail(_, _) => {}
                    }
                }
            }
            phys_pc += 1 + (end - start);
        }
    }
    weights
}

/// Which constant slot (if any) an instruction reads.
pub fn slot(insn: &Insn) -> Option<u32> {
    match insn {
        Insn::LoadK { k, .. }
        | Insn::BinopK { k, .. }
        | Insn::BinopKL { k, .. }
        | Insn::GetIndexK { k, .. }
        | Insn::GetUpvalIndexK { k, .. }
        | Insn::CmpJmpK { k, .. }
        | Insn::BinopUpvalK { k, .. } => Some(*k),
        Insn::DebugInfo { name, .. } | Insn::GetField { name, .. } | Insn::SetField { name, .. } | Insn::SelfOp { name, .. } => {
            Some(*name)
        }
        Insn::GetGlobalField { field, .. }
        | Insn::SelfCall0 { field, .. }
        | Insn::SelfCall1R { field, .. }
        | Insn::AddField { field, .. } => Some(*field),
        _ => None,
    }
}

/// Ordinary strings with potential reuse inside ONE invocation. Call-graph
/// weights deliberately do not participate: a single-use callee stays uncached
/// even when its caller invokes it from a loop. Protected constants are excluded.
pub fn lazy_string_slots(proto: &Proto) -> Vec<u32> {
    if proto.hardened_layer { return Vec::new(); }
    let n=proto.code.len();
    let mut loop_delta=vec![0i32;n+1];
    for (pc,insn) in proto.code.iter().enumerate() {
        let target=match insn {
            Insn::Jmp{target}|Insn::TestJmp{target,..}|Insn::CmpJmp{target,..}
            |Insn::CmpJmpK{target,..}|Insn::ForLoop{target,..}|Insn::TForLoop{target,..}=>Some(*target as usize),
            _=>None,
        };
        if let Some(t)=target { if t<=pc {loop_delta[t]+=1;loop_delta[pc+1]-=1;} }
    }
    let mut uses=vec![0u8;proto.consts.len()];
    let mut depth=0;
    for (pc,insn) in proto.code.iter().enumerate() {
        depth+=loop_delta[pc];
        if let Some(k)=slot(insn) {
            if matches!(proto.consts.get(k as usize),Some(Const::Str(_))) {
                let count=&mut uses[k as usize];
                *count=if depth>0 {2} else {count.saturating_add(1).min(2)};
            }
        }
    }
    uses.into_iter().enumerate().filter_map(|(k,count)|(count>=2).then_some(k as u32)).collect()
}

#[derive(Default, Debug)]
pub struct StringRetirement {
    pub last_read: bool,
    /// Physical destination PC -> constant pool slots (one based).
    pub exits: std::collections::BTreeMap<usize, Vec<u32>>,
}

/// Reverse reachability answers whether a constant can be read again on each
/// actual CFG edge. No register/application values are changed by this plan.
/// Resource exhaustion disables plaintext caching rather than retaining dead data.
pub fn string_retirement(proto: &Proto, slots: &[u32]) -> Option<std::collections::BTreeMap<usize,StringRetirement>> {
    let n=proto.code.len();
    let mut next=vec![Vec::new();n];
    let mut previous=vec![Vec::new();n];
    for (pc,insn) in proto.code.iter().enumerate() {
        match insn {
            Insn::Return{..}|Insn::Crash=>{},
            Insn::Jmp{target}|Insn::ForPrep{target,..}=>next[pc].push(*target as usize),
            Insn::TestJmp{target,..}|Insn::CmpJmp{target,..}|Insn::CmpJmpK{target,..}
            |Insn::ForLoop{target,..}|Insn::TForLoop{target,..}=>next[pc].extend([pc+1,*target as usize]),
            _=>next[pc].push(pc+1),
        }
        next[pc].retain(|&to|to<n);next[pc].sort_unstable();next[pc].dedup();
        for &to in &next[pc] {previous[to].push(pc);}
    }
    let mut physical=vec![0;n];let mut entry=vec![0;n];let mut cursor=1;
    for (start,end) in basic_blocks(proto) {
        let header=cursor;cursor+=1;
        for pc in start..end {physical[pc]=cursor;entry[pc]=if pc==start {header}else{cursor};cursor+=1;}
    }
    let mut uses=vec![Vec::new();proto.consts.len()];
    for (pc,insn) in proto.code.iter().enumerate() {if let Some(k)=slot(insn) {uses[k as usize].push(pc);}}
    let mut result=std::collections::BTreeMap::<usize,StringRetirement>::new();
    let mut work=0usize;let mut events=0usize;
    for &k in slots {
        let mut live=vec![false;n];let mut pending=uses[k as usize].clone();let mut visited=Vec::new();
        while let Some(pc)=pending.pop() {
            if live[pc] {continue;}
            work+=1+previous[pc].len();if work>8_000_000 {return None;}
            live[pc]=true;visited.push(pc);pending.extend(previous[pc].iter().copied());
        }
        for pc in visited {
            if next[pc].is_empty() {continue;}
            if slot(&proto.code[pc])==Some(k) && next[pc].iter().all(|&to|!live[to]) {
                result.entry(physical[pc]).or_default().last_read=true;events+=1;
            } else {
                for &to in &next[pc] {if !live[to] {
                    result.entry(physical[pc]).or_default().exits.entry(entry[to]).or_default().push(k+1);
                    events+=1;
                }}
            }
            if events>8192 {return None;}
        }
    }
    Some(result)
}

#[cfg(test)]
mod lazy_string_plan_tests {
    use super::*;
    #[test]
    fn only_local_reuse_enables_an_ordinary_string() {
        let mut p=Proto::new();p.consts=vec![Const::Str(b"cc".to_vec()),Const::EncStr(b"protected".to_vec())];
        p.code=vec![Insn::LoadK{dst:0,k:0},Insn::Return{start:0,count:1}];
        assert!(lazy_string_slots(&p).is_empty());
        p.code.insert(1,Insn::LoadK{dst:1,k:0});
        assert_eq!(lazy_string_slots(&p),vec![0]);
        p.code=vec![Insn::LoadK{dst:0,k:0},Insn::ForLoop{base:1,target:0},Insn::LoadK{dst:0,k:1},Insn::Jmp{target:2}];
        assert_eq!(lazy_string_slots(&p),vec![0]);
        p.hardened_layer=true;assert!(lazy_string_slots(&p).is_empty());
    }
    #[test]
    fn retires_at_last_read_and_on_only_the_exiting_loop_edge() {
        let mut p=Proto::new();p.consts=vec![Const::Str(b"cc".to_vec())];
        p.code=vec![Insn::LoadK{dst:0,k:0},Insn::LoadK{dst:1,k:0},Insn::Return{start:0,count:0}];
        let plan=string_retirement(&p,&[0]).unwrap();
        assert!(!plan.contains_key(&2));assert!(plan[&3].last_read);
        p.code=vec![Insn::LoadK{dst:0,k:0},Insn::ForLoop{base:1,target:0},Insn::Return{start:0,count:0}];
        let plan=string_retirement(&p,&[0]).unwrap();
        assert!(!plan.contains_key(&2));assert_eq!(plan[&3].exits[&4],vec![1]);
        assert!(!plan[&3].exits.contains_key(&1));
    }
}

/// Format 7: booleans, numbers, AND strings are ALL encrypted with individual 128-bit keys!
pub fn encrypted_const(c: &Const) -> bool {
    matches!(
        c,
        Const::Bool(_) | Const::Num(_) | Const::EncNum(_) | Const::Str(_) | Const::EncStr(_)
    )
}

#[allow(dead_code)]
pub fn scalar(c: &Const) -> bool {
    encrypted_const(c)
}

fn varint(out: &mut Vec<u8>, mut value: u32) {
    loop {
        let byte = (value & 127) as u8;
        value >>= 7;
        out.push(byte | if value > 0 { 128 } else { 0 });
        if value == 0 {
            break;
        }
    }
}

/// Per-prototype Format 7 wire metadata (serialized encrypted inside VM3's K3 payload!).
pub struct ProtoCodecHeader {
    pub start_state: u32,
    pub op_inv: u8,
    pub op_salt: u8,
    pub proto_perm: u8,
    pub op_pc_stride: u8,
    pub pc_xor_key: u16,
    pub wrap_key_raw: [u8; 16],
}

impl ProtoCodecHeader {
    pub fn derive(keys: &BuildKeys, pi: u32) -> Self {
        let key = keys.code_domain(pi, b"wire-layout-v7");
        let mult = u32::from(key[0]) | 1;
        let op_inv = (1..256).step_by(2).find(|i| (i * mult) % 256 == 1).unwrap() as u8;
        let start_state = u32::from_le_bytes(key[4..8].try_into().unwrap()) | 1;
        let op_salt = key[1];
        let proto_perm = key[2] % 24;
        let op_pc_stride = key[3] | 1; // odd stride so PC-coupled OPC mask never collapses
        let pc_xor_key = u16::from_le_bytes([key[8], key[9]]) | 1;
        let wrap_key_raw = keys.proto_capsule_wrap_raw(pi);
        Self {
            start_state,
            op_inv,
            op_salt,
            proto_perm,
            op_pc_stride,
            pc_xor_key,
            wrap_key_raw,
        }
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.start_state.to_le_bytes());
        out.push(self.op_inv);
        out.push(self.op_salt);
        out.push(self.proto_perm);
        out.push(self.op_pc_stride);
        out.extend_from_slice(&self.pc_xor_key.to_le_bytes());
        out.extend_from_slice(&self.wrap_key_raw);
    }
}

/// Encrypt a 16-byte constant key capsule under `proto_capsule_key(pi)` using 128-bit ARX mixing.
pub(crate) fn encrypt_capsule(const_key: &[u8; 16], wrap_key: &[u32; 4], pc: u32) -> [u8; 16] {
    let k = BuildKeys::bytes_to_words(const_key);
    let u = crate::numeric::capsule_keystream(pc, wrap_key);
    let mut out = [0u8; 16];
    for i in 0..4 {
        out[i * 4..i * 4 + 4].copy_from_slice(&(k[i] ^ u[i]).to_le_bytes());
    }
    out
}

/// Shift all register operands of a serialized instruction row by `+reg_bias`
/// so VM3 stores every register in Luau's contiguous 1-based array part (`O[r + bias]`).
fn shift_row_regs(row: &mut [i64], ir_op: usize, bias: i64) {
    let shift = |row: &mut [i64], idxs: &[usize]| {
        for &idx in idxs {
            if idx < row.len() {
                row[idx] += bias;
            }
        }
    };
    match ir_op {
        op::MOVE | op::NEG | op::NOT | op::LEN | op::GETFIELD | op::SELF
        | op::ADDK | op::SUBK | op::MULK | op::DIVK | op::SUBKL | op::MULKL | op::DIVKL
        | op::GETINDEXK | op::SETLIST | op::CMPJMP
        | op::ADDUPK | op::SUBUPK | op::MULUPK | op::DIVUPK | op::MULUPKL
        | op::SELFCALL0 => shift(row, &[1, 2]),
        op::SELFCALL1R => shift(row, &[1, 2, 4]),
        op::ADDFIELD => shift(row, &[1, 2, 3]),
        op::LOADNIL | op::NEWTABLE | op::CALL0 | op::CALL1 | op::CALL2 | op::CALL3
        | op::CALL4 | op::CALL5 | op::CALL6
        | op::CLOSEUP | op::LOADBOOL | op::LOADK | op::DEBUGINFO | op::GETGLOBAL | op::GETGLOBALFIELD | op::GETUPVAL
        | op::RETURN | op::VARARG | op::CLOSURE | op::FORPREP | op::FORLOOP
        | op::TFORCALL | op::TFORLOOP | op::CLEARSCALARS | op::TESTJMP | op::CMPJMPK
        | op::CALL | op::RAWFUNC | op::GETUPVALINDEXK | op::CLEARONE | op::LOADFLOW => shift(row, &[1]),
        op::SETGLOBAL | op::SETUPVAL => shift(row, &[2]),
        op::SETFIELD => shift(row, &[1, 3]),
        op::GETINDEX | op::SETINDEX | op::CONCAT | op::ADD..=op::GE => shift(row, &[1, 2, 3]),
        op::MOVE2 | op::FMA | op::FMS | op::FMAR | op::FMSR | op::ADDINDEX | op::MULINDEX => shift(row, &[1, 2, 3, 4]),
        op::JMP | op::CRASH | op::UNLOCK | op::NOP => {}
        _ => unreachable!("unhandled opcode in shift_row_regs: {ir_op}"),
    }
}

/// Remap jump target operand in a serialized row (`1-based`) through `old2new` (`0-based`).
fn remap_row_target(row: &mut [i64], ir_op: usize, old2new: &[usize]) {
    let tidx = match ir_op {
        op::JMP => Some(1),
        op::FORPREP | op::FORLOOP | op::TFORLOOP => Some(2),
        op::TESTJMP | op::CMPJMP | op::CMPJMPK => Some(3),
        _ => None,
    };
    if let Some(i) = tidx {
        let old0 = (row[i] - 1) as usize;
        row[i] = old2new[old0] as i64 + 1;
    }
}

/// Split at branch targets and after instructions with non-fallthrough edges.
pub fn basic_blocks(p:&Proto)->Vec<(usize,usize)> {
    let n = p.code.len();
    let mut leaders = vec![false; n];
    if n > 0 {
        leaders[0] = true;
    }
    for (pc, insn) in p.code.iter().enumerate() {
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
        let term = matches!(
            insn,
            Insn::Return { .. } | Insn::Jmp { .. } | Insn::ForPrep { .. } | Insn::Crash
        );
        if let Some(t) = target {
            if t < n {
                leaders[t] = true;
            }
        }
        if (target.is_some() || term) && pc + 1 < n {
            leaders[pc + 1] = true;
        }
    }

    let mut blocks: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i < n {
        let end = ((i + 1)..n).find(|&pc| leaders[pc]).unwrap_or(n);
        blocks.push((i, end));
        i = end;
    }
    blocks
}

/// Physical instruction PCs, including generated block-unlock records.
/// `None` identifies an unlock rather than a source instruction.
pub fn physical_instructions(p:&Proto)->Vec<Option<usize>> {
    let mut out=Vec::new();
    for (start,end) in basic_blocks(p) {
        out.push(None);
        out.extend((start..end).map(Some));
    }
    out
}

/// Format 8 adds an UNLOCK header and a second xorshift mask per basic block.
/// The mask diversifies execution state; it is not a cryptographic cipher.
/// Registers retain the caller's chosen bias (the cell-based runtime uses zero).
/// Constant capsules bind to the physical PC after unlock insertion.
pub fn encode_v8(
    p: &Proto,
    isa: &IsaTable,
    globals: &HashMap<String, usize>,
    keys: &BuildKeys,
    pi: u32,
    seed: u64,
    reg_bias: u16,
    expected_salt: u32,
) -> (usize, Vec<u8>) {
    let empty_synth = crate::synth::SynthTable::empty();
    encode_stream(p,&[isa],&[&empty_synth],globals,keys,pi,seed,reg_bias,expected_salt,false,None)
}

pub fn flow_salt(seed: u64) -> u32 {
    (Rng::new(seed ^ 0x6b2f_91d4_c083_7ea5).next() as u32) | 1
}

pub fn proto_entry_key(
    hdr: &ProtoCodecHeader,
    smc_key: u32,
    pi: u32,
    salt: u32,
    dual_world: bool,
) -> u32 {
    // Compact 14-bit VmFlowKey (max 2-byte varint for edge_delta, expanded to 32-bit in UNLOCK).
    let raw = (u32::from(hdr.pc_xor_key) ^ smc_key ^ pi.wrapping_mul(40503) ^ salt) & 0x3FFF;
    if dual_world {
        if raw == 0 { 1 } else { raw }
    } else {
        let even = raw & 0x3FFE;
        if even == 0 { 2 } else { even }
    }
}

/// Static call-graph hotness per prototype (`> 0` means the prototype is called
/// from inside at least one loop, so internal JMP skip-links should stay hot).
pub fn proto_call_depths(flat: &[emit::FlatProto]) -> Vec<u32> {
    let mut loop_depths: Vec<Vec<u32>> = Vec::with_capacity(flat.len());
    for fp in flat {
        let n = fp.proto.code.len();
        let mut depths = vec![0u32; n];
        for (pc, insn) in fp.proto.code.iter().enumerate() {
            let target = match insn {
                Insn::Jmp { target }
                | Insn::TestJmp { target, .. }
                | Insn::CmpJmp { target, .. }
                | Insn::CmpJmpK { target, .. }
                | Insn::ForLoop { target, .. }
                | Insn::TForLoop { target, .. } => Some(*target as usize),
                _ => None,
            };
            if let Some(t) = target {
                if t <= pc && pc < n {
                    for d in &mut depths[t..=pc] {
                        *d = (*d).saturating_add(1);
                    }
                }
            }
        }
        loop_depths.push(depths);
    }
    let mut reg_proto: Vec<HashMap<u16, usize>> = vec![HashMap::new(); flat.len()];
    let mut global_proto: HashMap<String, usize> = HashMap::new();
    for (pi, fp) in flat.iter().enumerate() {
        for insn in &fp.proto.code {
            match insn {
                Insn::Closure { dst, idx } => {
                    if let Some(&child_pi) = fp.children.get(*idx as usize) {
                        reg_proto[pi].insert(*dst, child_pi);
                    }
                }
                Insn::Move { dst, src } => {
                    if let Some(c) = reg_proto[pi].get(src).copied() {
                        reg_proto[pi].insert(*dst, c);
                    }
                }
                Insn::Move2 { dst1, src1, dst2, src2 } => {
                    if let Some(c) = reg_proto[pi].get(src1).copied() {
                        reg_proto[pi].insert(*dst1, c);
                    }
                    if let Some(c) = reg_proto[pi].get(src2).copied() {
                        reg_proto[pi].insert(*dst2, c);
                    }
                }
                Insn::SetGlobal { name, src } => {
                    if let Some(c) = reg_proto[pi].get(src).copied() {
                        if let Some(Const::Str(s)) = fp.proto.consts.get(*name as usize) {
                            global_proto.insert(String::from_utf8_lossy(s).into_owned(), c);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let mut parent_of = vec![None; flat.len()];
    for (pi, fp) in flat.iter().enumerate() {
        for &c in &fp.children {
            parent_of[c] = Some(pi);
        }
    }
    let mut upval_proto: Vec<HashMap<u16, usize>> = vec![HashMap::new(); flat.len()];
    for _ in 0..4 {
        for (pi, fp) in flat.iter().enumerate() {
            let Some(parent) = parent_of[pi] else { continue };
            for (ui, uv) in fp.proto.upvals.iter().enumerate() {
                let resolved = match uv {
                    crate::ir::Upval::ParentLocal(r) => reg_proto[parent].get(r).copied(),
                    crate::ir::Upval::ParentUpval(pu) => upval_proto[parent].get(pu).copied(),
                };
                if let Some(target_pi) = resolved {
                    upval_proto[pi].insert(ui as u16, target_pi);
                }
            }
        }
    }
    let mut call_edges: Vec<(usize, usize, u32)> = Vec::new();
    for (pi, fp) in flat.iter().enumerate() {
        let mut live_fn: HashMap<u16, usize> = HashMap::new();
        for (pc, insn) in fp.proto.code.iter().enumerate() {
            match insn {
                Insn::Closure { dst, idx } => {
                    if let Some(&c) = fp.children.get(*idx as usize) {
                        live_fn.insert(*dst, c);
                    }
                }
                Insn::GetUpval { dst, up } => {
                    if let Some(&c) = upval_proto[pi].get(up) {
                        live_fn.insert(*dst, c);
                    } else {
                        live_fn.remove(dst);
                    }
                }
                Insn::GetGlobal { dst, name } => {
                    if let Some(Const::Str(s)) = fp.proto.consts.get(*name as usize) {
                        if let Some(&c) = global_proto.get(String::from_utf8_lossy(s).as_ref()) {
                            live_fn.insert(*dst, c);
                        } else {
                            live_fn.remove(dst);
                        }
                    }
                }
                Insn::Move { dst, src } => {
                    if let Some(&c) = live_fn.get(src) {
                        live_fn.insert(*dst, c);
                    } else {
                        live_fn.remove(dst);
                    }
                }
                Insn::Move2 { dst1, src1, dst2, src2 } => {
                    let c1 = live_fn.get(src1).copied();
                    let c2 = live_fn.get(src2).copied();
                    if let Some(c) = c1 { live_fn.insert(*dst1, c); } else { live_fn.remove(dst1); }
                    if let Some(c) = c2 { live_fn.insert(*dst2, c); } else { live_fn.remove(dst2); }
                }
                Insn::Call { func, .. }
                | Insn::Call0 { func }
                | Insn::Call1 { func }
                | Insn::Call2 { func }
                | Insn::Call3 { func }
                | Insn::Call4 { func }
                | Insn::Call5 { func }
                | Insn::Call6 { func } => {
                    if let Some(&callee) = live_fn.get(func) {
                        call_edges.push((pi, callee, loop_depths[pi][pc]));
                    }
                    live_fn.remove(func);
                }
                _ => {}
            }
        }
    }
    let mut base_depth = vec![0u32; flat.len()];
    for _ in 0..8 {
        let mut changed = false;
        for &(caller, callee, edge_depth) in &call_edges {
            let cand = (base_depth[caller] + edge_depth).min(5);
            if cand > base_depth[callee] {
                base_depth[callee] = cand;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    base_depth
}

/// CFG-coupled per-basic-block 20-bit state keys (`VmFlowKey`).
/// Fallthrough and 4-operand `CmpJmp`/`CmpJmpK` edges share a component key;
/// `Jmp`, `TestJmp`, `ForPrep`, `ForLoop`, and `TForLoop` carry an explicit
/// `edge_delta` to transition between independent component keys.
pub struct FlowPlan {
    pub block_keys: Vec<u32>,
    pub pc_to_block: Vec<usize>,
}

impl FlowPlan {
    pub fn compute(
        p: &Proto,
        blocks: &[(usize, usize)],
        hdr: &ProtoCodecHeader,
        smc_key: u32,
        pi: u32,
        seed: u64,
        salt: u32,
        dual_world: bool,
        hot_proto: bool,
    ) -> Self {
        let nb = blocks.len();
        let mut pc_to_block = vec![0usize; p.code.len()];
        for (bi, &(start, end)) in blocks.iter().enumerate() {
            for pc in start..end {
                pc_to_block[pc] = bi;
            }
        }
        let mut parent: Vec<usize> = (0..nb).collect();
        fn find(parent: &mut [usize], mut x: usize) -> usize {
            while parent[x] != x {
                parent[x] = parent[parent[x]];
                x = parent[x];
            }
            x
        }
        let union = |parent: &mut [usize], a: usize, b: usize| {
            let ra = find(parent, a);
            let rb = find(parent, b);
            if ra != rb {
                parent[rb] = ra;
            }
        };
        for (bi, &(_start, end)) in blocks.iter().enumerate() {
            if end == 0 {
                continue;
            }
            let last = &p.code[end - 1];
            let term = matches!(
                last,
                Insn::Return { .. } | Insn::Jmp { .. } | Insn::ForPrep { .. } | Insn::Crash
            );
            if !term && bi + 1 < nb {
                union(&mut parent, bi, bi + 1);
            }
            if let Insn::CmpJmp { target, .. } | Insn::CmpJmpK { target, .. } = last {
                let t = *target as usize;
                if t < pc_to_block.len() {
                    union(&mut parent, bi, pc_to_block[t]);
                }
            }
        }
        // Also union blocks belonging to the same CFG strongly-connected component (loop)
        // so intra-loop JMP skip-links stay active at 100% full warm speed while every
        // acyclic branch, loop entry, loop exit, and sentinel block gets an independent key.
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); nb];
        for (bi, &(_start, end)) in blocks.iter().enumerate() {
            if end == 0 {
                continue;
            }
            let last = &p.code[end - 1];
            let term = matches!(
                last,
                Insn::Return { .. } | Insn::Jmp { .. } | Insn::ForPrep { .. } | Insn::Crash
            );
            if !term && bi + 1 < nb {
                adj[bi].push(bi + 1);
            }
            let tgt = match last {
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
                if t < pc_to_block.len() {
                    adj[bi].push(pc_to_block[t]);
                }
            }
        }
        // Iterative Tarjan's SCC over basic blocks (stack-safe for huge protos like infy.luau).
        let mut index_of = vec![usize::MAX; nb];
        let mut lowlink = vec![0usize; nb];
        let mut on_stack = vec![false; nb];
        let mut tarjan_stack: Vec<usize> = Vec::new();
        let mut cur_index = 0usize;
        let mut dfs: Vec<(usize, usize)> = Vec::new();
        for start_v in 0..nb {
            if index_of[start_v] != usize::MAX {
                continue;
            }
            index_of[start_v] = cur_index;
            lowlink[start_v] = cur_index;
            cur_index += 1;
            tarjan_stack.push(start_v);
            on_stack[start_v] = true;
            dfs.push((start_v, 0));
            while let Some((v, ei)) = dfs.pop() {
                if ei < adj[v].len() {
                    dfs.push((v, ei + 1));
                    let w = adj[v][ei];
                    if index_of[w] == usize::MAX {
                        index_of[w] = cur_index;
                        lowlink[w] = cur_index;
                        cur_index += 1;
                        tarjan_stack.push(w);
                        on_stack[w] = true;
                        dfs.push((w, 0));
                    } else if on_stack[w] && index_of[w] < lowlink[v] {
                        lowlink[v] = index_of[w];
                    }
                } else {
                    if let Some(&(p_v, _)) = dfs.last() {
                        if lowlink[v] < lowlink[p_v] {
                            lowlink[p_v] = lowlink[v];
                        }
                    }
                    if lowlink[v] == index_of[v] {
                        let mut members = Vec::new();
                        while let Some(w) = tarjan_stack.pop() {
                            on_stack[w] = false;
                            members.push(w);
                            if w == v {
                                break;
                            }
                        }
                        if members.len() > 1 {
                            let rep = members[0];
                            for &m in &members[1..] {
                                union(&mut parent, rep, m);
                            }
                        }
                    }
                }
            }
        }
        let mut rng = Rng::new(
            seed ^ (u64::from(pi).wrapping_mul(0xbf58_476d_1ce4_e5b9)) ^ 0x3a91_7c4e_d802_5f11,
        );
        let entry_root = if nb > 0 { find(&mut parent, 0) } else { 0 };
        let entry_key = proto_entry_key(hdr, smc_key, pi, salt, dual_world);
        if hot_proto {
            // Hot callees (called inside loops) stay in one fixed world and share
            // their prototype's unique entry_key across all internal blocks so 100%
            // of JMP skip-links remain active with zero world-switch overhead,
            // while still encrypting every block with this prototype's live VmFlowKey.
            return Self { block_keys: vec![entry_key; nb], pc_to_block };
        }
        let mut root_keys: HashMap<usize, u32> = HashMap::new();
        root_keys.insert(entry_root, entry_key);
        let mut block_keys = Vec::with_capacity(nb);
        for bi in 0..nb {
            let r = find(&mut parent, bi);
            let key = *root_keys.entry(r).or_insert_with(|| {
                let raw = (rng.next() as u32) & 0x3FFF;
                if dual_world {
                    if raw == 0 { 1 } else { raw }
                } else {
                    let even = raw & 0x3FFE;
                    if even == 0 { 2 } else { even }
                }
            });
            block_keys.push(key);
        }
        Self { block_keys, pc_to_block }
    }
}

pub fn encode_v10(p:&Proto,isa:&IsaTable,globals:&HashMap<String,usize>,keys:&BuildKeys,pi:u32,seed:u64,reg_bias:u16,expected_salt:u32)->(usize,Vec<u8>) {
    let empty_synth = crate::synth::SynthTable::empty();
    encode_stream(p,&[isa],&[&empty_synth],globals,keys,pi,seed,reg_bias,expected_salt,true,None)
}

pub fn encode_v10_worlds(
    p: &Proto,
    isas: &[&IsaTable],
    synths: &[&crate::synth::SynthTable],
    flow_plan: &FlowPlan,
    globals: &HashMap<String, usize>,
    keys: &BuildKeys,
    pi: u32,
    seed: u64,
    reg_bias: u16,
    expected_salt: u32,
) -> (usize, Vec<u8>) {
    encode_stream(p, isas, synths, globals, keys, pi, seed, reg_bias, expected_salt, true, Some(flow_plan))
}

fn encode_stream(
    p: &Proto,
    isas: &[&IsaTable],
    synths: &[&crate::synth::SynthTable],
    globals: &HashMap<String, usize>,
    keys: &BuildKeys,
    pi: u32,
    seed: u64,
    reg_bias: u16,
    expected_salt: u32,
    compact: bool,
    flow_plan: Option<&FlowPlan>,
) -> (usize, Vec<u8>) {
    let hdr = ProtoCodecHeader::derive(keys, pi);
    let mult = (1..256u32).step_by(2)
        .find(|i| (i * u32::from(hdr.op_inv)) % 256 == 1).unwrap();
    let pm = perm4_from_index(hdr.proto_perm);
    let wrap_key = keys.proto_capsule_key(pi);
    let identity_ops: Vec<i64> = (0..op::COUNT as i64).collect();
    let smc_mask = keys.smc_key() ^ expected_salt;
    let n=p.code.len();
    let blocks=basic_blocks(p);
    let braid=crate::execution::OperandBraid::derive(seed);
    let branch_codec=p.indirect_branches.then(||crate::cff::TargetCodec::derive(keys,pi,seed));

    let mut old2new = vec![0usize; n];
    let mut total = 0usize;
    let mut block_heads = Vec::with_capacity(blocks.len());
    for &(start, end) in &blocks {
        block_heads.push(total);
        // Jumps targeting `start` land on the UNLOCK instruction; body starts at `total + 1`.
        old2new[start] = total;
        for pc in (start + 1)..end {
            old2new[pc] = total + 1 + (pc - start);
        }
        total += 1 + (end - start);
    }

    let mut blk_rng = Rng::new(seed ^ (u64::from(pi).wrapping_mul(0x9e37_79b9_7f4a_7c15)) ^ 0x51a7_3c0e_b4d2_881f);
    let smc = SmcParams::derive(seed);
    let (_, inv_op_sbox) = keys.opcode_sbox();
    let poison_pools: Vec<Vec<u8>> = isas
        .iter()
        .map(|isa| {
            let uw = isa.unlock_wire();
            let v: Vec<u8> = isa
                .active
                .iter()
                .map(|(w, _, _, _)| *w)
                .filter(|&w| w != uw)
                .collect();
            if v.is_empty() { vec![uw] } else { v }
        })
        .collect();
    let mut out = Vec::new();

    for (bi, &(start, end)) in blocks.iter().enumerate() {
        let world = if let Some(plan) = flow_plan {
            ((plan.block_keys[bi] & 1) as usize) % isas.len()
        } else {
            0
        };
        let isa = isas[world];
        let synth = synths[world];
        let poison_pool = &poison_pools[world];
        let unlock_wire = isa.unlock_wire();
        let unlock_perm = isa.wire_perm(unlock_wire);
        let head = block_heads[bi];
        let len = end - start;
        let blk_seed = (blk_rng.next() as u32) | 1;
        let (flow_seed, flow_enc_d) = if let Some(plan) = flow_plan {
            let fk = plan.block_keys[bi];
            let fmix = fk ^ (fk << 14) ^ (fk << 7);
            let fseed = (blk_rng.next() as u32) | 1;
            (Some(fseed), fseed ^ smc_mask ^ fmix)
        } else {
            (None, 0u32)
        };

        // 1. Emit plaintext-in-CFB UNLOCK header (body_start_1based, len, blk_seed ^ smc_mask, flow_enc_d).
        let u_logical = [(head + 2) as u32, len as u32, blk_seed ^ smc_mask, flow_enc_d];
        let mut u_cols = [0u32; 4];
        for j in 0..4 {
            u_cols[unlock_perm[j]] = u_logical[j];
        }
        let u_sub = inv_op_sbox[unlock_wire as usize];
        let mut u_body = vec![((u32::from(u_sub) * mult + u32::from(hdr.op_salt)) % 256) as u8];
        for idx in 0..4 {
            varint(&mut u_body, u_cols[pm[idx] - 1]);
        }
        assert!((5..=37).contains(&u_body.len()));
        out.push(u_body.len() as u8 | if compact {128}else{0});
        out.extend(u_body);

        // 2. Emit SMC-encrypted (and compact CFG-flow-encrypted) instructions for this basic block.
        let slot_matches = synth.match_block(p, start, end, globals);
        let mut st = blk_seed;
        let mut flow_st = flow_seed.unwrap_or(0);
        for (offset, orig_pc) in (start..end).enumerate() {
            let new_pc = head + 1 + offset;
            let insn = &p.code[orig_pc];
            let mut row = emit::serialize(insn, &identity_ops, &p.consts, globals);
            let ir_op = row[0] as usize;
            let edge_delta = if let Some(plan) = flow_plan {
                let target_orig = match insn {
                    Insn::Jmp { target }
                    | Insn::TestJmp { target, .. }
                    | Insn::ForPrep { target, .. }
                    | Insn::ForLoop { target, .. }
                    | Insn::TForLoop { target, .. } => Some(*target as usize),
                    _ => None,
                };
                target_orig.map(|t| plan.block_keys[bi] ^ plan.block_keys[plan.pc_to_block[t]])
            } else {
                None
            };
            remap_row_target(&mut row, ir_op, &old2new);
            shift_row_regs(&mut row, ir_op, i64::from(reg_bias));
            let (wire_op, op_perm, biases) = match slot_matches[offset] {
                crate::synth::SlotMatch::Normal => {
                    let (w, perm) = isa.pick_wire(ir_op, seed, pi, new_pc);
                    (w, perm, isa.wire_bias(w))
                }
                crate::synth::SlotMatch::Head(si) => {
                    let sop = &synth.ops[si];
                    (sop.wire, sop.step_perms[0], sop.step_biases[0])
                }
                crate::synth::SlotMatch::Tail(si, step_j) => {
                    let sop = &synth.ops[si];
                    // Write a random valid active wire opcode as a poisoned decoy byte
                    // while encoding operands with the hidden step_j perm & bias.
                    let poison_wire = poison_pool[(blk_rng.next() as usize) % poison_pool.len()];
                    (poison_wire, sop.step_perms[step_j], sop.step_biases[step_j])
                }
            };
            let sub_wire = inv_op_sbox[wire_op as usize];
            let mut logical = [
                row.get(1).copied().unwrap_or(0) as u32,
                row.get(2).copied().unwrap_or(0) as u32,
                row.get(3).copied().unwrap_or(0) as u32,
                row.get(4).copied().unwrap_or(0) as u32,
            ];
            if let (Some(codec),Some(slot))=(&branch_codec,crate::cff::target_slot(ir_op)) {
                logical[slot]=codec.tag(new_pc as u32+1);
            }
            if let Some(delta) = edge_delta {
                match ir_op {
                    op::JMP => logical[1] = delta,
                    op::TESTJMP => logical[3] = delta,
                    op::FORPREP | op::FORLOOP | op::TFORLOOP => logical[2] = delta,
                    _ => {}
                }
            }
            let mut cols = [0u32; 4];
            for j in 0..4 {
                let v = if is_multi_slot(ir_op, j) {
                    logical[j] ^ biases[j]
                } else {
                    logical[j].wrapping_add(biases[j])
                };
                cols[op_perm[j]] = v;
            }
            if compact && flow_plan.is_some() {
                braid.encode(&mut cols,sub_wire,hdr.pc_xor_key);
            }
            // Encrypt sub_wire + cols[0..4] with per-build polymorphic ARX/xorshift32 keystream
            // (mirrored in ContextReader and VM3 UNLOCK).
            st = smc.step(st);
            let enc_wire = sub_wire ^ ((st & 255) as u8);
            let enc0 = cols[0] ^ st;
            st = smc.step(st.wrapping_add(smc.add));
            let enc1 = cols[1] ^ st;
            let enc2 = cols[2] ^ st.rotate_left(smc.rot_c);
            let enc3 = cols[3] ^ st.rotate_right(smc.rot_d);
            let enc_cols = [enc0, enc1, enc2, enc3];

            let (mut stored_wire, mut stored_cols) = if compact {
                (sub_wire, cols)
            } else {
                (enc_wire, enc_cols)
            };
            if flow_seed.is_some() && compact {
                // Zero-byte-bloat at-rest CFG-key encryption (8-bit wire + 7-bit operand masks).
                flow_st = smc.step(flow_st);
                stored_wire ^= (flow_st & 255) as u8;
                stored_cols[0] ^= (flow_st >> 8) & 127;
                stored_cols[1] ^= (flow_st >> 15) & 127;
                stored_cols[2] ^= (flow_st >> 22) & 127;
                stored_cols[3] ^= flow_st.rotate_right(29) & 127;
            }
            let mut body = vec![((u32::from(stored_wire) * mult + u32::from(hdr.op_salt)) % 256) as u8];
            for idx in 0..4 {
                varint(&mut body, stored_cols[pm[idx] - 1]);
            }
            if let Some(kid) = slot(insn) {
                let c = &p.consts[kid as usize];
                if encrypted_const(c) {
                    let const_key = match c {
                        Const::Bool(_) => keys.boolean_key(pi, kid),
                        Const::Num(_) | Const::EncNum(_) => keys.numeric_key(pi, kid),
                        Const::Str(_) | Const::EncStr(_) => keys.constant_key(pi, kid),
                        Const::Nil => unreachable!(),
                    };
                    if compact {varint(&mut body,kid+1);}else{
                        let capsule = encrypt_capsule(&const_key, &wrap_key, new_pc as u32);
                        body.extend_from_slice(&capsule);
                    }
                }
            }
            assert!((5..=37).contains(&body.len()));
            out.push(body.len() as u8);
            out.extend(body);
        }
    }

    let mut state = hdr.start_state;
    for byte in &mut out {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        let ct = *byte ^ (state as u8);
        *byte = ct;
        state ^= u32::from(ct);
    }
    (total, out)
}

#[allow(dead_code)]
pub fn encode_v7(
    p: &Proto,
    isa: &IsaTable,
    globals: &HashMap<String, usize>,
    keys: &BuildKeys,
    pi: u32,
    seed: u64,
) -> Vec<u8> {
    encode_v8(p, isa, globals, keys, pi, seed, 1, 0).1
}

/// Only ContextReader.luau is emitted in BOOT (NO plaintext CodeMetaFor / CodeKeyFor!).
pub fn reader_helper() -> &'static str {
    include_str!("internal/ContextReader.luau")
}

/// Seeded ContextReader with per-build polymorphic SMC xorshift/ARX/rotation parameters.
pub fn reader_helper_for(seed: u64) -> String {
    let smc = SmcParams::derive(seed);
    let old = concat!(
        "        S=X(S,L(S,13));S=X(S,R(S,17));S=X(S,L(S,5))\n",
        "        CodeQ[0]=X(CodeQ[0],A(S,255));CodeQ[1]=X(CodeQ[1],S)\n",
        "        S=X(S,L(S,13));S=X(S,R(S,17));S=X(S,L(S,5))\n",
        "        CodeQ[2]=X(CodeQ[2],S)\n",
        "        CodeQ[3]=X(CodeQ[3],X(L(S,11),R(S,21)))\n",
        "        CodeQ[4]=X(CodeQ[4],X(R(S,7),L(S,25)))"
    );
    let new = format!(
        "        S=X(S,L(S,{s1}));S=X(S,R(S,{s2}));S=X(S,L(S,{s3}))\n\
        CodeQ[0]=X(CodeQ[0],A(S,255));CodeQ[1]=X(CodeQ[1],S)\n\
        S=(S+{add})%4294967296\n\
        S=X(S,L(S,{s1}));S=X(S,R(S,{s2}));S=X(S,L(S,{s3}))\n\
        CodeQ[2]=X(CodeQ[2],S)\n\
        CodeQ[3]=X(CodeQ[3],X(L(S,{rc}),R(S,{rc_inv})))\n\
        CodeQ[4]=X(CodeQ[4],X(R(S,{rd}),L(S,{rd_inv})))",
        s1 = smc.s1,
        s2 = smc.s2,
        s3 = smc.s3,
        add = smc.add,
        rc = smc.rot_c,
        rc_inv = 32 - smc.rot_c,
        rd = smc.rot_d,
        rd_inv = 32 - smc.rot_d,
    );
    let base = reader_helper();
    assert_eq!(base.matches(old).count(), 1, "ContextReader SMC anchor changed");
    base.replacen(old, &new, 1)
}

/// Compact Format 8 stream-framing validation inside LOAD (full payload authenticity
/// is enforced beforehand by 64-bit XTEA-CBC-MAC under K3; SMC blocks stay ciphertext).
pub fn validation_v8() -> String {
    "local CodeMeta=proto[14]\n\
      if CodeMeta[25]~=1 then\n\
        local CodeNext=ContextOpen(b,proto[7],CodeMeta[7],CodeMeta[3],CodeMeta[4],CodeMeta[5]);local CodeState,CodeOffset=CodeMeta[1],0;local q={}\n\
        for pc=1,proto[8] do\n\
          local CodeOK;CodeOK,CodeState,CodeOffset=CodeNext(q,CodeState,CodeOffset,false);if not CodeOK then invalid=true;return end\n\
          if pc>=proto[8] and CodeOffset~=CodeMeta[7] then invalid=true;return end\n\
        end\n\
      end".to_string()
}

#[allow(dead_code)]
pub fn validation_v7(_isa: &IsaTable, _kind: usize, _last: &str, _seed: u64) -> String {
    validation_v8()
}

// Legacy v6 test fixture support retained for cargo test compatibility.
#[allow(dead_code)]
pub fn layout(keys: &BuildKeys, pi: u32) -> (u32, u32, u32, u32) {
    let key = keys.code_domain(pi, b"wire-layout");
    let mult = u32::from(key[0]) | 1;
    let inverse = (1..256).step_by(2).find(|i| (i * mult) % 256 == 1).unwrap();
    let start = u32::from_le_bytes(key[4..8].try_into().unwrap()) | 1;
    (start, inverse, u32::from(key[1]), u32::from(key[2] % 4))
}

#[allow(dead_code)]
pub fn encode(
    p: &Proto,
    ops: &[i64],
    globals: &HashMap<String, usize>,
    keys: &BuildKeys,
    pi: u32,
) -> Vec<u8> {
    let isa = IsaTable::build(42, 0);
    let _ = ops;
    encode_v7(p, &isa, globals, keys, pi, 42)
}

#[allow(dead_code)]
pub fn metadata(_keys: &BuildKeys, _count: usize, _seed: u64) -> String {
    reader_helper().to_string()
}

#[allow(dead_code)]
pub fn validation(_ops: &[i64], _kind: usize, _last: &str) -> String {
    String::new()
}

#[cfg(test)]
pub fn fixtures(_keys: &BuildKeys) {}

#[cfg(test)]
mod compact_tests {
    use super::*;
    fn frames(data:&[u8],header:&ProtoCodecHeader)->Vec<(bool,u8,[u32;4],Vec<u8>)> {
        let mut state=header.start_state;
        let plain=data.iter().map(|&ct|{state^=state<<13;state^=state>>17;state^=state<<5;let b=ct^(state as u8);state^=ct as u32;b}).collect::<Vec<_>>();
        let perm=perm4_from_index(header.proto_perm);let mut pos=0;let mut rows=vec![];
        while pos<plain.len(){
            let len=plain[pos];pos+=1;let end=pos+(len%128) as usize;
            let wire=((u32::from(plain[pos]).wrapping_add(256)-u32::from(header.op_salt))*u32::from(header.op_inv)%256) as u8;pos+=1;
            let mut cols=[0;4];
            for i in 0..4 {let mut n=0u32;let mut shift=0;loop{let b=plain[pos];pos+=1;n|=u32::from(b&127)<<shift;if b<128{break;}shift+=7;}cols[perm[i]-1]=n;}
            rows.push((len>=128,wire,cols,plain[pos..end].to_vec()));pos=end;
        }
        rows
    }
    #[test]
    fn compact_reader_restores_old_masks_and_pc_capsules_exactly() {
        let mut fixture=String::from("local bxor,lshift,rshift,band,readu8,schar,concat=bit32.bxor,bit32.lshift,bit32.rshift,bit32.band,buffer.readu8,string.char,table.concat\n");
        for seed in [1,42,9023744658744808297] {
            let keys=BuildKeys::deterministic_test(seed);let isa=IsaTable::build(seed,0);let smc_p=SmcParams::derive(seed);
            let mut p=Proto::new();p.num_regs=3;p.consts=vec![Const::Num(2.0),Const::Str(vec![0,255,65]),Const::Bool(false)];
            p.code=vec![Insn::LoadK{dst:0,k:0},Insn::LoadK{dst:1,k:1},Insn::TestJmp{src:0,want:true,target:4},Insn::LoadK{dst:2,k:0},Insn::LoadK{dst:2,k:2},Insn::Return{start:0,count:3}];
            let header=ProtoCodecHeader::derive(&keys,0);let globals=HashMap::new();
            let (count,old)=encode_v8(&p,&isa,&globals,&keys,0,seed,0,0);
            let (new_count,new)=encode_v10(&p,&isa,&globals,&keys,0,seed,0,0);
            assert_eq!(count,new_count);assert!(new.len()<old.len());
            let old_rows=frames(&old,&header);let new_rows=frames(&new,&header);
            let seed_column=isa.wire_perm(isa.unlock_wire())[2];let mut smc=0;
            fixture.push_str(&format!("do\n{}\nlocal B=buffer.fromstring({});local Read=ContextOpen(B,0,{}, {},{},{},{},{});local State,Pos={},0;local Q={{}}\n",reader_helper_for(seed),emit::lua_string(&new),new.len(),header.op_inv,header.op_salt,header.proto_perm,keys.smc_key(),seed_column+1,header.start_state));
            for (pc,(old,new)) in old_rows.iter().zip(&new_rows).enumerate() {
                let mut cols=new.2;let mut wire=new.1;
                if new.0 {smc=cols[seed_column]^keys.smc_key();assert!(new.3.is_empty());}
                else {
                    smc=smc_p.step(smc);wire^=smc as u8;cols[0]^=smc;
                    smc=smc_p.step(smc.wrapping_add(smc_p.add));cols[1]^=smc;cols[2]^=smc.rotate_left(smc_p.rot_c);cols[3]^=smc.rotate_right(smc_p.rot_d);
                }
                assert_eq!((wire,cols),(old.1,old.2));
                let reference=new.3.iter().enumerate().fold(0u32,|n,(i,&b)|n|u32::from(b&127)<<(i*7));
                if reference>0 {
                    let kid=reference-1;let key=match p.consts[kid as usize]{Const::Bool(_)=>keys.boolean_key(0,kid),Const::Num(_)=>keys.numeric_key(0,kid),_=>keys.constant_key(0,kid)};
                    let wrap=keys.proto_capsule_key(0);let pool=encrypt_capsule(&key,&wrap,kid^0xc5000000);
                    let a=crate::numeric::capsule_keystream(kid^0xc5000000,&wrap);let b=crate::numeric::capsule_keystream(pc as u32,&wrap);
                    let mut rebuilt=[0;16];for i in 0..4 {let w=u32::from_le_bytes(pool[i*4..i*4+4].try_into().unwrap())^a[i]^b[i];rebuilt[i*4..i*4+4].copy_from_slice(&w.to_le_bytes());}
                    assert_eq!(old.3,rebuilt);
                }else{assert!(old.3.is_empty());}
                fixture.push_str(&format!("local OK;OK,State,Pos=Read(Q,State,Pos,true);assert(OK and Q[0]=={} and Q[1]=={} and Q[2]=={} and Q[3]=={} and Q[4]=={} and Q[5]=={})\n",old.1,old.2[0],old.2[1],old.2[2],old.2[3],if reference>0{reference.to_string()}else{"nil".into()}));
            }
            fixture.push_str(&format!("assert(Pos=={});end\n",new.len()));
        }
        fixture.push_str("print('COMPACT_CODEC_OK')");
        std::fs::create_dir_all("target/compact-codec").unwrap();std::fs::write("target/compact-codec/vectors.luau",fixture).unwrap();
    }
}
