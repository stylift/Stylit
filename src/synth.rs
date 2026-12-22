//! Program-specific dynamic superinstruction synthesis (trace fusion).
//!
//! Scans the compiled program's basic blocks for hot 2-to-4 instruction
//! straight-line sequences of pure direct-operand micro-ops and synthesizes
//! unique build-specific compound opcodes (`SynthOp`).
//!
//! - The head slot carries the synthesized wire opcode and step 0's operands.
//! - Absorbed tail slots (`pc + 1 .. pc + k - 1`) store a random poisoned valid
//!   wire opcode in the opcode column while encoding step `j`'s operands under
//!   hidden per-step `S_4` column permutations and 7-bit biases.
//! - At runtime, the synthesized handler executes all `k` steps in a single
//!   dispatch (cutting hot-loop dispatch overhead) and advances `RawPc` past
//!   the poisoned tail slots.

use crate::{
    codec::{basic_blocks, op_arity, IsaTable},
    emit::{self, op, Rng},
    ir::{Insn, Proto},
};
use std::collections::{HashMap, HashSet};

/// Maximum number of synthesized compound opcodes per dispatch world.
pub const MAX_SYNTH_OPS: usize = 16;

/// Base key offset in `WireBias` for hidden tail-step operand bias entries.
/// Real wire opcodes occupy `0..=255`; tail bias entries live at `512 + idx`.
pub const TAIL_BIAS_BASE: u32 = 512;

/// Pure direct-operand, non-branching, non-VM2-yielding, non-`MULTI` IR ops
/// eligible for multi-instruction trace fusion.
pub fn is_fusible(ir_op: usize) -> bool {
    matches!(
        ir_op,
        op::MOVE
            | op::LOADNIL
            | op::LOADBOOL
            | op::NEWTABLE
            | op::GETGLOBAL
            | op::SETGLOBAL
            | op::GETUPVAL
            | op::SETUPVAL
            | op::GETINDEX
            | op::SETINDEX
            | op::ADD
            | op::SUB
            | op::MUL
            | op::DIV
            | op::IDIV
            | op::MOD
            | op::POW
            | op::EQ
            | op::NE
            | op::LT
            | op::LE
            | op::GT
            | op::GE
            | op::NEG
            | op::NOT
            | op::LEN
            | op::CONCAT
            | op::MOVE2
            | op::FMA
            | op::FMS
            | op::FMAR
            | op::FMSR
            | op::ADDINDEX
            | op::MULINDEX
            | op::CALL0
            | op::CALL1
            | op::CALL2
            | op::CALL3
            | op::CLEARONE
            | op::CLEARSCALARS
            | op::LOADFLOW
    )
}

#[derive(Clone, Debug)]
pub struct SynthOp {
    /// Synthesized wire byte allocated from `IsaTable`'s free wire space.
    pub wire: u8,
    /// Sequence of 2..=4 fused IR opcode IDs executed in order.
    pub steps: Vec<usize>,
    /// Independent `S_4` column permutation (`logical_slot -> phys_col`) per step.
    pub step_perms: Vec<[usize; 4]>,
    /// Independent 7-bit non-zero operand biases per step.
    pub step_biases: Vec<[u32; 4]>,
    /// Hidden `WireBias` lookup keys for tail steps `1..steps.len()`.
    pub tail_wb_keys: Vec<u32>,
    /// Static hotness weight accumulated during mining (for dispatch tree weighting).
    pub weight: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotMatch {
    /// Normal standalone instruction.
    Normal,
    /// Head of synthesized superinstruction `synth_idx` (executes `steps[0..k]`).
    Head(usize),
    /// Absorbed tail step `step_idx` (`>= 1`) of `synth_idx`; opcode byte is poisoned.
    Tail(usize, usize),
}

#[derive(Clone, Debug, Default)]
pub struct SynthTable {
    pub ops: Vec<SynthOp>,
    /// Lookup from pattern slice (`len` 2..=4) -> index in `ops`.
    by_pattern: HashMap<Vec<usize>, usize>,
}

impl SynthTable {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// Mine the top `max_ops` hottest 2-to-4 instruction fusible traces across
    /// all prototypes matching `include_block(pi, bi)` and allocate unique wire
    /// opcodes from `isa`'s unused 0..=255 wire space.
    pub fn mine<F>(
        flat: &[emit::FlatProto],
        isa: &mut IsaTable,
        seed: u64,
        max_ops: usize,
        mut include_block: F,
    ) -> Self
    where
        F: FnMut(usize, usize) -> bool,
    {
        if max_ops == 0 {
            return Self::empty();
        }
        let identity_ops: Vec<i64> = (0..op::COUNT as i64).collect();
        let mut globals = HashMap::new();
        for fp in flat {
            for c in &fp.proto.consts {
                if let crate::ir::Const::Str(s) = c {
                    globals.insert(String::from_utf8_lossy(s).into_owned(), 1);
                }
            }
        }

        // Collect per-prototype instruction op IDs and loop depths.
        let mut proto_ops: Vec<Vec<usize>> = Vec::with_capacity(flat.len());
        let mut proto_weights: Vec<Vec<u64>> = Vec::with_capacity(flat.len());
        for fp in flat {
            let p = fp.proto;
            let n = p.code.len();
            let mut depths = vec![0u32; n];
            for (pc, insn) in p.code.iter().enumerate() {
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
                            *d = d.saturating_add(1);
                        }
                    }
                }
            }
            let ops_vec: Vec<usize> = p
                .code
                .iter()
                .map(|ins| emit::serialize(ins, &identity_ops, &p.consts, &globals)[0] as usize)
                .collect();
            let w_vec: Vec<u64> = depths.into_iter().map(|d| 1u64 << d.min(5)).collect();
            proto_ops.push(ops_vec);
            proto_weights.push(w_vec);
        }

        // Score every contiguous 2..=4 fusible window inside included basic blocks.
        let mut scores: HashMap<Vec<usize>, (u64, usize)> = HashMap::new();
        for (pi, fp) in flat.iter().enumerate() {
            let blocks = basic_blocks(fp.proto);
            let ops = &proto_ops[pi];
            let weights = &proto_weights[pi];
            for (bi, &(start, end)) in blocks.iter().enumerate() {
                if !include_block(pi, bi) {
                    continue;
                }
                let blen = end - start;
                if blen < 2 {
                    continue;
                }
                for pos in start..end {
                    if !is_fusible(ops[pos]) {
                        continue;
                    }
                    let max_k = (end - pos).min(4);
                    for k in 2..=max_k {
                        if !is_fusible(ops[pos + k - 1]) {
                            break;
                        }
                        let pat = ops[pos..pos + k].to_vec();
                        let saved = weights[pos].saturating_mul((k - 1) as u64);
                        let entry = scores.entry(pat).or_insert((0, 0));
                        entry.0 = entry.0.saturating_add(saved);
                        entry.1 += 1;
                    }
                }
            }
        }

        // Rank candidates by weighted dispatch savings, breaking ties deterministically per seed.
        let mut ranked: Vec<(Vec<usize>, u64, usize)> = scores
            .into_iter()
            .filter(|(_, (score, count))| *count >= 2 || *score >= 4)
            .map(|(pat, (score, count))| (pat, score, count))
            .collect();
        let tie_salt = Rng::new(seed ^ 0x59a3_1e7c_8b20_4d1f).next();
        ranked.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| b.0.len().cmp(&a.0.len()))
                .then_with(|| {
                    let ha = pattern_hash(&a.0, tie_salt);
                    let hb = pattern_hash(&b.0, tie_salt);
                    ha.cmp(&hb)
                })
        });

        // Build pool of unused wire bytes from 0..=255.
        let mut used_wires: HashSet<u8> = isa.active.iter().map(|(w, _, _, _)| *w).collect();
        used_wires.extend(isa.decoy_wires.iter().copied());
        let mut free_wires: Vec<u8> = (0u8..=255).filter(|w| !used_wires.contains(w)).collect();
        let mut rng = Rng::new(seed ^ 0x71c4_a892_3e05_bd67);
        rng.shuffle(&mut free_wires);

        let mut ops = Vec::new();
        let mut by_pattern = HashMap::new();
        let mut tail_counter = 0u32;

        // Greedily pick non-redundant top patterns (avoid selecting a sub-pattern
        // that is completely dominated if we already have enough high-value patterns).
        for (pat, weight, _count) in ranked {
            if ops.len() >= max_ops || free_wires.is_empty() {
                break;
            }
            let wire = free_wires.pop().unwrap();
            let k = pat.len();
            let mut step_perms = Vec::with_capacity(k);
            let mut step_biases = Vec::with_capacity(k);
            let mut tail_wb_keys = Vec::with_capacity(k - 1);
            for (j, &ir_op) in pat.iter().enumerate() {
                let mut perm = [0usize, 1, 2, 3];
                rng.shuffle(&mut perm);
                let mut bias = [0u32; 4];
                let arity = op_arity(ir_op);
                for slot in 0..arity {
                    bias[slot] = ((rng.next() % 112) as u32) + 9;
                }
                step_perms.push(perm);
                step_biases.push(bias);
                if j == 0 {
                    isa.wire_biases[wire as usize] = bias;
                } else {
                    tail_wb_keys.push(TAIL_BIAS_BASE + tail_counter);
                    tail_counter += 1;
                }
            }
            let idx = ops.len();
            by_pattern.insert(pat.clone(), idx);
            ops.push(SynthOp { wire, steps: pat, step_perms, step_biases, tail_wb_keys, weight });
        }

        Self { ops, by_pattern }
    }

    /// Deterministically partition a basic block `(start, end)` into `Normal`,
    /// `Head(synth_idx)`, and `Tail(synth_idx, step_idx)` slots using longest-match.
    pub fn match_block(
        &self,
        p: &Proto,
        start: usize,
        end: usize,
        globals: &HashMap<String, usize>,
    ) -> Vec<SlotMatch> {
        let len = end - start;
        let mut out = vec![SlotMatch::Normal; len];
        if self.ops.is_empty() || len < 2 {
            return out;
        }
        let identity_ops: Vec<i64> = (0..op::COUNT as i64).collect();
        let ops: Vec<usize> = (start..end)
            .map(|pc| emit::serialize(&p.code[pc], &identity_ops, &p.consts, globals)[0] as usize)
            .collect();
        let mut i = 0;
        while i < len {
            let mut matched = None;
            let max_k = (len - i).min(4);
            for k in (2..=max_k).rev() {
                if let Some(&idx) = self.by_pattern.get(&ops[i..i + k]) {
                    matched = Some((idx, k));
                    break;
                }
            }
            if let Some((idx, k)) = matched {
                out[i] = SlotMatch::Head(idx);
                for j in 1..k {
                    out[i + j] = SlotMatch::Tail(idx, j);
                }
                i += k;
            } else {
                i += 1;
            }
        }
        out
    }

    /// Prune synthesized superinstructions that were never actually matched by
    /// longest-match (e.g. a 2-op pattern always swallowed by a 4-op pattern).
    pub fn retain_matched<F>(
        &mut self,
        flat: &[emit::FlatProto],
        globals: &HashMap<String, usize>,
        mut include_block: F,
    ) where
        F: FnMut(usize, usize) -> bool,
    {
        if self.ops.is_empty() {
            return;
        }
        let mut hit = vec![false; self.ops.len()];
        for (pi, fp) in flat.iter().enumerate() {
            let blocks = basic_blocks(fp.proto);
            for (bi, &(start, end)) in blocks.iter().enumerate() {
                if !include_block(pi, bi) {
                    continue;
                }
                for m in self.match_block(fp.proto, start, end, globals) {
                    if let SlotMatch::Head(idx) = m {
                        hit[idx] = true;
                    }
                }
            }
        }
        if hit.iter().all(|&h| h) {
            return;
        }
        let mut new_ops = Vec::new();
        let mut new_map = HashMap::new();
        for (old_idx, op_rec) in self.ops.drain(..).enumerate() {
            if hit[old_idx] {
                let new_idx = new_ops.len();
                new_map.insert(op_rec.steps.clone(), new_idx);
                new_ops.push(op_rec);
            }
        }
        self.ops = new_ops;
        self.by_pattern = new_map;
    }
}

fn pattern_hash(pat: &[usize], salt: u64) -> u64 {
    let mut h = salt ^ 0x9e37_79b9_7f4a_7c15;
    for &x in pat {
        h ^= (x as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        h = h.rotate_left(13).wrapping_mul(0x94d0_49bb_1331_11eb);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{lower, parser};

    #[test]
    fn mines_hot_sequences_and_matches_deterministically() {
        let src = "local function f(a, b, c) local s = 0; for i = 1, 10 do local x = a * b; local y = x + c; local z = y - a; s = s + z end; return s end; return f(2, 3, 4)";
        let ast = parser::parse(src).unwrap();
        let proto = lower::lower(&ast).unwrap();
        let mut flat = Vec::new();
        emit::flatten(&proto, &mut flat);
        let mut isa = IsaTable::build(42, 0);
        let mut synth = SynthTable::mine(&flat, &mut isa, 42, MAX_SYNTH_OPS, |_, _| true);
        let globals = HashMap::new();
        synth.retain_matched(&flat, &globals, |_, _| true);
        assert!(!synth.is_empty(), "expected synthesized superinstructions for arithmetic loop");
        let active_wires: HashSet<u8> = isa.active.iter().map(|(w, _, _, _)| *w).collect();
        for sop in &synth.ops {
            assert!(!active_wires.contains(&sop.wire), "synth wire collided with active ISA");
            assert!((2..=4).contains(&sop.steps.len()));
            assert_eq!(sop.step_perms.len(), sop.steps.len());
            assert_eq!(sop.step_biases.len(), sop.steps.len());
            assert_eq!(sop.tail_wb_keys.len(), sop.steps.len() - 1);
        }
    }
}
