//! Conservative cleanup of dead scalar register copies.
//!
//! Liveness follows both branch edges, loops and variable-result operations.
//! Captured cells are excluded for the entire prototype. Cleanup preserves
//! objects so their lifetime and weak-reference behavior do not change.

use crate::ir::{Insn, Proto, Reg, Upval, MULTI};

const NUM: u8 = 1;
const STR: u8 = 2;
const OBJ: u8 = 4;
const BOOL: u8 = 8;
const NIL: u8 = 16;
const ANY: u8 = 31;

/// Conservative check: can any arithmetic or length metamethod in this chunk return a string?
/// In Luau, arithmetic on numbers/strings never returns a string; only a custom metamethod can.
fn arith_can_return_str(p: &Proto) -> bool {
    const ARITH_MM: &[&[u8]] = &[
        b"__add", b"__sub", b"__mul", b"__div", b"__idiv", b"__mod", b"__pow", b"__unm", b"__len",
    ];
    fn closure_can_return_str(p: &Proto) -> bool {
        // Conservative: only prove a metamethod body never returns a string if it has no
        // string literals, no Concat, no Call, no Vararg, and every Return returns a
        // register produced by arithmetic/comparison/boolean/nil/number.
        let mut reg_is_arith_or_num = vec![false; p.num_regs as usize];
        for ins in &p.code {
            match ins {
                Insn::Concat { .. }
                | Insn::Call { .. }
                | Insn::Call0 { .. }
                | Insn::Call1 { .. }
                | Insn::Call2 { .. }
                | Insn::Call3 { .. }
                | Insn::Call4 { .. }
                | Insn::Call5 { .. }
                | Insn::Call6 { .. }
                | Insn::SelfCall0 { .. }
                | Insn::SelfCall1R { .. }
                | Insn::Vararg { .. }
                | Insn::TForCall { .. } => return true,
                Insn::LoadK { dst, k } => {
                    let is_str = matches!(
                        p.consts.get(*k as usize),
                        Some(crate::ir::Const::Str(_) | crate::ir::Const::EncStr(_))
                    );
                    if is_str {
                        return true;
                    }
                    if let Some(s) = reg_is_arith_or_num.get_mut(*dst as usize) {
                        *s = true;
                    }
                }
                Insn::Binop { dst, .. }
                | Insn::BinopK { dst, .. }
                | Insn::BinopKL { dst, .. }
                | Insn::BinopUpvalK { dst, .. }
                | Insn::AddField { dst, .. }
                | Insn::AddIndex { dst, .. }
                | Insn::MulIndex { dst, .. }
                | Insn::Unop { dst, .. }
                | Insn::Fma { dst, .. }
                | Insn::Fms { dst, .. }
                | Insn::FmaR { dst, .. }
                | Insn::FmsR { dst, .. }
                | Insn::LoadBool { dst, .. }
                | Insn::LoadFlow { dst, .. }
                | Insn::LoadNil { dst } => {
                    if let Some(s) = reg_is_arith_or_num.get_mut(*dst as usize) {
                        *s = true;
                    }
                }
                Insn::Move { dst, src } => {
                    let v = reg_is_arith_or_num.get(*src as usize).copied().unwrap_or(false);
                    if let Some(s) = reg_is_arith_or_num.get_mut(*dst as usize) {
                        *s = v;
                    }
                }
                Insn::Return { start, count } => {
                    if *count == MULTI {
                        return true;
                    }
                    for r in *start as usize..(*start as usize + *count as usize) {
                        if !reg_is_arith_or_num.get(r).copied().unwrap_or(false) {
                            return true;
                        }
                    }
                }
                _ => {
                    for w in effects(ins, p).writes {
                        if let Some(s) = reg_is_arith_or_num.get_mut(w) {
                            *s = false;
                        }
                    }
                }
            }
        }
        false
    }

    let mut reg_closure: std::collections::HashMap<u16, usize> = std::collections::HashMap::new();
    for ins in &p.code {
        match ins {
            Insn::Closure { dst, idx } => {
                reg_closure.insert(*dst, *idx as usize);
            }
            Insn::SetField { name, val, .. } => {
                if let Some(crate::ir::Const::Str(s) | crate::ir::Const::EncStr(s)) =
                    p.consts.get(*name as usize)
                {
                    if ARITH_MM.contains(&s.as_slice()) {
                        let safe = reg_closure
                            .get(val)
                            .and_then(|&ci| p.protos.get(ci))
                            .is_some_and(|cp| !closure_can_return_str(cp));
                        if !safe {
                            return true;
                        }
                    }
                }
            }
            Insn::LoadK { k, .. } => {
                if let Some(crate::ir::Const::Str(s) | crate::ir::Const::EncStr(s)) =
                    p.consts.get(*k as usize)
                {
                    if ARITH_MM.contains(&s.as_slice()) {
                        return true;
                    }
                }
            }
            _ => {
                for w in effects(ins, p).writes {
                    reg_closure.remove(&(w as u16));
                }
            }
        }
    }
    p.protos.iter().any(arith_can_return_str)
}

fn is_pure_numeric_math_field(name: &[u8]) -> bool {
    matches!(
        name,
        b"abs"
            | b"acos"
            | b"asin"
            | b"atan"
            | b"atan2"
            | b"ceil"
            | b"clamp"
            | b"cos"
            | b"cosh"
            | b"deg"
            | b"exp"
            | b"floor"
            | b"fmod"
            | b"frexp"
            | b"ldexp"
            | b"log"
            | b"log10"
            | b"max"
            | b"min"
            | b"modf"
            | b"noise"
            | b"pow"
            | b"rad"
            | b"random"
            | b"round"
            | b"sign"
            | b"sin"
            | b"sinh"
            | b"sqrt"
            | b"tan"
            | b"tanh"
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FnKind {
    Unknown,
    MathTable,
    Bit32Table,
    PureNumericBuiltin,
    LocalChild(usize),
}

fn scan_reg_fns(p: &Proto, upval_fn_hints: &[FnKind]) -> Vec<FnKind> {
    use crate::ir::Const;
    let nr = p.num_regs as usize;
    let mut reg_fn = vec![FnKind::Unknown; nr];
    let mut reg_fn_defs = vec![0u8; nr];
    let set_fn = |reg_fn: &mut [FnKind], reg_fn_defs: &mut [u8], r: u16, kind: FnKind| {
        let idx = r as usize;
        if idx < reg_fn.len() {
            if reg_fn_defs[idx] == 0 {
                reg_fn[idx] = kind;
                reg_fn_defs[idx] = 1;
            } else if reg_fn[idx] != kind {
                reg_fn[idx] = FnKind::Unknown;
                reg_fn_defs[idx] = 2;
            }
        }
    };
    for ins in &p.code {
        match ins {
            Insn::GetGlobal { dst, name } => {
                let kind = match p.consts.get(*name as usize) {
                    Some(Const::Str(s) | Const::EncStr(s)) if s.as_slice() == b"math" => FnKind::MathTable,
                    Some(Const::Str(s) | Const::EncStr(s)) if s.as_slice() == b"bit32" => FnKind::Bit32Table,
                    Some(Const::Str(s) | Const::EncStr(s)) if s.as_slice() == b"tick" => FnKind::PureNumericBuiltin,
                    _ => FnKind::Unknown,
                };
                set_fn(&mut reg_fn, &mut reg_fn_defs, *dst, kind);
            }
            Insn::GetField { dst, tbl, name } => {
                let tbl_kind = reg_fn.get(*tbl as usize).copied().unwrap_or(FnKind::Unknown);
                let kind = match (tbl_kind, p.consts.get(*name as usize)) {
                    (FnKind::MathTable, Some(Const::Str(s) | Const::EncStr(s)))
                        if is_pure_numeric_math_field(s) =>
                    {
                        FnKind::PureNumericBuiltin
                    }
                    (FnKind::Bit32Table, _) => FnKind::PureNumericBuiltin,
                    _ => FnKind::Unknown,
                };
                set_fn(&mut reg_fn, &mut reg_fn_defs, *dst, kind);
            }
            Insn::GetGlobalField { dst, name, field } => {
                let kind = match (p.consts.get(*name as usize), p.consts.get(*field as usize)) {
                    (
                        Some(Const::Str(g) | Const::EncStr(g)),
                        Some(Const::Str(f) | Const::EncStr(f)),
                    ) if g.as_slice() == b"math" && is_pure_numeric_math_field(f) => {
                        FnKind::PureNumericBuiltin
                    }
                    (Some(Const::Str(g) | Const::EncStr(g)), _) if g.as_slice() == b"bit32" => {
                        FnKind::PureNumericBuiltin
                    }
                    _ => FnKind::Unknown,
                };
                set_fn(&mut reg_fn, &mut reg_fn_defs, *dst, kind);
            }
            Insn::GetUpval { dst, up } => {
                let kind = upval_fn_hints.get(*up as usize).copied().unwrap_or(FnKind::Unknown);
                set_fn(&mut reg_fn, &mut reg_fn_defs, *dst, kind);
            }
            Insn::Closure { dst, idx } => {
                set_fn(&mut reg_fn, &mut reg_fn_defs, *dst, FnKind::LocalChild(*idx as usize));
            }
            Insn::Move { dst, src } => {
                let kind = reg_fn.get(*src as usize).copied().unwrap_or(FnKind::Unknown);
                set_fn(&mut reg_fn, &mut reg_fn_defs, *dst, kind);
            }
            Insn::Move2 { dst1, src1, dst2, src2 } => {
                let k1 = reg_fn.get(*src1 as usize).copied().unwrap_or(FnKind::Unknown);
                let k2 = if dst1 == src2 {
                    k1
                } else {
                    reg_fn.get(*src2 as usize).copied().unwrap_or(FnKind::Unknown)
                };
                set_fn(&mut reg_fn, &mut reg_fn_defs, *dst1, k1);
                set_fn(&mut reg_fn, &mut reg_fn_defs, *dst2, k2);
            }
            Insn::LoadNil { .. } => {}
            _ => {
                for w in effects(ins, p).writes {
                    set_fn(&mut reg_fn, &mut reg_fn_defs, w as u16, FnKind::Unknown);
                }
            }
        }
    }
    reg_fn
}

/// May-type analysis. Unknown calls and captured locals remain conservative.
/// Numbers/booleans may be cached; only dead string copies require wiping.
fn register_types(
    p: &Proto,
    captured: &[bool],
    arith_may_str: bool,
    param_hints: &[u8],
    upval_fn_hints: &[FnKind],
    child_ret_types: &[u8],
) -> Vec<Vec<u8>> {
    use crate::ir::{BinOp, Const, UnOp};
    let n = p.code.len();
    let nr = p.num_regs as usize;
    let mut input = vec![vec![0; nr]; n];
    if n == 0 {
        return input;
    }
    let reg_fn = scan_reg_fns(p, upval_fn_hints);
    let mut upval_is_num_fn: Vec<FnKind> = upval_fn_hints.to_vec();
    if upval_is_num_fn.len() < p.upvals.len() {
        upval_is_num_fn.resize(p.upvals.len(), FnKind::Unknown);
    }

    input[0].fill(NIL);
    for r in 0..(p.num_params as usize).min(nr) {
        input[0][r] = param_hints.get(r).copied().unwrap_or(ANY);
    }
    let mut pending = std::collections::VecDeque::from([0]);
    let mut queued = vec![false; n];
    queued[0] = true;
    while let Some(pc) = pending.pop_front() {
        queued[pc] = false;
        let before = &input[pc];
        let mut out = before.clone();
        let ins = &p.code[pc];
        for r in effects(ins, p).writes {
            out[r] = ANY;
        }
        match ins {
            Insn::LoadK { dst, k } => {
                out[*dst as usize] = match &p.consts[*k as usize] {
                    Const::Num(_) | Const::EncNum(_) => NUM,
                    Const::Str(_) | Const::EncStr(_) => STR,
                    Const::Bool(_) => BOOL,
                    Const::Nil => NIL,
                }
            }
            Insn::LoadBool { dst, .. } => out[*dst as usize] = BOOL,
            Insn::LoadNil { dst } => out[*dst as usize] = NIL,
            Insn::NewTable { dst } | Insn::Closure { dst, .. } | Insn::RawFunc { dst, .. } => {
                out[*dst as usize] = OBJ
            }
            Insn::Move { dst, src } => out[*dst as usize] = before[*src as usize],
            Insn::Move2 { dst1, src1, dst2, src2 } => {
                out[*dst1 as usize] = before[*src1 as usize];
                out[*dst2 as usize] = if dst1 == src2 {
                    before[*src1 as usize]
                } else {
                    before[*src2 as usize]
                };
            }
            Insn::Binop { op, dst, lhs, rhs } => {
                out[*dst as usize] = if matches!(
                    op,
                    BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge
                ) {
                    BOOL
                } else if !arith_may_str || (before[*lhs as usize] == NUM && before[*rhs as usize] == NUM) {
                    NUM
                } else {
                    ANY
                }
            }
            Insn::BinopK { dst, lhs, k, .. } => {
                out[*dst as usize] = if !arith_may_str
                    || (before[*lhs as usize] == NUM
                        && matches!(p.consts[*k as usize], Const::Num(_) | Const::EncNum(_)))
                {
                    NUM
                } else {
                    ANY
                }
            }
            Insn::BinopKL { dst, k, rhs, .. } => {
                out[*dst as usize] = if !arith_may_str
                    || (before[*rhs as usize] == NUM
                        && matches!(p.consts[*k as usize], Const::Num(_) | Const::EncNum(_)))
                {
                    NUM
                } else {
                    ANY
                }
            }
            Insn::BinopUpvalK { dst, .. }
            | Insn::AddField { dst, .. }
            | Insn::AddIndex { dst, .. }
            | Insn::MulIndex { dst, .. } => {
                out[*dst as usize] = if !arith_may_str { NUM } else { ANY };
            }
            Insn::LoadFlow { dst, .. } => {
                out[*dst as usize] = NUM;
            }
            Insn::Fma { dst, a, b, c }
            | Insn::Fms { dst, a, b, c }
            | Insn::FmaR { dst, a, b, c }
            | Insn::FmsR { dst, a, b, c } => {
                out[*dst as usize] = if !arith_may_str
                    || (before[*a as usize] == NUM
                        && before[*b as usize] == NUM
                        && before[*c as usize] == NUM)
                {
                    NUM
                } else {
                    ANY
                }
            }
            Insn::Unop { op, dst, src } => {
                out[*dst as usize] = match op {
                    UnOp::Not => BOOL,
                    UnOp::Neg if !arith_may_str || before[*src as usize] == NUM => NUM,
                    UnOp::Len if !arith_may_str || before[*src as usize] == STR => NUM,
                    _ => ANY,
                }
            }
            Insn::ForPrep { base, .. } => {
                out[*base as usize] = NUM;
            }
            Insn::ForLoop { base, .. } => {
                out[*base as usize] = NUM;
                if (*base as usize + 3) < nr {
                    out[*base as usize + 3] = NUM;
                }
            }
            Insn::Call0 { func }
            | Insn::Call1 { func }
            | Insn::Call2 { func }
            | Insn::Call3 { func }
            | Insn::Call4 { func }
            | Insn::Call5 { func }
            | Insn::Call6 { func }
            | Insn::Call { func, nres: 1, .. } => {
                // Check the immediately preceding GetUpval/Move/Closure if the call overwrites `func`.
                let callee_kind = if pc > 0 {
                    match &p.code[pc - 1] {
                        Insn::GetUpval { dst, up } if dst == func => {
                            upval_is_num_fn.get(*up as usize).copied().unwrap_or(FnKind::Unknown)
                        }
                        Insn::Move { dst, src } if dst == func => {
                            reg_fn.get(*src as usize).copied().unwrap_or(FnKind::Unknown)
                        }
                        _ => reg_fn.get(*func as usize).copied().unwrap_or(FnKind::Unknown),
                    }
                } else {
                    reg_fn.get(*func as usize).copied().unwrap_or(FnKind::Unknown)
                };
                // Also scan backwards up to 8 instructions for the most recent write to `func`.
                let callee_kind = if callee_kind == FnKind::Unknown {
                    let mut found = FnKind::Unknown;
                    for back in (pc.saturating_sub(12)..pc).rev() {
                        match &p.code[back] {
                            Insn::GetUpval { dst, up } if dst == func => {
                                found = upval_is_num_fn.get(*up as usize).copied().unwrap_or(FnKind::Unknown);
                                break;
                            }
                            Insn::Move { dst, src } if dst == func => {
                                found = reg_fn.get(*src as usize).copied().unwrap_or(FnKind::Unknown);
                                break;
                            }
                            Insn::Move2 { dst1, src1, .. } if dst1 == func => {
                                found = reg_fn.get(*src1 as usize).copied().unwrap_or(FnKind::Unknown);
                                break;
                            }
                            Insn::Move2 { dst2, src2, .. } if dst2 == func => {
                                found = reg_fn.get(*src2 as usize).copied().unwrap_or(FnKind::Unknown);
                                break;
                            }
                            Insn::Closure { dst, idx } if dst == func => {
                                found = FnKind::LocalChild(*idx as usize);
                                break;
                            }
                            other if effects(other, p).writes.contains(&(*func as usize)) => break,
                            _ => {}
                        }
                    }
                    found
                } else {
                    callee_kind
                };
                match callee_kind {
                    FnKind::PureNumericBuiltin => out[*func as usize] = NUM,
                    FnKind::LocalChild(ci) => {
                        if let Some(&rt) = child_ret_types.get(ci) {
                            out[*func as usize] = rt;
                        }
                    }
                    _ => {}
                }
            }
            Insn::Concat { dst, .. } => out[*dst as usize] = ANY,
            _ => {}
        }
        for (r, &yes) in captured.iter().enumerate() {
            if yes {
                out[r] = ANY;
            }
        }
        let mut successors = vec![pc + 1];
        match ins {
            Insn::Return { .. } | Insn::Crash => successors.clear(),
            Insn::Jmp { target } | Insn::ForPrep { target, .. } => {
                successors = vec![*target as usize]
            }
            Insn::TestJmp { target, .. }
            | Insn::CmpJmp { target, .. }
            | Insn::CmpJmpK { target, .. }
            | Insn::ForLoop { target, .. }
            | Insn::TForLoop { target, .. } => successors.push(*target as usize),
            _ => {}
        }
        for next in successors.into_iter().filter(|&next| next < n) {
            let mut changed = false;
            for (a, &b) in input[next].iter_mut().zip(&out) {
                let merged = *a | b;
                if merged != *a {
                    *a = merged;
                    changed = true;
                }
            }
            if changed && !queued[next] {
                pending.push_back(next);
                queued[next] = true;
            }
        }
    }
    input
}

/// Compute backward register liveness bitsets (`live[pc]` = registers live entering `pc`).
pub(crate) fn live_in(proto: &Proto) -> Vec<Vec<u64>> {
    let n = proto.code.len();
    let nr = proto.num_regs as usize;
    let words = nr.div_ceil(64);
    if n == 0 || words == 0 {
        return vec![vec![0u64; words]; n];
    }
    let effects: Vec<_> = proto.code.iter().map(|i| effects(i, proto)).collect();
    let next: Vec<_> = proto
        .code
        .iter()
        .enumerate()
        .map(|(pc, i)| {
            let mut edges = Vec::with_capacity(2);
            match i {
                Insn::Return { .. } | Insn::Crash => {}
                Insn::Jmp { target } | Insn::ForPrep { target, .. } => edges.push(*target as usize),
                Insn::TestJmp { target, .. }
                | Insn::CmpJmp { target, .. }
                | Insn::CmpJmpK { target, .. }
                | Insn::ForLoop { target, .. }
                | Insn::TForLoop { target, .. } => {
                    edges.extend([pc + 1, *target as usize]);
                }
                _ => edges.push(pc + 1),
            }
            edges.retain(|&edge| edge < n);
            edges
        })
        .collect();
    let mut live = vec![vec![0u64; words]; n];
    loop {
        let mut changed = false;
        for pc in (0..n).rev() {
            let mut incoming = vec![0u64; words];
            for &edge in &next[pc] {
                for (word, &value) in incoming.iter_mut().zip(&live[edge]) {
                    *word |= value;
                }
            }
            for &reg in &effects[pc].defs {
                incoming[reg / 64] &= !(1u64 << (reg % 64));
            }
            for &reg in &effects[pc].uses {
                incoming[reg / 64] |= 1u64 << (reg % 64);
            }
            if incoming != live[pc] {
                live[pc] = incoming;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    live
}

pub(crate) fn release_dead_scalars(proto: &mut Proto) {
    let arith_may_str = arith_can_return_str(proto);
    release_dead_scalars_inner(proto, arith_may_str, &[], &[]);
}

fn summarize_proto_ret_type_from_types(p: &Proto, types: &[Vec<u8>]) -> u8 {
    let mut ret_ty = 0u8;
    for (pc, ins) in p.code.iter().enumerate() {
        if let Insn::Return { start, count } = ins {
            if *count == MULTI {
                return ANY;
            }
            if *count == 0 {
                ret_ty |= NIL;
            } else {
                ret_ty |= types[pc].get(*start as usize).copied().unwrap_or(ANY);
            }
        }
    }
    if ret_ty == 0 { NIL } else { ret_ty }
}

fn captured_regs(p: &Proto) -> Vec<bool> {
    let mut captured = vec![false; p.num_regs as usize];
    for child in &p.protos {
        for capture in &child.upvals {
            if let Upval::ParentLocal(reg) = capture {
                if let Some(slot) = captured.get_mut(*reg as usize) {
                    *slot = true;
                }
            }
        }
    }
    captured
}

/// Check if a local child closure `ci` bound in `proto` never escapes and collect
/// all static call sites `(caller_opt_child_idx, pc, func_reg, argc)`.
/// `caller_opt_child_idx == None` means the call is directly in `proto`; `Some(sib)`
/// means it is in sibling child `proto.protos[sib]`.
fn analyze_non_escaping_child(
    proto: &Proto,
    ci: usize,
) -> Option<Vec<(Option<usize>, usize, usize, usize)>> {
    // 1. Find the single Closure { dst, idx: ci } binding in `proto` and ensure `dst` is
    //    never overwritten by another instruction in `proto`.
    let mut binding_reg: Option<u16> = None;
    for ins in &proto.code {
        if let Insn::Closure { dst, idx } = ins {
            if *idx as usize == ci {
                if binding_reg.is_some() {
                    return None;
                }
                binding_reg = Some(*dst);
            }
        }
    }
    let r0 = binding_reg?;
    for ins in &proto.code {
        if matches!(ins, Insn::LoadNil { dst } if *dst == r0)
            || matches!(ins, Insn::Closure { dst, idx } if *dst == r0 && *idx as usize == ci)
        {
            continue;
        }
        if effects(ins, proto).writes.contains(&(r0 as usize)) {
            return None;
        }
    }

    // Helper: flow-sensitive may-hold dataflow within `p`. Verifies that registers
    // currently holding child `ci` only flow into `Move` copies or the `func` slot of
    // fixed-arity calls, and collects all static call sites.
    let mut calls = Vec::new();
    let scan_caller = |p: &Proto,
                       caller_id: Option<usize>,
                       init_reg: Option<u16>,
                       init_up: Option<u16>,
                       calls: &mut Vec<(Option<usize>, usize, usize, usize)>|
     -> bool {
        let n = p.code.len();
        let nr = p.num_regs as usize;
        if n == 0 || nr == 0 {
            return true;
        }
        if let Some(u) = init_up {
            for gc in &p.protos {
                if gc.upvals.iter().any(|uv| matches!(uv, Upval::ParentUpval(pu) if *pu == u)) {
                    return false;
                }
            }
        }
        let mut may_hold = vec![vec![false; nr]; n];
        let mut pending = std::collections::VecDeque::from([0usize]);
        let mut queued = vec![false; n];
        queued[0] = true;
        while let Some(pc) = pending.pop_front() {
            queued[pc] = false;
            let before = &may_hold[pc];
            let mut out = before.clone();
            let ins = &p.code[pc];
            for w in effects(ins, p).writes {
                if w < nr {
                    out[w] = false;
                }
            }
            match ins {
                Insn::Closure { dst, idx } if caller_id.is_none() && *idx as usize == ci => {
                    if (*dst as usize) < nr {
                        out[*dst as usize] = true;
                    }
                }
                Insn::GetUpval { dst, up } if init_up == Some(*up) => {
                    if (*dst as usize) < nr {
                        out[*dst as usize] = true;
                    }
                }
                Insn::Move { dst, src } => {
                    if (*dst as usize) < nr {
                        out[*dst as usize] = before.get(*src as usize).copied().unwrap_or(false);
                    }
                }
                Insn::Move2 { dst1, src1, dst2, src2 } => {
                    let v1 = before.get(*src1 as usize).copied().unwrap_or(false);
                    let v2 = if dst1 == src2 {
                        v1
                    } else {
                        before.get(*src2 as usize).copied().unwrap_or(false)
                    };
                    if (*dst1 as usize) < nr {
                        out[*dst1 as usize] = v1;
                    }
                    if (*dst2 as usize) < nr {
                        out[*dst2 as usize] = v2;
                    }
                }
                _ => {}
            }
            let mut succs = Vec::with_capacity(2);
            match ins {
                Insn::Return { .. } | Insn::Crash => {}
                Insn::Jmp { target } | Insn::ForPrep { target, .. } => succs.push(*target as usize),
                Insn::TestJmp { target, .. }
                | Insn::CmpJmp { target, .. }
                | Insn::CmpJmpK { target, .. }
                | Insn::ForLoop { target, .. }
                | Insn::TForLoop { target, .. } => succs.extend([pc + 1, *target as usize]),
                _ => succs.push(pc + 1),
            }
            for next in succs.into_iter().filter(|&x| x < n) {
                let mut changed = false;
                for (a, &b) in may_hold[next].iter_mut().zip(&out) {
                    if b && !*a {
                        *a = true;
                        changed = true;
                    }
                }
                if changed && !queued[next] {
                    pending.push_back(next);
                    queued[next] = true;
                }
            }
        }
        // If any non-r0 register that ever holds the closure is captured by a child, bail.
        for child in &p.protos {
            for uv in &child.upvals {
                if let Upval::ParentLocal(r) = uv {
                    if Some(*r) != init_reg && may_hold.iter().any(|row| row.get(*r as usize).copied().unwrap_or(false)) {
                        return false;
                    }
                }
            }
        }
        // Verify every use of a currently-holding register at each PC.
        for (pc, ins) in p.code.iter().enumerate() {
            if let Some(u) = init_up {
                if matches!(ins, Insn::SetUpval { up, .. } if *up == u) {
                    return false;
                }
            }
            let before = &may_hold[pc];
            let call_info = match ins {
                Insn::Call0 { func } => Some((*func as usize, 0usize)),
                Insn::Call1 { func } => Some((*func as usize, 1usize)),
                Insn::Call2 { func } => Some((*func as usize, 2usize)),
                Insn::Call3 { func } => Some((*func as usize, 3usize)),
                Insn::Call4 { func } => Some((*func as usize, 4usize)),
                Insn::Call5 { func } => Some((*func as usize, 5usize)),
                Insn::Call6 { func } => Some((*func as usize, 6usize)),
                Insn::Call { func, nargs, .. } if *nargs != MULTI => {
                    Some((*func as usize, *nargs as usize))
                }
                _ => None,
            };
            if let Some((func, argc)) = call_info {
                for arg in (func + 1)..=(func + argc) {
                    if before.get(arg).copied().unwrap_or(false) {
                        return false;
                    }
                }
                if before.get(func).copied().unwrap_or(false) {
                    calls.push((caller_id, pc, func, argc));
                }
                continue;
            }
            if matches!(ins, Insn::Move { .. } | Insn::Move2 { .. } | Insn::ClearScalars { .. }) {
                continue;
            }
            for u in effects(ins, p).uses {
                if before.get(u).copied().unwrap_or(false) {
                    return false;
                }
            }
        }
        true
    };

    if !scan_caller(proto, None, Some(r0), None, &mut calls) {
        return None;
    }
    for (sib_idx, sib) in proto.protos.iter().enumerate() {
        for (ui, uv) in sib.upvals.iter().enumerate() {
            if matches!(uv, Upval::ParentLocal(r) if *r == r0) {
                if !scan_caller(sib, Some(sib_idx), None, Some(ui as u16), &mut calls) {
                    return None;
                }
            }
        }
    }
    if calls.is_empty() {
        None
    } else {
        Some(calls)
    }
}

fn release_dead_scalars_inner(
    proto: &mut Proto,
    arith_may_str: bool,
    upval_fn_hints: &[FnKind],
    param_hints: &[u8],
) {
    // Identify pure-numeric stdlib/local functions bound in this prototype so children
    // capturing them as upvalues (e.g. `local sqrt = math.sqrt`) know their return type,
    // and infer sound parameter may-types for non-escaping local helper functions.
    let nr = proto.num_regs as usize;
    let parent_reg_fn = scan_reg_fns(proto, upval_fn_hints);
    let num_children = proto.protos.len();
    let parent_captured = captured_regs(proto);
    let child_captured: Vec<Vec<bool>> = proto.protos.iter().map(captured_regs).collect();

    // Detect non-escaping local children and their static call sites.
    let non_escaping: Vec<Option<Vec<(Option<usize>, usize, usize, usize)>>> = (0..num_children)
        .map(|ci| {
            if proto.protos[ci].hardened_layer || proto.protos[ci].is_vararg {
                None
            } else {
                analyze_non_escaping_child(proto, ci)
            }
        })
        .collect();

    let mut child_ret_types = vec![ANY; num_children];
    let mut child_param_hints: Vec<Vec<u8>> = (0..num_children)
        .map(|ci| vec![ANY; proto.protos[ci].num_params as usize])
        .collect();

    // Fixed-point propagation of sibling return types and non-escaping parameter types.
    for _round in 0..5 {
        let mut changed = false;
        let build_ch_hints = |child: &Proto, ret_types: &[u8]| -> Vec<FnKind> {
            child
                .upvals
                .iter()
                .map(|uv| match uv {
                    Upval::ParentLocal(r) => match parent_reg_fn.get(*r as usize).copied().unwrap_or(FnKind::Unknown) {
                        FnKind::LocalChild(sib) if ret_types.get(sib).copied().unwrap_or(ANY) & STR == 0 => {
                            FnKind::PureNumericBuiltin
                        }
                        FnKind::LocalChild(_) => FnKind::Unknown,
                        other => other,
                    },
                    Upval::ParentUpval(u) => upval_fn_hints.get(*u as usize).copied().unwrap_or(FnKind::Unknown),
                })
                .collect()
        };

        let parent_types = register_types(
            proto,
            &parent_captured,
            arith_may_str,
            param_hints,
            upval_fn_hints,
            &child_ret_types,
        );
        let mut sib_types: Vec<Vec<Vec<u8>>> = Vec::with_capacity(num_children);
        for (ci, child) in proto.protos.iter().enumerate() {
            let ch_hints = build_ch_hints(child, &child_ret_types);
            let grand_rets = vec![ANY; child.protos.len()];
            let c_types = register_types(
                child,
                &child_captured[ci],
                arith_may_str,
                &child_param_hints[ci],
                &ch_hints,
                &grand_rets,
            );
            let new_ret = summarize_proto_ret_type_from_types(child, &c_types);
            if new_ret != child_ret_types[ci] {
                child_ret_types[ci] = new_ret;
                changed = true;
            }
            sib_types.push(c_types);
        }
        for (ci, calls_opt) in non_escaping.iter().enumerate() {
            let Some(calls) = calls_opt else { continue };
            let np = proto.protos[ci].num_params as usize;
            let mut merged = vec![0u8; np];
            for &(caller_id, pc, func, argc) in calls {
                let c_types = match caller_id {
                    None => &parent_types,
                    Some(sib) => &sib_types[sib],
                };
                if pc >= c_types.len() {
                    merged.fill(ANY);
                    break;
                }
                for p_idx in 0..np {
                    let arg_ty = if p_idx < argc {
                        c_types[pc].get(func + 1 + p_idx).copied().unwrap_or(ANY)
                    } else {
                        NIL
                    };
                    merged[p_idx] |= arg_ty;
                }
            }
            for slot in &mut merged {
                if *slot == 0 {
                    *slot = ANY;
                }
            }
            if merged != child_param_hints[ci] {
                child_param_hints[ci] = merged;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    for (ci, child) in proto.protos.iter_mut().enumerate() {
        let ch_hints: Vec<FnKind> = child
            .upvals
            .iter()
            .map(|uv| match uv {
                Upval::ParentLocal(r) => match parent_reg_fn.get(*r as usize).copied().unwrap_or(FnKind::Unknown) {
                    FnKind::LocalChild(sib) if child_ret_types.get(sib).copied().unwrap_or(ANY) & STR == 0 => {
                        FnKind::PureNumericBuiltin
                    }
                    FnKind::LocalChild(_) => FnKind::Unknown,
                    other => other,
                },
                Upval::ParentUpval(u) => upval_fn_hints.get(*u as usize).copied().unwrap_or(FnKind::Unknown),
            })
            .collect();
        let ph = if non_escaping[ci].is_some() {
            child_param_hints[ci].as_slice()
        } else {
            &[]
        };
        release_dead_scalars_inner(child, arith_may_str, &ch_hints, ph);
    }
    let n = proto.code.len();
    if n == 0
        || nr == 0
        || proto
            .code
            .iter()
            .any(|i| matches!(i, Insn::ClearScalars { .. }))
    {
        return;
    }
    let mut captured = vec![false; nr];
    for child in &proto.protos {
        for capture in &child.upvals {
            if let Upval::ParentLocal(reg) = capture {
                if let Some(slot) = captured.get_mut(*reg as usize) {
                    *slot = true;
                }
            }
        }
    }
    let effects: Vec<_> = proto.code.iter().map(|i| effects(i, proto)).collect();
    let next: Vec<_> = proto
        .code
        .iter()
        .enumerate()
        .map(|(pc, i)| {
            let mut edges = Vec::with_capacity(2);
            match i {
                Insn::Return { .. } | Insn::Crash => {}
                Insn::Jmp { target } | Insn::ForPrep { target, .. } => edges.push(*target as usize),
                Insn::TestJmp { target, .. }
                | Insn::CmpJmp { target, .. }
                | Insn::CmpJmpK { target, .. }
                | Insn::ForLoop { target, .. }
                | Insn::TForLoop { target, .. } => {
                    edges.extend([pc + 1, *target as usize]);
                }
                _ => edges.push(pc + 1),
            }
            edges.retain(|&edge| edge < n);
            edges
        })
        .collect();
    let words = nr.div_ceil(64);
    let mut live = vec![vec![0u64; words]; n];
    loop {
        let mut changed = false;
        for pc in (0..n).rev() {
            let mut incoming = vec![0u64; words];
            for &edge in &next[pc] {
                for (word, &value) in incoming.iter_mut().zip(&live[edge]) {
                    *word |= value;
                }
            }
            for &reg in &effects[pc].defs {
                incoming[reg / 64] &= !(1u64 << (reg % 64));
            }
            for &reg in &effects[pc].uses {
                incoming[reg / 64] |= 1u64 << (reg % 64);
            }
            if incoming != live[pc] {
                live[pc] = incoming;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut predecessors = vec![Vec::new(); n];
    for (pc, edges) in next.iter().enumerate() {
        for &edge in edges {
            predecessors[edge].push(pc);
        }
    }
    let types = register_types(proto, &captured, arith_may_str, param_hints, upval_fn_hints, &child_ret_types);
    let mut plans = vec![Vec::new(); n];
    let mut deferred=vec![0u64;words];
    let mut leaders=vec![false;n];leaders[0]=true;
    for edges in &next {if edges.len()>1 {for &target in edges {leaders[target]=true;}}}
    for ins in &proto.code {if let Insn::Jmp{target}|Insn::ForPrep{target,..}=ins {leaders[*target as usize]=true;}}
    let mut distance=0;
    for pc in 0..n {
        let mut candidates = vec![0u64; words];
        for &previous in &predecessors[pc] {
            for (word, &value) in candidates.iter_mut().zip(&live[previous]) {
                *word |= value;
            }
            if !matches!(
                proto.code[previous],
                Insn::LoadNil { .. }
                    | Insn::NewTable { .. }
                    | Insn::Closure { .. }
                    | Insn::RawFunc { .. }
            ) {
                for &reg in &effects[previous].writes {
                    candidates[reg / 64] |= 1u64 << (reg % 64);
                }
            }
        }
        if pc == 0 {
            for reg in 0..(proto.num_params as usize).min(nr) {
                candidates[reg / 64] |= 1u64 << (reg % 64);
            }
        }
        for (word,&old) in candidates.iter_mut().zip(&deferred) {*word|=old;}
        distance+=1;
        let checkpoint=proto.hardened_layer || leaders[pc] || distance>=16 || matches!(proto.code[pc],
            Insn::Call{..}|Insn::Call0{..}|Insn::Call1{..}|Insn::Call2{..}|Insn::Call3{..}
            |Insn::Call4{..}|Insn::Call5{..}|Insn::Call6{..}
            |Insn::Return{..}|Insn::Jmp{..}|Insn::TestJmp{..}|Insn::CmpJmp{..}|Insn::CmpJmpK{..}
            |Insn::ForPrep{..}|Insn::ForLoop{..}|Insn::TForCall{..}|Insn::TForLoop{..}|Insn::Crash);
        if !checkpoint {
            deferred=candidates;
            for &reg in &effects[pc].writes {deferred[reg/64]&=!(1u64<<(reg%64));}
            continue;
        }
        deferred.fill(0);distance=0;
        // Cleanup precedes the destination instruction. Every incoming edge
        // enters the cleanup, so taken branches and short-circuit expressions
        // release their dead copies too. Values read here remain live-in.
        let dead: Vec<usize> = (0..nr)
            .filter(|&reg| {
                !captured[reg]
                    && types[pc][reg] & if proto.hardened_layer {NUM|STR|BOOL|NIL} else {STR} != 0
                    && candidates[reg / 64] & (1u64 << (reg % 64)) != 0
                    && live[pc][reg / 64] & (1u64 << (reg % 64)) == 0
                    && !effects[pc].defs.contains(&reg)
            })
            .collect();
        let mut cursor = 0;
        while cursor < dead.len() {
            let start = dead[cursor];
            let mut end = cursor + 1;
            while end < dead.len() && dead[end] == dead[end - 1] + 1 {
                end += 1;
            }
            plans[pc].push((start as Reg, (end - cursor) as u16));
            cursor = end;
        }
    }
    let mut positions = Vec::with_capacity(n + 1);
    let mut length = 0u32;
    for plan in &plans {
        positions.push(length);
        length += 1 + plan.len() as u32;
    }
    positions.push(length);
    let old = std::mem::take(&mut proto.code);
    let mut code = Vec::with_capacity(length as usize);
    for (pc, mut insn) in old.into_iter().enumerate() {
        match &mut insn {
            Insn::Jmp { target }
            | Insn::TestJmp { target, .. }
            | Insn::CmpJmp { target, .. }
            | Insn::CmpJmpK { target, .. }
            | Insn::ForPrep { target, .. }
            | Insn::ForLoop { target, .. }
            | Insn::TForLoop { target, .. } => {
                *target = positions[*target as usize];
            }
            _ => {}
        }
        for &(start, count) in &plans[pc] {
            if count==1 && types[pc][start as usize]==2 {code.push(Insn::LoadNil{dst:start});}
            else {code.push(Insn::ClearScalars { start, count });}
        }
        code.push(insn);
    }
    proto.code = code;
    let origins=positions[..n].iter().enumerate().map(|(pc,&position)|position+plans[pc].len() as u32).collect::<Vec<_>>();
    proto.remap_origins(&origins);
}

struct Effects {
    uses: Vec<usize>,
    defs: Vec<usize>,
    writes: Vec<usize>,
}

pub(crate) fn possible_writes(insn:&Insn,proto:&Proto)->Vec<usize> {effects(insn,proto).writes}

fn range(output: &mut Vec<usize>, start: usize, count: usize, nr: usize) {
    output.extend(start..start.saturating_add(count).min(nr));
}

fn effects(insn: &Insn, proto: &Proto) -> Effects {
    let nr = proto.num_regs as usize;
    let mut uses = Vec::new();
    let mut defs = Vec::new();
    match insn {
        Insn::Move { dst, src } => {
            defs.push(*dst as usize);
            uses.push(*src as usize);
        }
        Insn::Move2 { dst1, src1, dst2, src2 } => {
            defs.extend([*dst1 as usize, *dst2 as usize]);
            uses.extend([*src1 as usize, *src2 as usize]);
        }
        Insn::BinopK { dst, lhs, .. } | Insn::BinopUpvalK { dst, lhs, .. } => {
            defs.push(*dst as usize);
            uses.push(*lhs as usize);
        }
        Insn::BinopKL { dst, rhs, .. } => {
            defs.push(*dst as usize);
            uses.push(*rhs as usize);
        }
        Insn::LoadNil { dst }
        | Insn::LoadBool { dst, .. }
        | Insn::LoadK { dst, .. }
        | Insn::GetGlobal { dst, .. }
        | Insn::GetGlobalField { dst, .. }
        | Insn::GetUpval { dst, .. }
        | Insn::NewTable { dst } | Insn::GetUpvalIndexK { dst, .. } => defs.push(*dst as usize),
        Insn::DebugInfo{dst,..}=>{uses.push(*dst as usize);defs.push(*dst as usize);},
        Insn::SetGlobal { src, .. } | Insn::SetUpval { src, .. } => uses.push(*src as usize),
        Insn::GetIndex { dst, tbl, key } => {
            defs.push(*dst as usize);
            uses.extend([*tbl as usize, *key as usize]);
        }
        Insn::SetIndex { tbl, key, val } => {
            uses.extend([*tbl as usize, *key as usize, *val as usize])
        }
        Insn::GetField { dst, tbl, .. } | Insn::GetIndexK { dst, tbl, .. } => {
            defs.push(*dst as usize);
            uses.push(*tbl as usize);
        }
        Insn::SelfCall0 { func, obj, .. } => {
            defs.push(*func as usize);
            uses.push(*obj as usize);
        }
        Insn::SelfCall1R { func, obj, arg, .. } => {
            defs.push(*func as usize);
            uses.extend([*obj as usize, *arg as usize]);
        }
        Insn::AddField { dst, lhs, tbl, .. } => {
            defs.push(*dst as usize);
            uses.extend([*lhs as usize, *tbl as usize]);
        }
        Insn::AddIndex { dst, lhs, tbl, key } | Insn::MulIndex { dst, lhs, tbl, key } => {
            defs.push(*dst as usize);
            uses.extend([*lhs as usize, *tbl as usize, *key as usize]);
        }
        Insn::LoadFlow { dst, .. } => {
            defs.push(*dst as usize);
        }
        Insn::SetField { tbl, val, .. } => uses.extend([*tbl as usize, *val as usize]),
        Insn::SetList {
            tbl, start, count, ..
        } => {
            uses.push(*tbl as usize);
            range(
                &mut uses,
                *start as usize,
                if *count == MULTI { nr } else { *count as usize },
                nr,
            );
        }
        Insn::SelfOp { dst, obj, .. } => {
            defs.extend([*dst as usize, *dst as usize + 1]);
            uses.push(*obj as usize);
        }
        Insn::Binop { dst, lhs, rhs, .. } => {
            defs.push(*dst as usize);
            uses.extend([*lhs as usize, *rhs as usize]);
        }
        Insn::Unop { dst, src, .. } => {
            defs.push(*dst as usize);
            uses.push(*src as usize);
        }
        Insn::Concat { dst, start, end } => {
            defs.push(*dst as usize);
            range(
                &mut uses,
                *start as usize,
                *end as usize + 1 - *start as usize,
                nr,
            );
        }
        Insn::TestJmp { src, .. } => uses.push(*src as usize),
        Insn::CmpJmp { lhs, rhs, .. } => uses.extend([*lhs as usize, *rhs as usize]),
        Insn::CmpJmpK { lhs, .. } => uses.push(*lhs as usize),
        Insn::Fma { dst, a, b, c }
        | Insn::Fms { dst, a, b, c }
        | Insn::FmaR { dst, a, b, c }
        | Insn::FmsR { dst, a, b, c } => {
            defs.push(*dst as usize);
            uses.extend([*a as usize, *b as usize, *c as usize]);
        }
        Insn::Call0 { func } => {
            uses.push(*func as usize);
            defs.push(*func as usize);
        }
        Insn::Call1 { func } => {
            range(&mut uses, *func as usize, 2, nr);
            defs.push(*func as usize);
        }
        Insn::Call2 { func } => {
            range(&mut uses, *func as usize, 3, nr);
            defs.push(*func as usize);
        }
        Insn::Call3 { func } => {
            range(&mut uses, *func as usize, 4, nr);
            defs.push(*func as usize);
        }
        Insn::Call4 { func } => {
            range(&mut uses, *func as usize, 5, nr);
            defs.push(*func as usize);
        }
        Insn::Call5 { func } => {
            range(&mut uses, *func as usize, 6, nr);
            defs.push(*func as usize);
        }
        Insn::Call6 { func } => {
            range(&mut uses, *func as usize, 7, nr);
            defs.push(*func as usize);
        }
        Insn::Call { func, nargs, nres } => {
            range(
                &mut uses,
                *func as usize,
                if *nargs == MULTI {
                    nr
                } else {
                    *nargs as usize + 1
                },
                nr,
            );
            // An unknown result count may write nothing: it kills no live-in
            // register. Future fixed and MULTI reads therefore remain live.
            if *nres != MULTI {
                range(&mut defs, *func as usize, *nres as usize, nr);
            }
        }
        Insn::Return { start, count } => range(
            &mut uses,
            *start as usize,
            if *count == MULTI { nr } else { *count as usize },
            nr,
        ),
        Insn::Vararg { dst, want } => {
            if *want != MULTI {
                range(&mut defs, *dst as usize, *want as usize, nr);
            }
        }
        Insn::Closure { dst, idx } | Insn::RawFunc { dst, idx, .. } => {
            defs.push(*dst as usize);
            for capture in &proto.protos[*idx as usize].upvals {
                if let Upval::ParentLocal(reg) = capture {
                    uses.push(*reg as usize);
                }
            }
        }
        Insn::ForPrep { base, .. } => {
            uses.extend([*base as usize, *base as usize + 2]);
            defs.push(*base as usize);
        }
        Insn::ForLoop { base, .. } => {
            // Writes are conditional, so neither slot is an unconditional kill.
            range(&mut uses, *base as usize, 3, nr);
        }
        Insn::TForCall { base, nvars } => {
            range(&mut uses, *base as usize, 3, nr);
            range(&mut defs, *base as usize + 3, *nvars as usize, nr);
        }
        Insn::TForLoop { base, .. } => uses.push(*base as usize + 3),
        Insn::Jmp { .. } | Insn::CloseUpvals { .. } | Insn::ClearScalars { .. } | Insn::Crash => {}
    }
    uses.retain(|&reg| reg < nr);
    defs.retain(|&reg| reg < nr);
    let mut writes = defs.clone();
    match insn {
        Insn::Call { func, nres, .. } if *nres == MULTI => {
            range(&mut writes, *func as usize, nr, nr)
        }
        Insn::Vararg { dst, want } if *want == MULTI => range(&mut writes, *dst as usize, nr, nr),
        Insn::ForLoop { base, .. } => writes.extend([*base as usize, *base as usize + 3]),
        Insn::TForLoop { base, .. } => writes.push(*base as usize + 2),
        Insn::TForCall { base, .. } => range(&mut writes, *base as usize, 3, nr),
        _ => {}
    }
    writes.retain(|&reg| reg < nr);
    Effects { uses, defs, writes }
}
