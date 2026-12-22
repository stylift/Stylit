//! Register-based intermediate representation.
//!
//! A `Proto` is one function body. Registers form a stack window: locals live
//! at the bottom of the window for their scope's lifetime, temporaries are
//! allocated above. Multi-value positions (the last argument of a call, a
//! `return`, `...`) use the [`MULTI`] sentinel for "through the current top",
//! exactly like Lua's `B=0`/`C=0` convention.
//!
//! The same IR is executed by both the Rust reference interpreter
//! (`vm_ref`, the in-cloud oracle) and the emitted Luau VM, so its semantics
//! are defined once here and mirrored in both back ends.
//!
//! Some constant kinds and the `Crash` instruction are only produced once the
//! macro/emitter phases land; they are part of the stable IR surface.
#![allow(dead_code)]

/// Sentinel count meaning "as many as are available / wanted" (Lua `0`).
pub const MULTI: u16 = u16::MAX;

pub type Reg = u16;

#[derive(Clone, Debug, PartialEq)]
pub enum Const {
    Nil,
    Bool(bool),
    Num(f64),
    Str(Vec<u8>),
    /// `LF_ENCSTR` — same value as `Str`, but the emitter gives it a stronger
    /// full domain-separated XTEA-CTR layer in addition to ordinary encryption.
    EncStr(Vec<u8>),
    /// `LF_ENCNUM` — same number, with an extra full XTEA-CTR layer; uncached.
    EncNum(f64),
}

/// How a child proto captures a value from its parent.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Upval {
    /// Capture parent register `reg` (as a shared cell).
    ParentLocal(Reg),
    /// Capture parent upvalue index `idx`.
    ParentUpval(u16),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Insn {
    /// `R[dst] = R[src]`
    Move { dst: Reg, src: Reg },
    /// `R[dst] = nil`
    LoadNil { dst: Reg },
    /// `R[dst] = <bool>`
    LoadBool { dst: Reg, val: bool },
    /// `R[dst] = K[k]`
    LoadK { dst: Reg, k: u32 },
    /// Adapt the native debug.info self-name query at an explicitly named
    /// virtualized function. `R[dst]` contains the resolved info function.
    DebugInfo { dst: Reg, name: u32 },
    /// `R[dst] = _ENV[K[name]]` through the env proxy.
    GetGlobal { dst: Reg, name: u32 },
    /// `_ENV[K[name]] = R[src]`
    SetGlobal { name: u32, src: Reg },
    /// `R[dst] = upvalue[u]`
    GetUpval { dst: Reg, up: u16 },
    /// `upvalue[u] = R[src]`
    SetUpval { up: u16, src: Reg },
    /// `R[dst] = {}`
    NewTable { dst: Reg },
    /// `R[dst] = R[tbl][R[key]]`
    GetIndex { dst: Reg, tbl: Reg, key: Reg },
    /// `R[tbl][R[key]] = R[val]`
    SetIndex { tbl: Reg, key: Reg, val: Reg },
    /// `R[dst] = R[tbl][K[name]]`
    GetField { dst: Reg, tbl: Reg, name: u32 },
    /// `R[tbl][K[name]] = R[val]`
    SetField { tbl: Reg, name: u32, val: Reg },
    /// Fill array part: `R[tbl][first_index + i] = R[start + i]` for i in
    /// `0..count`; `count == MULTI` means "through top".
    SetList { tbl: Reg, start: Reg, count: u16, first_index: u32 },
    /// Method prep: `R[dst+1] = R[obj]; R[dst] = R[obj][K[name]]`.
    SelfOp { dst: Reg, obj: Reg, name: u32 },
    /// `R[dst] = R[lhs] <op> R[rhs]` for arithmetic/comparison/concat ops.
    Binop { op: BinOp, dst: Reg, lhs: Reg, rhs: Reg },
    /// `R[dst] = <op> R[src]`
    Unop { op: UnOp, dst: Reg, src: Reg },
    /// `R[dst] = R[start] .. R[start+1] .. … .. R[end]`
    Concat { dst: Reg, start: Reg, end: Reg },
    /// Unconditional jump to instruction index `target`.
    Jmp { target: u32 },
    /// If `truthy(R[src]) == want` then jump to `target`.
    TestJmp { src: Reg, want: bool, target: u32 },
    /// Call `R[func]` with args `R[func+1 .. func+1+nargs]` (or to top when
    /// `nargs == MULTI`); place results at `R[func ..]`, wanting `nres`
    /// results (or all when `nres == MULTI`).
    Call { func: Reg, nargs: u16, nres: u16 },
    /// Return `R[start .. start+count]` (or to top when `count == MULTI`).
    Return { start: Reg, count: u16 },
    /// Copy varargs into `R[dst ..]`, wanting `want` of them (or all when
    /// `want == MULTI`, which also sets top).
    Vararg { dst: Reg, want: u16 },
    /// `R[dst] = closure(protos[idx], captured upvalues)`
    Closure { dst: Reg, idx: u32 },
    /// Numeric-for setup. `base` holds (init, limit, step) in base,base+1,base+2;
    /// prepares and jumps to the loop test at `target`.
    ForPrep { base: Reg, target: u32 },
    /// Numeric-for step/test; `base+3` is the visible loop variable.
    ForLoop { base: Reg, target: u32 },
    /// Generic-for call: calls `R[base]` (iterator) with `R[base+1]` (state)
    /// and `R[base+2]` (control), producing `nvars` results into `R[base+3..]`.
    TForCall { base: Reg, nvars: u16 },
    /// Generic-for test: if `R[base+3]` (first result) is non-nil, copy it to
    /// the control slot `R[base+2]` and jump to `target`; else fall through.
    TForLoop { base: Reg, target: u32 },
    /// Close any captured cells for registers `>= from` (scope/loop exit).
    CloseUpvals { from: Reg },
    /// Release dead scalar copies; preserve objects and all captured cells.
    ClearScalars { start: Reg, count: u16 },
    /// `LF_NO_VIRTUALIZE`: build a *visible* (non-virtualized) closure from
    /// raw-pack `pack`, passing it the capture cells described by child proto
    /// `idx` (resolved exactly like [`Closure`]). The reference VM treats this
    /// like `Closure`; only the emitter uses the pack.
    RawFunc { dst: Reg, idx: u32, pack: u32 },
    /// Internal terminal trap for invalid/decoy control-flow paths.
    Crash,
    /// Custom fused dual move: `R[dst1] = R[src1]; R[dst2] = R[src2]` (with `dst1 != src2`).
    Move2 { dst1: Reg, src1: Reg, dst2: Reg, src2: Reg },
    /// Custom fused binary op with encrypted constant: `R[dst] = R[lhs] (+|-|*|/) K[k]`.
    BinopK { op: BinOp, dst: Reg, lhs: Reg, k: u32 },
    /// Custom fused table index with encrypted constant key: `R[dst] = R[tbl][K[k]]`.
    GetIndexK { dst: Reg, tbl: Reg, k: u32 },
    /// Fused captured-table lookup with a protected constant key.
    GetUpvalIndexK { dst: Reg, up: u16, k: u32 },
    /// Fast zero-alloc 0..6-arg single-result calls: `R[func] = R[func](...)`.
    Call0 { func: Reg },
    Call1 { func: Reg },
    Call2 { func: Reg },
    Call3 { func: Reg },
    Call4 { func: Reg },
    Call5 { func: Reg },
    Call6 { func: Reg },
    /// Fused multiply-add: `R[dst] = R[a] * R[b] + R[c]`.
    Fma { dst: Reg, a: Reg, b: Reg, c: Reg },
    /// Fused multiply-subtract: `R[dst] = R[a] * R[b] - R[c]`.
    Fms { dst: Reg, a: Reg, b: Reg, c: Reg },
    /// Fused reversed multiply-add: `R[dst] = R[c] + R[a] * R[b]`.
    FmaR { dst: Reg, a: Reg, b: Reg, c: Reg },
    /// Fused reversed multiply-subtract: `R[dst] = R[c] - R[a] * R[b]`.
    FmsR { dst: Reg, a: Reg, b: Reg, c: Reg },
    /// Fused left-constant binary op: `R[dst] = K[k] (-|*|/) R[rhs]`.
    BinopKL { op: BinOp, dst: Reg, k: u32, rhs: Reg },
    /// Fused IEEE-754-exact compare-and-jump: mode 0=<, 1=not(<), 2=<=, 3=not(<=), 4===, 5=~=.
    CmpJmp { lhs: Reg, rhs: Reg, target: u32, mode: u8 },
    /// Fused IEEE-754-exact compare-with-constant-and-jump: modes 0..=5 (`R[lhs] op K[k]`), 6..=9 (`K[k] op R[lhs]`).
    CmpJmpK { lhs: Reg, k: u32, target: u32, mode: u8 },
    /// Fused upvalue-table constant lookup + binary op:
    /// `rhs_upval == true`: `R[dst] = R[lhs] op upvals[up][K[k]]`
    /// `rhs_upval == false`: `R[dst] = upvals[up][K[k]] * R[lhs]`
    BinopUpvalK { op: BinOp, dst: Reg, lhs: Reg, up: u16, k: u32, rhs_upval: bool },
    /// Fused global-library field lookup: `R[dst] = _ENV[K[name]][K[field]]`.
    GetGlobalField { dst: Reg, name: u32, field: u32 },
    /// Fused 0-arg method call: `local o = R[obj]; R[func] = o[K[field]](o)`.
    SelfCall0 { func: Reg, obj: Reg, field: u32 },
    /// Fused 1-register-arg method call: `local o = R[obj]; R[func] = o[K[field]](o, R[arg])`.
    SelfCall1R { func: Reg, obj: Reg, field: u32, arg: Reg },
    /// Fused field lookup + add: `R[dst] = R[lhs] + R[tbl][K[field]]`.
    AddField { dst: Reg, lhs: Reg, tbl: Reg, field: u32 },
    /// Fused table index + add: `R[dst] = R[lhs] + R[tbl][R[key]]`.
    AddIndex { dst: Reg, lhs: Reg, tbl: Reg, key: Reg },
    /// Fused table index + mul: `R[dst] = R[lhs] * R[tbl][R[key]]`.
    MulIndex { dst: Reg, lhs: Reg, tbl: Reg, key: Reg },
    /// Load a 16-bit masked projection of the live VM CFG state register (`VmFlowKey`).
    /// Used by compiler-inserted algebraic opaque predicates so static constant
    /// folders cannot collapse branch conditions.
    LoadFlow { dst: Reg, mask: u32 },
}

/// A raw-function pack: the pretty-printed visible Luau for an
/// `LF_NO_VIRTUALIZE` function, emitted outside the VM payload. `params` are
/// the cell-parameter names (one per captured enclosing local, in upvalue
/// order); `func_src` is the `function(...) ... end` body with captured names
/// rewritten to `param[1]` cell accesses.
#[derive(Clone, Debug, PartialEq)]
pub struct RawPack {
    pub params: Vec<String>,
    pub func_src: String,
    pub source_obfuscated: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinOp {
    Add, Sub, Mul, Div, IDiv, Mod, Pow,
    Eq, Ne, Lt, Le, Gt, Ge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnOp {
    Neg,
    Not,
    Len,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Proto {
    /// Build-only statement origins; never serialized into distributed output.
    pub source_origins: Vec<Option<SourceOrigin>>,
    pub num_params: u8,
    pub is_vararg: bool,
    pub num_regs: u16,
    pub code: Vec<Insn>,
    pub consts: Vec<Const>,
    pub protos: Vec<Proto>,
    pub upvals: Vec<Upval>,
    /// Raw-function packs for the whole program. Only the root proto's list is
    /// populated; `RawFunc.pack` indexes into it.
    pub raw_packs: Vec<RawPack>,
    /// `LF_PROTECT_VIRTUALIZE(fn)`: maximum-obfuscation layered VM prototype
    /// (full shuffle, dense bait/decoy islands, AES-128 constants, Layer-2 routing sub-VM).
    pub hardened_layer: bool,
    /// Build-only CFF/indirect-target policy; paired emitted source knows it.
    pub indirect_branches: bool,
    /// Build-only denser CFF partitioning and sharded branch-directory policy.
    pub heavy_cff: bool,
    /// Compiler-only reference execution of a source-native function. Serializers
    /// traverse `protos`, never this field; the emitted descriptor is imports only.
    pub reference_body: Option<Box<Proto>>,
}

impl Proto {
    pub fn new() -> Self {
        Proto {
            source_origins: Vec::new(),
            num_params: 0,
            is_vararg: false,
            num_regs: 0,
            code: Vec::new(),
            consts: Vec::new(),
            protos: Vec::new(),
            upvals: Vec::new(),
            raw_packs: Vec::new(),
            hardened_layer: false,
            indirect_branches: false,
            heavy_cff: false,
            reference_body: None,
        }
    }

    pub fn remap_origins(&mut self,positions:&[u32]) {
        if self.source_origins.is_empty() {return;}
        let old=std::mem::take(&mut self.source_origins);
        self.source_origins=vec![None;self.code.len()];
        for (pc,origin) in old.into_iter().enumerate() {
            if let Some(&index)=positions.get(pc) {if let Some(slot)=self.source_origins.get_mut(index as usize) {*slot=origin;}}
        }
    }
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct SourceOrigin {pub line:usize,pub ir_pc:usize}

impl Default for Proto {
    fn default() -> Self {
        Self::new()
    }
}
