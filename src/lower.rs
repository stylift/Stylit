//! AST → register IR lowering.
//!
//! Registers form a stack window. `expr_any` is the primitive: it always
//! evaluates an expression into the register at the current top (`free`),
//! returns it, and leaves `free` one higher. `expr_to(e, dst)` builds the
//! value directly at `dst` when `dst == free` (the common case, no copy) and
//! otherwise copies down. Multi-value positions use [`MULTI`].

use crate::ast::{Block, Expr, Func, Stat, TableItem};
use crate::ir::{BinOp, Const, Insn, Proto, Reg, UnOp, Upval, MULTI};
use crate::macros::{self, Macro};
use std::collections::{HashMap,hash_map::DefaultHasher};
use std::hash::{Hash,Hasher};

pub fn lower(block: &Block) -> Result<Proto, String> {
    macros::precheck(block)?;
    let mut optimized=block.clone();crate::numeric_fold::apply(&mut optimized);
    let mut states: Vec<FuncState> = vec![FuncState::new(0, true)];
    {
        let fs = states.last_mut().unwrap();
        fs.enter_scope();
    }
    compile_block(&mut states, &optimized)?;
    // Implicit final return.
    emit(&mut states, Insn::Return { start: 0, count: 0 });
    let mut fs = states.pop().unwrap();
    fs.leave_scope(&mut Vec::new()); // discard close list for the main chunk
    Ok(fs.proto)
}

struct LocalVar {
    name: String,
    reg: Reg,
    captured: bool,
}

struct Loop {
    base: Reg,
    repeat_depth: Option<usize>,
    /// Jump-instruction indices to patch to the loop exit.
    breaks: Vec<usize>,
    /// Jump-instruction indices to patch to the loop's continue target.
    continues: Vec<usize>,
}

struct Scope {
    /// `free` on entry, to restore on exit.
    base: Reg,
    /// Number of locals declared in this scope (to pop).
    locals_len: usize,
}

struct FuncState {
    proto: Proto,
    free: Reg,
    locals: Vec<LocalVar>,
    scopes: Vec<Scope>,
    loops: Vec<Loop>,
    upval_names: Vec<String>,
    source_line: Option<usize>,
    debug_name: Option<String>,
    constant_lookup: Option<HashMap<u64,Vec<u32>>>,
}

impl FuncState {
    fn new(num_params: u8, is_vararg: bool) -> Self {
        FuncState {
            proto: Proto { num_params, is_vararg, ..Proto::new() },
            free: 0,
            locals: Vec::new(),
            scopes: Vec::new(),
            loops: Vec::new(),
            upval_names: Vec::new(),
            source_line: None,
            debug_name: None,
            constant_lookup: None,
        }
    }

    fn emit(&mut self,insn:Insn)->usize {
        let pc=self.proto.code.len();
        if self.source_line.is_some() || !self.proto.source_origins.is_empty() {
            self.proto.source_origins.resize(pc,None);
            self.proto.source_origins.push(self.source_line.map(|line|crate::ir::SourceOrigin{line,ir_pc:pc}));
        }
        self.proto.code.push(insn);pc
    }

    fn reserve(&mut self) -> Reg {
        let r = self.free;
        self.free += 1;
        if self.free > self.proto.num_regs {
            self.proto.num_regs = self.free;
        }
        r
    }

    fn enter_scope(&mut self) {
        self.scopes.push(Scope { base: self.free, locals_len: self.locals.len() });
    }

    /// Pop a scope; if any of its locals were captured, record a CloseUpvals
    /// from the scope base so inner closures detach from reused registers.
    fn leave_scope(&mut self, close_out: &mut Vec<Insn>) {
        let scope = self.scopes.pop().unwrap();
        let captured = self.locals[scope.locals_len..].iter().any(|l| l.captured);
        if captured {
            close_out.push(Insn::CloseUpvals { from: scope.base });
        }
        self.locals.truncate(scope.locals_len);
        self.free = scope.base;
    }

    fn declare_local(&mut self, name: &str, reg: Reg) {
        self.locals.push(LocalVar { name: name.to_string(), reg, captured: false });
    }

    fn find_local(&self, name: &str) -> Option<Reg> {
        self.locals.iter().rev().find(|l| l.name == name).map(|l| l.reg)
    }

    fn const_index(&mut self, k: Const) -> u32 {
        // Small pools avoid a hash-table allocation. Large pools keep only
        // hashes/indices, never duplicate string bytes or change first-use IDs.
        if self.proto.consts.len()<32 {
            if let Some(pos)=self.proto.consts.iter().position(|c|same_constant(c,&k)){return pos as u32;}
        }else{
            if self.constant_lookup.is_none() {
                let mut lookup:HashMap<u64,Vec<u32>>=HashMap::new();
                for (i,c) in self.proto.consts.iter().enumerate(){lookup.entry(constant_hash(c)).or_default().push(i as u32);}
                self.constant_lookup=Some(lookup);
            }
            let hash=constant_hash(&k);let lookup=self.constant_lookup.as_mut().unwrap();
            if let Some(indices)=lookup.get(&hash) {
                if let Some(&i)=indices.iter().find(|&&i|same_constant(&self.proto.consts[i as usize],&k)){return i;}
            }
            let index=self.proto.consts.len() as u32;
            lookup.entry(hash).or_default().push(index);
        }
        self.proto.consts.push(k);
        (self.proto.consts.len() - 1) as u32
    }
}

fn same_constant(a:&Const,b:&Const)->bool {
    match (a,b) {
        (Const::Num(a),Const::Num(b))|(Const::EncNum(a),Const::EncNum(b))=>a.to_bits()==b.to_bits(),
        _=>a==b,
    }
}
fn constant_hash(value:&Const)->u64 {
    let mut hash=DefaultHasher::new();std::mem::discriminant(value).hash(&mut hash);
    match value {
        Const::Nil=>{},Const::Bool(v)=>v.hash(&mut hash),
        Const::Num(v)|Const::EncNum(v)=>v.to_bits().hash(&mut hash),
        Const::Str(v)|Const::EncStr(v)=>v.hash(&mut hash),
    }
    hash.finish()
}

#[derive(Clone, Copy)]
enum Var {
    Local(Reg),
    Upval(u16),
    Global(u32),
}

fn emit(states: &mut [FuncState], insn: Insn) -> usize {
    let fs = states.last_mut().unwrap();
    fs.emit(insn)
}

fn here(states: &[FuncState]) -> u32 {
    states.last().unwrap().proto.code.len() as u32
}

fn patch_to_here(states: &mut [FuncState], at: usize) {
    let target = states.last().unwrap().proto.code.len() as u32;
    patch(states, at, target);
}

fn patch(states: &mut [FuncState], at: usize, target: u32) {
    let code = &mut states.last_mut().unwrap().proto.code;
    match &mut code[at] {
        Insn::Jmp { target: t }
        | Insn::TestJmp { target: t, .. }
        | Insn::ForPrep { target: t, .. }
        | Insn::ForLoop { target: t, .. }
        | Insn::TForLoop { target: t, .. } => *t = target,
        other => panic!("cannot patch {other:?}"),
    }
}

/// Resolve a name in the innermost function, threading upvalue chains through
/// any enclosing functions as needed.
fn resolve(states: &mut [FuncState], name: &str) -> Var {
    let top = states.len() - 1;
    // Find the nearest enclosing function where `name` is a local.
    let mut found_level = None;
    for level in (0..=top).rev() {
        if let Some(reg) = states[level].find_local(name) {
            found_level = Some((level, reg));
            break;
        }
    }
    let Some((level, reg)) = found_level else {
        // Global: intern the name constant in the top function.
        let k = states[top].const_index(Const::Str(name.as_bytes().to_vec()));
        return Var::Global(k);
    };
    if level == top {
        return Var::Local(reg);
    }
    // Mark the owning local captured.
    if let Some(l) = states[level].locals.iter_mut().rev().find(|l| l.name == name) {
        l.captured = true;
    }
    // Build/reuse the upvalue chain from level+1 up to top.
    let mut idx = add_upval(&mut states[level + 1], name, Upval::ParentLocal(reg));
    for lvl in (level + 2)..=top {
        idx = add_upval(&mut states[lvl], name, Upval::ParentUpval(idx));
    }
    Var::Upval(idx)
}

fn add_upval(fs: &mut FuncState, name: &str, uv: Upval) -> u16 {
    if let Some(pos) = fs.upval_names.iter().position(|n| n == name) {
        return pos as u16;
    }
    fs.proto.upvals.push(uv);
    fs.upval_names.push(name.to_string());
    (fs.proto.upvals.len() - 1) as u16
}

// ---- statements -----------------------------------------------------------

fn compile_block(states: &mut Vec<FuncState>, block: &Block) -> Result<(), String> {
    let previous=states.last().unwrap().source_line;
    for stat in block {
        compile_stat(states, stat)?;
    }
    states.last_mut().unwrap().source_line=previous;
    Ok(())
}

/// Compile a block in a fresh lexical scope, emitting any CloseUpvals on exit.
fn scoped_block(states: &mut Vec<FuncState>, block: &Block) -> Result<(), String> {
    states.last_mut().unwrap().enter_scope();
    compile_block(states, block)?;
    let mut close = Vec::new();
    states.last_mut().unwrap().leave_scope(&mut close);
    for insn in close {
        emit(states, insn);
    }
    Ok(())
}

fn compile_stat(states: &mut Vec<FuncState>, stat: &Stat) -> Result<(), String> {
    match stat {
        Stat::Line(line)=>states.last_mut().unwrap().source_line=if *line==0 {None}else{Some(*line)},
        Stat::Local(names, exprs) => {
            let base = states.last().unwrap().free;
            values_into(states, exprs, base, names.len() as u16)?;
            for (i, name) in names.iter().enumerate() {
                states.last_mut().unwrap().declare_local(name, base + i as u16);
            }
        }
        Stat::LocalFunction(name, func) => {
            // Declare the local first so the body can recurse.
            let reg = states.last_mut().unwrap().reserve();
            states.last_mut().unwrap().declare_local(name, reg);
            compile_closure(states, func, reg)?;
        }
        Stat::FunctionDecl { path, method, func } => {
            let tmp = states.last().unwrap().free;
            compile_closure(states, func, tmp)?;
            states.last_mut().unwrap().free = tmp + 1;
            // Store into path (a.b.c) with optional :method.
            assign_function_target(states, path, method, tmp)?;
            states.last_mut().unwrap().free = tmp;
        }
        Stat::Assign(targets, values) => compile_assign(states, targets, values)?,
        Stat::CompoundAssign { target, op, value } => {
            compile_compound_assign(states,target,op,value)?;
        }
        Stat::Call(expr) => {
            let base = states.last().unwrap().free;
            compile_multi_nres(states, expr, base, 0)?; // discard results
            states.last_mut().unwrap().free = base;
        }
        Stat::Do(body) => scoped_block(states, body)?,
        Stat::Return(exprs) => compile_return(states, exprs)?,
        Stat::Break => {
            close_loop_jump(states,false)?;
            let j = emit(states, Insn::Jmp { target: 0 });
            states.last_mut().unwrap().loops.last_mut().ok_or("break outside loop")?.breaks.push(j);
        }
        Stat::Continue => {
            close_loop_jump(states,true)?;
            let j = emit(states, Insn::Jmp { target: 0 });
            states.last_mut().unwrap().loops.last_mut().ok_or("continue outside loop")?.continues.push(j);
        }
        Stat::If { arms, else_body } => compile_if(states, arms, else_body)?,
        Stat::While { cond, body } => compile_while(states, cond, body)?,
        Stat::Repeat { body, cond } => compile_repeat(states, body, cond)?,
        Stat::NumericFor { var, start, end, step, body } => {
            compile_numeric_for(states, var, start, end, step.as_ref(), body)?
        }
        Stat::GenericFor { vars, exprs, body } => compile_generic_for(states, vars, exprs, body)?,
    }
    Ok(())
}

fn assign_function_target(
    states: &mut Vec<FuncState>,
    path: &[String],
    method: &Option<String>,
    value_reg: Reg,
) -> Result<(), String> {
    if path.len() == 1 && method.is_none() {
        return store_var(states, &path[0], value_reg);
    }
    // Resolve the base, then walk fields.
    // Function declarations need a second temporary for the target table.
    // Reserve it even when no later expression raises the register high-water
    // mark; otherwise a declaration at the end of a scope addresses past it.
    let obj = states.last_mut().unwrap().reserve();
    load_var(states, &path[0], obj)?;
    for seg in &path[1..path.len() - if method.is_some() { 0 } else { 1 }] {
        let name = states.last_mut().unwrap().const_index(Const::Str(seg.as_bytes().to_vec()));
        emit(states, Insn::GetField { dst: obj, tbl: obj, name });
    }
    let last_name = match method {
        Some(m) => m.clone(),
        None => path[path.len() - 1].clone(),
    };
    let name_k = states.last_mut().unwrap().const_index(Const::Str(last_name.as_bytes().to_vec()));
    emit(states, Insn::SetField { tbl: obj, name: name_k, val: value_reg });
    states.last_mut().unwrap().free = obj;
    Ok(())
}

fn compile_compound_assign(states:&mut Vec<FuncState>,target:&Expr,op:&str,value:&Expr)->Result<(),String> {
    let base=states.last().unwrap().free;
    // Retain the address before reading or evaluating the RHS. A table/key
    // expression (and its side effects) is evaluated exactly once.
    let mut address=None;
    let left=match target {
        Expr::Name(n)=>{
            if op!=".." && inert_operand(states,value) {
                if let Some(r)=states.last().unwrap().find_local(n){r}else{expr_any(states,target)?}
            }else{expr_any(states,target)?}
        },
        Expr::Field(object,name)=>{
            let tbl=expr_any(states,object)?;
            let k=states.last_mut().unwrap().const_index(Const::Str(name.as_bytes().to_vec()));
            let dst=states.last_mut().unwrap().reserve();
            emit(states,Insn::GetField{dst,tbl,name:k});
            address=Some((tbl,None,Some(k)));dst
        },
        Expr::Index(object,index)=>{
            let tbl=expr_any(states,object)?;let key=expr_any(states,index)?;
            let dst=states.last_mut().unwrap().reserve();
            emit(states,Insn::GetIndex{dst,tbl,key});
            address=Some((tbl,Some(key),None));dst
        },
        _=>return Err("invalid compound-assignment target".into()),
    };
    let rhs=expr_any(states,value)?;
    if op==".." {emit(states,Insn::Concat{dst:left,start:left,end:rhs});}
    else {emit(states,Insn::Binop{op:bin_op(op)?,dst:left,lhs:left,rhs});}
    match address {
        Some((tbl,Some(key),_))=>{emit(states,Insn::SetIndex{tbl,key,val:left});},
        Some((tbl,_,Some(name)))=>{emit(states,Insn::SetField{tbl,name,val:left});},
        _=>{let Expr::Name(name)=target else{unreachable!()};store_var(states,name,left)?;},
    }
    states.last_mut().unwrap().free=base;Ok(())
}

fn compile_assign(states: &mut Vec<FuncState>, targets: &[Expr], values: &[Expr]) -> Result<(), String> {
    // Evaluate RHS into a contiguous temp block, then store into each target.
    let base = states.last().unwrap().free;
    values_into(states, values, base, targets.len() as u16)?;
    // Store right-to-left so overlapping registers behave; targets are simple.
    for (i, target) in targets.iter().enumerate() {
        let val_reg = base + i as u16;
        match target {
            Expr::Name(name) => store_var(states, name, val_reg)?,
            Expr::Field(obj, field) => {
                let t = states.last().unwrap().free;
                let obj_r = expr_any(states, obj)?;
                let name_k = states.last_mut().unwrap().const_index(Const::Str(field.as_bytes().to_vec()));
                emit(states, Insn::SetField { tbl: obj_r, name: name_k, val: val_reg });
                states.last_mut().unwrap().free = t;
            }
            Expr::Index(obj, key) => {
                let t = states.last().unwrap().free;
                let obj_r = expr_any(states, obj)?;
                let key_r = expr_any(states, key)?;
                emit(states, Insn::SetIndex { tbl: obj_r, key: key_r, val: val_reg });
                states.last_mut().unwrap().free = t;
            }
            _ => return Err("invalid assignment target".into()),
        }
    }
    states.last_mut().unwrap().free = base;
    Ok(())
}

fn store_var(states: &mut Vec<FuncState>, name: &str, val_reg: Reg) -> Result<(), String> {
    match resolve(states, name) {
        Var::Local(reg) => {
            if reg != val_reg {
                emit(states, Insn::Move { dst: reg, src: val_reg });
            }
        }
        Var::Upval(up) => {
            emit(states, Insn::SetUpval { up, src: val_reg });
        }
        Var::Global(name_k) => {
            emit(states, Insn::SetGlobal { name: name_k, src: val_reg });
        }
    }
    Ok(())
}

fn load_var(states: &mut Vec<FuncState>, name: &str, dst: Reg) -> Result<(), String> {
    match resolve(states, name) {
        Var::Local(reg) => {
            if reg != dst {
                emit(states, Insn::Move { dst, src: reg });
            }
        }
        Var::Upval(up) => {
            emit(states, Insn::GetUpval { dst, up });
        }
        Var::Global(name_k) => {
            emit(states, Insn::GetGlobal { dst, name: name_k });
        }
    }
    Ok(())
}

fn compile_return(states: &mut Vec<FuncState>, exprs: &[Expr]) -> Result<(), String> {
    if exprs.is_empty() {
        emit(states, Insn::Return { start: 0, count: 0 });
        return Ok(());
    }
    let base = states.last().unwrap().free;
    let (count, multi) = eval_list_to_top(states, exprs, base)?;
    let n = if multi { MULTI } else { count };
    emit(states, Insn::Return { start: base, count: n });
    states.last_mut().unwrap().free = base;
    Ok(())
}

fn compile_if(states: &mut Vec<FuncState>, arms: &[(Expr, Block)], else_body: &Option<Block>) -> Result<(), String> {
    let mut end_jumps = Vec::new();
    for (cond, body) in arms {
        let cr = states.last().unwrap().free;
        expr_to(states, cond, cr)?;
        states.last_mut().unwrap().free = cr; // condition temp released after test
        let skip = emit(states, Insn::TestJmp { src: cr, want: false, target: 0 });
        scoped_block(states, body)?;
        end_jumps.push(emit(states, Insn::Jmp { target: 0 }));
        patch_to_here(states, skip);
    }
    if let Some(body) = else_body {
        scoped_block(states, body)?;
    }
    for j in end_jumps {
        patch_to_here(states, j);
    }
    Ok(())
}

fn close_loop_jump(states:&mut Vec<FuncState>,is_continue:bool)->Result<(),String> {
    let fs=states.last().unwrap();let lp=fs.loops.last().ok_or("loop jump outside loop")?;
    let base=if is_continue {
        if let Some(depth)=lp.repeat_depth {fs.scopes.get(depth).map(|s|s.base)}else{Some(lp.base)}
    }else{Some(lp.base)};
    if let Some(base)=base {
        if fs.locals.iter().any(|l|l.reg>=base && l.captured) {emit(states,Insn::CloseUpvals{from:base});}
    }
    Ok(())
}

fn compile_while(states: &mut Vec<FuncState>, cond: &Expr, body: &Block) -> Result<(), String> {
    let start = here(states);
    let cr = states.last().unwrap().free;
    expr_to(states,cond,cr)?;
    states.last_mut().unwrap().free=cr;
    let exit=emit(states,Insn::TestJmp{src:cr,want:false,target:0});
    states.last_mut().unwrap().loops.push(Loop { base:cr,repeat_depth:None,breaks: vec![], continues: vec![] });
    scoped_block(states, body)?;
    let lp = states.last_mut().unwrap().loops.pop().unwrap();
    for j in &lp.continues {
        patch(states, *j, start);
    }
    emit(states, Insn::Jmp { target: start });
    patch_to_here(states,exit);
    for j in lp.breaks {
        patch_to_here(states, j);
    }
    Ok(())
}

fn compile_repeat(states: &mut Vec<FuncState>, body: &Block, cond: &Expr) -> Result<(), String> {
    let start = here(states);
    let base=states.last().unwrap().free;let depth=states.last().unwrap().scopes.len()+1;
    states.last_mut().unwrap().loops.push(Loop { base,repeat_depth:Some(depth),breaks: vec![], continues: vec![] });
    // repeat's body and until-condition share one scope (locals visible in cond).
    states.last_mut().unwrap().enter_scope();
    compile_block(states, body)?;
    let cond_at = here(states);
    let cr = states.last().unwrap().free;
    expr_to(states, cond, cr)?;
    let mut close = Vec::new();
    states.last_mut().unwrap().leave_scope(&mut close);
    for insn in close {
        emit(states, insn);
    }
    // Each iteration owns its captured body locals. Close after evaluating
    // `until`, before either leaving or reusing the slots in the next iteration.
    emit(states, Insn::TestJmp { src: cr, want: false, target: start });
    let lp = states.last_mut().unwrap().loops.pop().unwrap();
    for j in lp.continues {
        patch(states, j, cond_at);
    }
    for j in lp.breaks {
        patch_to_here(states, j);
    }
    Ok(())
}

fn compile_numeric_for(
    states: &mut Vec<FuncState>,
    var: &str,
    start: &Expr,
    end: &Expr,
    step: Option<&Expr>,
    body: &Block,
) -> Result<(), String> {
    let base = states.last().unwrap().free;
    expr_to(states, start, base)?;
    states.last_mut().unwrap().free = base + 1;
    expr_to(states, end, base + 1)?;
    states.last_mut().unwrap().free = base + 2;
    match step {
        Some(s) => expr_to(states, s, base + 2)?,
        None => {
            let k = states.last_mut().unwrap().const_index(Const::Num(1.0));
            emit(states, Insn::LoadK { dst: base + 2, k });
        }
    }
    // Reserve control slots (init/limit/step) + the visible loop variable.
    states.last_mut().unwrap().free = base + 4;
    if base + 4 > states.last().unwrap().proto.num_regs {
        states.last_mut().unwrap().proto.num_regs = base + 4;
    }
    let prep = emit(states, Insn::ForPrep { base, target: 0 });
    let body_start = here(states);
    states.last_mut().unwrap().enter_scope();
    states.last_mut().unwrap().declare_local(var, base + 3);
    states.last_mut().unwrap().loops.push(Loop { base:base+3,repeat_depth:None,breaks: vec![], continues: vec![] });
    compile_block(states, body)?;
    if states.last().unwrap().locals.iter().any(|l|l.reg==base+3 && l.captured) {emit(states,Insn::CloseUpvals{from:base+3});}
    let mut close = Vec::new();
    states.last_mut().unwrap().leave_scope(&mut close);
    for insn in close {
        emit(states, insn);
    }
    let lp = states.last_mut().unwrap().loops.pop().unwrap();
    let loop_at = here(states);
    for j in lp.continues {
        patch(states, j, loop_at);
    }
    emit(states, Insn::ForLoop { base, target: body_start });
    patch(states, prep, loop_at);
    for j in lp.breaks {
        patch_to_here(states, j);
    }
    states.last_mut().unwrap().free = base;
    Ok(())
}

fn compile_generic_for(
    states: &mut Vec<FuncState>,
    vars: &[String],
    exprs: &[Expr],
    body: &Block,
) -> Result<(), String> {
    let base = states.last().unwrap().free;
    values_into(states, exprs, base, 3)?; // iterator, state, control
    let nvars = vars.len() as u16;
    // Reserve the result/loop-variable slots base+3 .. base+3+nvars.
    states.last_mut().unwrap().free = base + 3 + nvars;
    if base + 3 + nvars > states.last().unwrap().proto.num_regs {
        states.last_mut().unwrap().proto.num_regs = base + 3 + nvars;
    }
    let goto_call = emit(states, Insn::Jmp { target: 0 });
    let body_start = here(states);
    states.last_mut().unwrap().enter_scope();
    for (i, v) in vars.iter().enumerate() {
        states.last_mut().unwrap().declare_local(v, base + 3 + i as u16);
    }
    states.last_mut().unwrap().loops.push(Loop { base:base+3,repeat_depth:None,breaks: vec![], continues: vec![] });
    compile_block(states, body)?;
    if states.last().unwrap().locals.iter().any(|l|l.reg>=base+3 && l.reg<base+3+nvars && l.captured) {emit(states,Insn::CloseUpvals{from:base+3});}
    let mut close = Vec::new();
    states.last_mut().unwrap().leave_scope(&mut close);
    for insn in close {
        emit(states, insn);
    }
    let lp = states.last_mut().unwrap().loops.pop().unwrap();
    let call_at = here(states);
    for j in lp.continues {
        patch(states, j, call_at);
    }
    emit(states, Insn::TForCall { base, nvars });
    emit(states, Insn::TForLoop { base, target: body_start });
    patch(states, goto_call, call_at);
    for j in lp.breaks {
        patch_to_here(states, j);
    }
    states.last_mut().unwrap().free = base;
    Ok(())
}

// ---- closures -------------------------------------------------------------

fn compile_closure(states: &mut Vec<FuncState>, func: &Func, dst: Reg) -> Result<(), String> {
    let (idx, _) = lower_func_proto(states, func)?;
    let parent = states.last_mut().unwrap();
    parent.emit(Insn::Closure { dst, idx });
    if dst + 1 > parent.proto.num_regs {
        parent.proto.num_regs = dst + 1;
    }
    Ok(())
}

/// Lower a function body into a child proto appended to the current proto's
/// `protos`, without emitting the closure instruction. Returns the child index
/// and the names it captured, in upvalue order (used by raw packs).
fn lower_func_proto(states: &mut Vec<FuncState>, func: &Func) -> Result<(u32, Vec<String>), String> {
    let mut child = FuncState::new(func.params.len() as u8, func.is_vararg);
    child.debug_name=func.debug_name.clone();
    states.push(child);
    {
        let fs = states.last_mut().unwrap();
        fs.free = func.params.len() as u16;
        fs.proto.num_regs = fs.free;
        fs.enter_scope();
        for (i, p) in func.params.iter().enumerate() {
            fs.declare_local(p, i as u16);
        }
    }
    compile_block(states, &func.body)?;
    emit(states, Insn::Return { start: 0, count: 0 });
    let mut close = Vec::new();
    states.last_mut().unwrap().leave_scope(&mut close);
    // (close at function end is unnecessary; upvalues die with the frame)
    let child = states.pop().unwrap();
    let upval_names = child.upval_names;
    let parent = states.last_mut().unwrap();
    let idx = parent.proto.protos.len() as u32;
    parent.proto.protos.push(child.proto);
    Ok((idx, upval_names))
}

// ---- expression value lists ----------------------------------------------

/// Evaluate `exprs` into `base..`, producing exactly `want` values (padding
/// with nil / truncating). Used by local decls, assignments and generic-for.
fn values_into(states: &mut Vec<FuncState>, exprs: &[Expr], base: Reg, want: u16) -> Result<(), String> {
    states.last_mut().unwrap().free = base;
    if exprs.is_empty() {
        for i in 0..want {
            emit(states, Insn::LoadNil { dst: base + i });
        }
        states.last_mut().unwrap().free = base + want;
        ensure_regs(states, base + want);
        return Ok(());
    }
    let n = exprs.len();
    for (i, e) in exprs.iter().enumerate() {
        let is_last = i == n - 1;
        let slot = base + i as u16;
        if is_last {
            if (i as u16) < want {
                let need = want - i as u16;
                if e.is_multi() {
                    compile_multi_nres(states, e, slot, need)?;
                } else {
                    expr_to(states, e, slot)?;
                    for r in (i as u16 + 1)..want {
                        emit(states, Insn::LoadNil { dst: base + r });
                    }
                }
            } else {
                // Beyond `want`: evaluate for side effects, discard.
                let t = states.last().unwrap().free;
                if e.is_multi() {
                    compile_multi_nres(states, e, t, 0)?;
                } else {
                    expr_any(states, e)?;
                }
                states.last_mut().unwrap().free = t;
            }
        } else if (i as u16) < want {
            expr_to(states, e, slot)?;
            states.last_mut().unwrap().free = slot + 1;
        } else {
            let t = states.last().unwrap().free;
            expr_any(states, e)?;
            states.last_mut().unwrap().free = t;
        }
    }
    states.last_mut().unwrap().free = base + want;
    ensure_regs(states, base + want);
    Ok(())
}

/// Evaluate `exprs` into `base..` leaving a possible multi tail extended to
/// top. Returns (fixed count before tail, whether the tail is multi). Used by
/// call arguments, returns and table list tails.
fn eval_list_to_top(states: &mut Vec<FuncState>, exprs: &[Expr], base: Reg) -> Result<(u16, bool), String> {
    states.last_mut().unwrap().free = base;
    if exprs.is_empty() {
        return Ok((0, false));
    }
    let n = exprs.len();
    for e in &exprs[..n - 1] {
        let slot = states.last().unwrap().free;
        expr_to(states, e, slot)?;
        states.last_mut().unwrap().free = slot + 1;
    }
    let last = &exprs[n - 1];
    let slot = states.last().unwrap().free;
    if last.is_multi() {
        compile_multi_nres(states, last, slot, MULTI)?;
        Ok(((n - 1) as u16, true))
    } else {
        expr_to(states, last, slot)?;
        states.last_mut().unwrap().free = slot + 1;
        Ok((n as u16, false))
    }
}

/// Evaluate a multi-valued expression producing `nres` results at `dst`
/// (`MULTI` for "all", which sets top). Non-multi expressions are evaluated
/// once and padded with nil.
fn compile_multi_nres(states: &mut Vec<FuncState>, e: &Expr, dst: Reg, nres: u16) -> Result<(), String> {
    states.last_mut().unwrap().free = dst;
    match e {
        // Macro calls produce a single value; let them fall through to the
        // generic single-value path (which routes through `expr_any`).
        Expr::Call(f, args) if macros::as_macro_call(e).is_none() => {
            compile_call(states, f, args, None, dst, nres)?;
        }
        Expr::Method(obj, name, args) => {
            compile_call(states, obj, args, Some(name.clone()), dst, nres)?;
        }
        Expr::Vararg => {
            // Even an open-ended or discarded result needs a valid base
            // register for operand mapping before its runtime count is known.
            ensure_regs(states, dst + 1);
            emit(states, Insn::Vararg { dst, want: nres });
            if nres != MULTI {
                ensure_regs(states, dst + nres);
                states.last_mut().unwrap().free = dst + nres;
            } else {
                states.last_mut().unwrap().free = dst;
            }
        }
        _ => {
            expr_to(states, e, dst)?;
            if nres != MULTI {
                for r in 1..nres {
                    emit(states, Insn::LoadNil { dst: dst + r });
                }
                states.last_mut().unwrap().free = dst + nres.max(1);
            }
        }
    }
    Ok(())
}

fn compile_call(
    states: &mut Vec<FuncState>,
    callee: &Expr,
    args: &[Expr],
    method: Option<String>,
    base: Reg,
    nres: u16,
) -> Result<(), String> {
    states.last_mut().unwrap().free = base;
    let argstart;
    if let Some(m) = method {
        // SELF already copies its receiver into the call window. A local
        // receiver needs no preceding temporary MOVE.
        let obj_r=match callee {Expr::Name(n)=>states.last().unwrap().find_local(n),_=>None};
        let obj_r=if let Some(r)=obj_r {r}else{expr_any(states,callee)?};
        let name_k = states.last_mut().unwrap().const_index(Const::Str(m.as_bytes().to_vec()));
        emit(states, Insn::SelfOp { dst: base, obj: obj_r, name: name_k });
        states.last_mut().unwrap().free = base + 2;
        ensure_regs(states, base + 2);
        argstart = base + 2;
    } else {
        let f_r = expr_any(states, callee)?;
        debug_assert_eq!(f_r, base);
        let info=match callee {
            Expr::Field(obj,field)=>field=="info" && matches!(&**obj,Expr::Name(n) if n=="debug"),
            Expr::Index(obj,key)=>matches!(&**obj,Expr::Name(n) if n=="debug") && matches!(&**key,Expr::Str(s) if s==b"info"),
            _=>false,
        };
        if info {
            if let Some(name)=states.last().unwrap().debug_name.clone() {
                let name=states.last_mut().unwrap().const_index(Const::Str(name.into_bytes()));
                emit(states,Insn::DebugInfo{dst:base,name});
            }
        }
        states.last_mut().unwrap().free = base + 1;
        argstart = base + 1;
    }
    let (count, multi) = eval_list_to_top(states, args, argstart)?;
    // `nargs` counts every register after `func`, which for a method call
    // includes the implicit `self` placed at base+1 by SelfOp.
    let nargs = if multi { MULTI } else { (argstart - base - 1) + count };
    emit(states, Insn::Call { func: base, nargs, nres });
    if nres == MULTI {
        states.last_mut().unwrap().free = base;
    } else {
        ensure_regs(states, base + nres);
        states.last_mut().unwrap().free = base + nres;
    }
    Ok(())
}

// ---- expressions ----------------------------------------------------------

fn ensure_regs(states: &mut [FuncState], upto: Reg) {
    let fs = states.last_mut().unwrap();
    if upto > fs.proto.num_regs {
        fs.proto.num_regs = upto;
    }
}

/// Compile `e` so its single value ends up in register `dst`.
fn expr_to(states: &mut Vec<FuncState>, e: &Expr, dst: Reg) -> Result<(), String> {
    if states.last().unwrap().free == dst {
        let r = expr_any(states, e)?;
        debug_assert_eq!(r, dst);
        return Ok(());
    }
    if let Expr::Binop(op,a,b)=e {
        if !matches!(op.as_str(),"and"|"or"|"..") && literal_number(e).is_none() {
            return binary_to(states,op,a,b,dst);
        }
    }
    let r = expr_any(states, e)?;
    if r != dst {
        emit(states, Insn::Move { dst, src: r });
    }
    states.last_mut().unwrap().free = r; // release the temp
    Ok(())
}

/// Compile `e` into a freshly reserved register at the top; return it.
fn expr_any(states: &mut Vec<FuncState>, e: &Expr) -> Result<Reg, String> {
    if let Some((name, args)) = macros::as_macro_call(e) {
        return lower_macro(states, name, args);
    }
    // Fold only literal arithmetic, before allocating temporary registers.
    // The result still enters the ordinary encrypted constant pool. Never
    // propagate through variables, calls or protected constant macros.
    if matches!(e,Expr::Binop(..)|Expr::Unop(..)|Expr::Paren(..)) {
        if let Some(value)=literal_number(e) {
            return expr_any(states,&Expr::Num(value));
        }
    }
    match e {
        Expr::Name(name) if macros::is_macro_name(name) && name!="LF_RANDOM" => {
            Err(format!("{name} is a macro and must be called with arguments"))
        }
        Expr::Nil => {
            let r = states.last_mut().unwrap().reserve();
            emit(states, Insn::LoadNil { dst: r });
            Ok(r)
        }
        Expr::Bool(b) => {
            let r = states.last_mut().unwrap().reserve();
            emit(states, Insn::LoadBool { dst: r, val: *b });
            Ok(r)
        }
        Expr::Num(n) => {
            let k = states.last_mut().unwrap().const_index(Const::Num(*n));
            let r = states.last_mut().unwrap().reserve();
            emit(states, Insn::LoadK { dst: r, k });
            Ok(r)
        }
        Expr::Str(s) => {
            let k = states.last_mut().unwrap().const_index(Const::Str(s.clone()));
            let r = states.last_mut().unwrap().reserve();
            emit(states, Insn::LoadK { dst: r, k });
            Ok(r)
        }
        Expr::Vararg => {
            let r = states.last_mut().unwrap().reserve();
            emit(states, Insn::Vararg { dst: r, want: 1 });
            Ok(r)
        }
        Expr::Name(name) => {
            let r = states.last_mut().unwrap().reserve();
            load_var(states, name, r)?;
            Ok(r)
        }
        Expr::Paren(inner) => expr_any(states, inner),
        Expr::Field(obj, field) => {
            let r = expr_any(states, obj)?;
            let name_k = states.last_mut().unwrap().const_index(Const::Str(field.as_bytes().to_vec()));
            emit(states, Insn::GetField { dst: r, tbl: r, name: name_k });
            states.last_mut().unwrap().free = r + 1;
            Ok(r)
        }
        Expr::Index(obj, key) => {
            let r = expr_any(states, obj)?;
            let k = expr_any(states, key)?;
            emit(states, Insn::GetIndex { dst: r, tbl: r, key: k });
            states.last_mut().unwrap().free = r + 1;
            Ok(r)
        }
        Expr::Call(f, args) => {
            let base = states.last().unwrap().free;
            compile_call(states, f, args, None, base, 1)?;
            Ok(base)
        }
        Expr::Method(obj, name, args) => {
            let base = states.last().unwrap().free;
            compile_call(states, obj, args, Some(name.clone()), base, 1)?;
            Ok(base)
        }
        Expr::Table(items) => compile_table(states, items),
        Expr::Unop(op, operand) => {
            let r = expr_any(states, operand)?;
            let op = match op.as_str() {
                "-" => UnOp::Neg,
                "not" => UnOp::Not,
                "#" => UnOp::Len,
                other => return Err(format!("bad unary op {other}")),
            };
            emit(states, Insn::Unop { op, dst: r, src: r });
            states.last_mut().unwrap().free = r + 1;
            Ok(r)
        }
        Expr::Binop(op, a, b) if op == "and" || op == "or" => compile_and_or(states, op, a, b),
        Expr::Binop(op, a, b) if op == ".." => {
            let r = expr_any(states, a)?;
            let r2 = expr_any(states, b)?;
            debug_assert_eq!(r2, r + 1);
            emit(states, Insn::Concat { dst: r, start: r, end: r2 });
            states.last_mut().unwrap().free = r + 1;
            Ok(r)
        }
        Expr::Binop(op, a, b) => {
            let r=states.last().unwrap().free;
            binary_to(states,op,a,b,r)?;
            states.last_mut().unwrap().free=r+1;
            Ok(r)
        }
        Expr::IfElse { cond, then_, else_ } => {
            let result = states.last().unwrap().free;
            expr_to(states, cond, result)?;
            let skip = emit(states, Insn::TestJmp { src: result, want: false, target: 0 });
            states.last_mut().unwrap().free = result;
            expr_to(states, then_, result)?;
            states.last_mut().unwrap().free = result + 1;
            let done = emit(states, Insn::Jmp { target: 0 });
            patch_to_here(states, skip);
            states.last_mut().unwrap().free = result;
            expr_to(states, else_, result)?;
            states.last_mut().unwrap().free = result + 1;
            patch_to_here(states, done);
            Ok(result)
        }
        Expr::IfLet{name,value,then_,else_}=>{
            let result=states.last_mut().unwrap().reserve();
            states.last_mut().unwrap().enter_scope();
            let binding=expr_any(states,value)?;
            states.last_mut().unwrap().declare_local(name,binding);
            let skip=emit(states,Insn::TestJmp{src:binding,want:false,target:0});
            expr_to(states,then_,result)?;
            let mut close=Vec::new();states.last_mut().unwrap().leave_scope(&mut close);
            for i in close {emit(states,i);}
            let done=emit(states,Insn::Jmp{target:0});patch_to_here(states,skip);
            expr_to(states,else_,result)?;
            states.last_mut().unwrap().free=result+1;patch_to_here(states,done);Ok(result)
        }
        Expr::Function(func) => {
            let r = states.last_mut().unwrap().reserve();
            compile_closure(states, func, r)?;
            Ok(r)
        }
    }
}

fn local_operand(states:&[FuncState],e:&Expr)->Option<Reg> {
    match e {Expr::Name(n)=>states.last()?.find_local(n),Expr::Paren(e)=>local_operand(states,e),_=>None}
}

#[cfg(test)]
mod modern_binding_tests {
    #[test]
    fn large_constant_index_preserves_kind_bits_and_first_use_order() {
        use crate::ir::Const;
        let mut values=(0..80).map(|i|Const::Str(format!("literal-{i}").into_bytes())).collect::<Vec<_>>();
        values.extend([Const::Nil,Const::Bool(false),Const::Bool(true),Const::Num(0.0),Const::Num(-0.0),Const::EncNum(0.0),Const::EncNum(-0.0),Const::Num(f64::from_bits(0x7ff8000000000001)),Const::Num(f64::from_bits(0x7ff8000000000002)),Const::EncNum(f64::from_bits(0x7ff8000000000001)),Const::Str(b"same".to_vec()),Const::EncStr(b"same".to_vec())]);
        let repeated=values.iter().rev().cloned().collect::<Vec<_>>();values.extend(repeated);
        let mut oracle=Vec::new();let mut state=super::FuncState::new(0,false);
        for c in values {
            let expected=oracle.iter().position(|v|match(v,&c){(Const::Num(a),Const::Num(b))|(Const::EncNum(a),Const::EncNum(b))=>a.to_bits()==b.to_bits(),_=>v==&c}).unwrap_or_else(||{oracle.push(c.clone());oracle.len()-1});
            assert_eq!(state.const_index(c),expected as u32);
        }
        assert!(state.constant_lookup.is_some());assert_eq!(state.proto.consts.len(),oracle.len());
        let mut small=super::FuncState::new(0,false);small.const_index(Const::Num(1.0));assert!(small.constant_lookup.is_none());
    }
    #[test]
    fn constant_hash_collisions_still_compare_exact_values() {
        use crate::ir::Const;
        let mut state=super::FuncState::new(0,false);
        for i in 0..32 {state.const_index(Const::Num(i as f64));}
        let target=Const::EncStr(b"collision probe".to_vec());
        state.constant_lookup=Some(std::collections::HashMap::from([(super::constant_hash(&target),vec![0])]));
        assert_eq!(state.const_index(target.clone()),32);assert_eq!(state.const_index(target),32);
        assert_eq!(state.proto.consts.len(),33);
    }
    #[test]
    fn captures_scopes_and_loop_jumps() {
        for (source,expected) in [
            ("local x=8;print(if local x=nil then x else x);if local x=nil then print(0) elseif const x=x then print(x) end;print(x)",vec!["8","8","8"]),
            ("local i=0;local f={};while const x=(i<3 and i or nil) do i+=1;f[i]=function()return x end;continue end;print(f[1](),f[2](),f[3]())",vec!["0\t1\t2"]),
            ("local f={};for i=1,3 do f[i]=function()return i end;continue end;print(f[1](),f[2](),f[3]())",vec!["1\t2\t3"]),
            ("local i=0;local f={};while true do local x=i;f[i+1]=function()return x end;i+=1;if i==2 then break end end;local x=99;print(f[1](),f[2]())",vec!["0\t1"]),
            ("local x=9;local f=if const x=7 then function()return x end else function()return x end;print(f(),x)",vec!["7\t9"]),
            ("local i=0;local f={};repeat local x=i;f[i+1]=function()return x end;i+=1;continue until i==3;print(f[1](),f[2](),f[3]())",vec!["0\t1\t2"]),
        ] {
            let p=super::lower(&crate::parser::parse(source).unwrap()).unwrap();
            assert_eq!(crate::vm_ref::run(&p).unwrap(),expected,"{source}");
        }
    }
    #[test]
    fn bound_expressions_have_no_synthetic_function_call() {
        let p=super::lower(&crate::parser::parse("local a=nil;return if local x=a then x else 7").unwrap()).unwrap();
        assert!(p.protos.is_empty());
        assert!(!p.code.iter().any(|i|matches!(i,crate::ir::Insn::Call{..}|crate::ir::Insn::Closure{..})));
        let p=super::lower(&crate::parser::parse("while true do break end").unwrap()).unwrap();
        assert!(p.code.iter().any(|i|matches!(i,crate::ir::Insn::LoadBool{val:true,..})));
        assert!(p.code.iter().any(|i|matches!(i,crate::ir::Insn::TestJmp{want:false,..})));
    }
}

fn inert_operand(states:&[FuncState],e:&Expr)->bool {
    match e {
        Expr::Num(_)|Expr::Nil|Expr::Bool(_)|Expr::Str(_)=>true,
        Expr::Paren(e)=>inert_operand(states,e),
        _=>local_operand(states,e).is_some(),
    }
}

fn binary_to(states:&mut Vec<FuncState>,op:&str,a:&Expr,b:&Expr,dst:Reg)->Result<(),String> {
    let base=states.last().unwrap().free;
    // Snapshot the left value whenever evaluation of the right could invoke
    // guest code (calls, indexing, globals or operators with metamethods).
    let lhs=if inert_operand(states,b) {local_operand(states,a)} else {None};
    let lhs=if let Some(r)=lhs {r}else{expr_any(states,a)?};
    let rhs=if let Some(r)=local_operand(states,b) {r}else{expr_any(states,b)?};
    emit(states,Insn::Binop{op:bin_op(op)?,dst,lhs,rhs});
    ensure_regs(states,dst+1);
    states.last_mut().unwrap().free=base;
    Ok(())
}

pub(crate) fn literal_number(e:&Expr)->Option<f64> {
    let value=match e {
        Expr::Num(n)=>*n,
        Expr::Paren(e)=>return literal_number(e),
        Expr::Unop(op,e) if op=="-"=>-literal_number(e)?,
        Expr::Binop(op,a,b)=>{
            let a=literal_number(a)?;let b=literal_number(b)?;
            match op.as_str() {
                "+"=>a+b,"-"=>a-b,"*"=>a*b,"/"=>a/b,
                // Overflow to infinity is exact. Leave finite powers to the
                // target's math library rather than changing rounding across
                // platforms or folding domain errors and NaN payloads.
                "^" if a>1.0 && b>0.0 && b.fract()==0.0 && b*a.log2()>1025.0 && a.powf(b)==f64::INFINITY=>f64::INFINITY,
                _=>return None,
            }
        },
        _=>return None,
    };
    if value.is_nan(){None}else{Some(value)}
}

/// Lower a recognized `LF_*` macro call into a single-value register.
fn lower_macro(states: &mut Vec<FuncState>, name: &str, args: &[Expr]) -> Result<Reg, String> {
    match macros::recognize(name, args)? {
        Macro::EncStr(bytes) => {
            let k = states.last_mut().unwrap().const_index(Const::EncStr(bytes));
            let r = states.last_mut().unwrap().reserve();
            emit(states, Insn::LoadK { dst: r, k });
            Ok(r)
        }
        Macro::EncNum(n) => {
            let k = states.last_mut().unwrap().const_index(Const::EncNum(n));
            let r = states.last_mut().unwrap().reserve();
            emit(states, Insn::LoadK { dst: r, k });
            Ok(r)
        }
        Macro::Crash => {
            expr_any(states,&macros::crash_call()?)
        }
        // Compatibility passthroughs just yield their function literal.
        Macro::Passthrough(func) => {
            let r = states.last_mut().unwrap().reserve();
            compile_closure(states, &func, r)?;
            Ok(r)
        }
        // Raw pack: build the child proto (so capture cells resolve exactly
        // like a normal closure, and the reference VM can still run it), then
        // register the pretty-printed visible Luau and emit a RawFunc that the
        // emitter wires to the capture cells.
        Macro::NoVirtualize(func) => {
            let (idx, captures) = lower_func_proto(states, &func)?;
            let raw = crate::pretty::raw_pack(&func, &captures)?;
            let pack = states[0].proto.raw_packs.len() as u32;
            states[0].proto.raw_packs.push(raw);
            let r = states.last_mut().unwrap().reserve();
            emit(states, Insn::RawFunc { dst: r, idx, pack });
            if r + 1 > states.last().unwrap().proto.num_regs {
                states.last_mut().unwrap().proto.num_regs = r + 1;
            }
            Ok(r)
        }
        Macro::NoVmVirtualize(func) => {
            let prepared=crate::source_native::prepare(func)?;
            // Reserve the result outside the private pool's lexical scope.
            let result=states.last_mut().unwrap().reserve();
            states.last_mut().unwrap().enter_scope();
            compile_stat(states,&Stat::Local(vec![prepared.pool_name],vec![prepared.pool]))?;
            let (idx,captures)=lower_func_proto(states,&prepared.function)?;
            let mut raw=crate::pretty::raw_pack(&prepared.function,&captures)?;
            raw.source_obfuscated=true;
            let original=std::mem::replace(&mut states.last_mut().unwrap().proto.protos[idx as usize],Proto::new());
            states.last_mut().unwrap().proto.protos[idx as usize]=crate::source_native::descriptor(original);
            let pack=states[0].proto.raw_packs.len()as u32;states[0].proto.raw_packs.push(raw);
            emit(states,Insn::RawFunc{dst:result,idx,pack});
            let mut close=Vec::new();states.last_mut().unwrap().leave_scope(&mut close);
            for ins in close {emit(states,ins);}
            states.last_mut().unwrap().free=result+1;
            Ok(result)
        }
        Macro::ProtectVirtualize(func) => {
            fn mark_hardened(p: &mut Proto) {
                p.hardened_layer = true;
                for child in &mut p.protos {
                    mark_hardened(child);
                }
            }
            let (idx, _) = lower_func_proto(states, &func)?;
            mark_hardened(&mut states.last_mut().unwrap().proto.protos[idx as usize]);
            let r = states.last_mut().unwrap().reserve();
            emit(states, Insn::Closure { dst: r, idx });
            if r + 1 > states.last().unwrap().proto.num_regs {
                states.last_mut().unwrap().proto.num_regs = r + 1;
            }
            Ok(r)
        }
        Macro::EncFunc { func, key, runtime_key } => {
            // `(runtime_key == key) and func or nil`: the correct key yields the
            // function, any other value yields nil.
            let cmp = Expr::Binop(
                "==".into(),
                Box::new(runtime_key),
                Box::new(Expr::Str(key)),
            );
            let select = Expr::Binop(
                "or".into(),
                Box::new(Expr::Binop(
                    "and".into(),
                    Box::new(cmp),
                    Box::new(Expr::Function(func)),
                )),
                Box::new(Expr::Nil),
            );
            expr_any(states, &select)
        }
    }
}

fn compile_and_or(states: &mut Vec<FuncState>, op: &str, a: &Expr, b: &Expr) -> Result<Reg, String> {
    let r = expr_any(states, a)?;
    // `and`: if a is falsy, keep a (skip b). `or`: if a truthy, keep a.
    let want = op == "or";
    let skip = emit(states, Insn::TestJmp { src: r, want, target: 0 });
    states.last_mut().unwrap().free = r;
    expr_to(states, b, r)?;
    states.last_mut().unwrap().free = r + 1;
    patch_to_here(states, skip);
    Ok(r)
}

fn compile_table(states: &mut Vec<FuncState>, items: &[TableItem]) -> Result<Reg, String> {
    let tbl = states.last_mut().unwrap().reserve();
    emit(states, Insn::NewTable { dst: tbl });
    let mut arr_index: u32 = 1;
    let n = items.len();
    for (i, item) in items.iter().enumerate() {
        match item {
            TableItem::Named(name, value) => {
                let t = states.last().unwrap().free;
                let vr = expr_any(states, value)?;
                let name_k = states.last_mut().unwrap().const_index(Const::Str(name.as_bytes().to_vec()));
                emit(states, Insn::SetField { tbl, name: name_k, val: vr });
                states.last_mut().unwrap().free = t;
            }
            TableItem::Keyed(key, value) => {
                let t = states.last().unwrap().free;
                let kr = expr_any(states, key)?;
                let vr = expr_any(states, value)?;
                emit(states, Insn::SetIndex { tbl, key: kr, val: vr });
                states.last_mut().unwrap().free = t;
            }
            TableItem::Positional(value) => {
                let is_last = i == n - 1;
                if is_last && value.is_multi() {
                    let start = states.last().unwrap().free;
                    compile_multi_nres(states, value, start, MULTI)?;
                    emit(states, Insn::SetList { tbl, start, count: MULTI, first_index: arr_index });
                    states.last_mut().unwrap().free = start;
                } else {
                    let t = states.last().unwrap().free;
                    let vr = expr_any(states, value)?;
                    let key_k = states.last_mut().unwrap().const_index(Const::Num(arr_index as f64));
                    // Use a numeric-keyed store so mixing with keyed items is correct.
                    let kr = states.last_mut().unwrap().reserve();
                    emit(states, Insn::LoadK { dst: kr, k: key_k });
                    emit(states, Insn::SetIndex { tbl, key: kr, val: vr });
                    states.last_mut().unwrap().free = t;
                    arr_index += 1;
                }
            }
        }
    }
    states.last_mut().unwrap().free = tbl + 1;
    Ok(tbl)
}

fn bin_op(op: &str) -> Result<BinOp, String> {
    Ok(match op {
        "+" => BinOp::Add,
        "-" => BinOp::Sub,
        "*" => BinOp::Mul,
        "/" => BinOp::Div,
        "//" => BinOp::IDiv,
        "%" => BinOp::Mod,
        "^" => BinOp::Pow,
        "==" => BinOp::Eq,
        "~=" => BinOp::Ne,
        "<" => BinOp::Lt,
        "<=" => BinOp::Le,
        ">" => BinOp::Gt,
        ">=" => BinOp::Ge,
        other => return Err(format!("bad binary op {other}")),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn multi_vararg_base_belongs_to_frame() {
        for source in [
            "local function f(...) return ... end;print(f(1,nil,3))",
            "local function f(a,b,c,d,e,f,g,h,...) return a,b,c,d,e,f,g,h,... end;print(f(1,2,3,4,5,6,7,8,9,nil))",
            "local function f(...) local a,b,c,d,e,f,g,h,i,j=...;return a,b,c,d,e,f,g,h,i,j end;print(f())",
        ] {
            let mut p=super::lower(&crate::parser::parse(source).unwrap()).unwrap();
            fn check(p:&crate::ir::Proto) {
                for ins in &p.code {
                    if let crate::ir::Insn::Vararg{dst,..}=ins {
                        assert!(*dst<p.num_regs,"{ins:?}; frame={}",p.num_regs);
                    }
                }
                for child in &p.protos {check(child);}
            }
            check(&p);
            let expected=crate::vm_ref::run(&p).unwrap();
            crate::protect::shuffle_registers(&mut p,42);
            assert_eq!(crate::vm_ref::run(&p).unwrap(),expected);
        }
    }

    #[test]
    fn compound_addresses_and_repeat_captures_keep_luau_semantics() {
        for (source,expected) in [
            ("local log='';local result;local t=setmetatable({},{__index=function() log..='I';return 7 end,__newindex=function(_,_,v)log..='W';result=v end});local function object()log..='B';return t end;local function key()log..='K';return 'x' end;local function rhs()log..='R';return 5 end;object()[key()]+=rhs();print(log,result)","BKIRW\t12"),
            ("local n=0;local t={x='a'};local function object()n+=1;return t end;object().x..='b';print(n,t.x)","1\tab"),
            ("local f={};local i=0;repeat i+=1;local v=i;f[i]=function()v+=1;return v end until i==3;print(f[1](),f[2](),f[3](),f[1]())","2\t3\t4\t3"),
        ] {
            let mut proto=super::lower(&crate::parser::parse(source).unwrap()).unwrap();
            assert_eq!(crate::vm_ref::run(&proto).unwrap(),vec![expected]);
            for _ in 0..3 {crate::protect::fuse_custom_ops(&mut proto);}
            crate::lifetime::release_dead_scalars(&mut proto);
            assert_eq!(crate::vm_ref::run(&proto).unwrap(),vec![expected]);
        }
    }

    #[test]
    fn function_declaration_target_temporary_belongs_to_frame() {
        for source in [
            "local function make() local t={};function t.run() return 37 end;return t end;print(make().run())",
            "local t={};function t.run() return 37 end;print(t.run())",
            "local t={nested={answer=37}};function t.nested:run() return self.answer end;print(t.nested:run())",
            "local t={};local function install() function t.run() return 37 end end;install();print(t.run())",
            "Published={};function Published.run() return 37 end;print(Published.run())",
        ] {
            let mut p=super::lower(&crate::parser::parse(source).unwrap()).unwrap();
            fn check(p:&crate::ir::Proto) {
                for ins in &p.code {
                    match ins {
                        crate::ir::Insn::Move{dst,src}=>assert!(*dst<p.num_regs && *src<p.num_regs,"{ins:?}; frame={}",p.num_regs),
                        crate::ir::Insn::SetField{tbl,val,..}=>assert!(*tbl<p.num_regs && *val<p.num_regs,"{ins:?}; frame={}",p.num_regs),
                        _=>{},
                    }
                }
                for child in &p.protos {check(child);}
            }
            check(&p);
            crate::protect::encrypt_booleans(&mut p);
            for _ in 0..3 {crate::protect::fuse_custom_ops(&mut p);}
            crate::lifetime::release_dead_scalars(&mut p);
            assert_eq!(crate::vm_ref::run(&p).unwrap(),vec!["37"],"{source}");
        }
    }
}
