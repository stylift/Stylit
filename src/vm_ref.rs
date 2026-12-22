//! Pure-Rust reference interpreter for the IR.
//!
//! This is the in-cloud test oracle: because the sandbox has no Luau runtime,
//! correctness of lowering is validated by running programs here and comparing
//! the captured `print` output. The value model is a focused mini-Lua — enough
//! for the behavior the emitted VM must reproduce (numbers, strings, tables
//! with `__index`/`__newindex` metatables, closures with shared upvalue cells,
//! multiple returns, varargs, method calls) — not a complete Luau.
//!
//! The emitted Luau VM (phase 3) mirrors these exact instruction semantics.

use crate::ir::{BinOp, Const, Insn, Proto, UnOp, Upval, MULTI};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

type Cell = Rc<RefCell<Value>>;
type R<T> = Result<T, String>;

#[derive(Clone)]
pub enum Value {
    Nil,
    Bool(bool),
    Num(f64),
    Str(Rc<Vec<u8>>),
    Table(Rc<RefCell<Table>>),
    Closure(Rc<Closure>),
    Native(Rc<Native>),
}

pub struct Native {
    name: &'static str,
    f: Box<dyn Fn(&mut Vm, Vec<Value>) -> R<Vec<Value>>>,
}

pub struct Closure {
    proto: Rc<Proto>,
    upvals: Vec<Cell>,
}

#[derive(Default)]
pub struct Table {
    arr: Vec<Value>,
    entries: Vec<(Key, Value)>,
    meta: Option<Value>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Key {
    Bool(bool),
    Int(i64),
    NumBits(u64),
    Str(Vec<u8>),
    Obj(usize),
}

fn num_to_key(n: f64) -> Key {
    if n.is_finite() && n.fract() == 0.0 && n >= i64::MIN as f64 && n <= i64::MAX as f64 {
        Key::Int(n as i64)
    } else {
        Key::NumBits(n.to_bits())
    }
}

fn value_key(v: &Value) -> R<Key> {
    Ok(match v {
        Value::Nil => return Err("table index is nil".into()),
        Value::Bool(b) => Key::Bool(*b),
        Value::Num(n) => {
            if n.is_nan() {
                return Err("table index is NaN".into());
            }
            num_to_key(*n)
        }
        Value::Str(s) => Key::Str((**s).clone()),
        Value::Table(t) => Key::Obj(Rc::as_ptr(t) as usize),
        Value::Closure(c) => Key::Obj(Rc::as_ptr(c) as usize),
        Value::Native(n) => Key::Obj(Rc::as_ptr(n) as usize),
    })
}

impl Table {
    fn raw_get(&self, key: &Value) -> Value {
        if let Value::Num(n) = key {
            if n.fract() == 0.0 && *n >= 1.0 && (*n as usize) <= self.arr.len() {
                return self.arr[*n as usize - 1].clone();
            }
        }
        let Ok(k) = value_key(key) else { return Value::Nil };
        self.entries.iter().find(|(ek, _)| *ek == k).map(|(_, v)| v.clone()).unwrap_or(Value::Nil)
    }

    fn raw_set(&mut self, key: Value, val: Value) -> R<()> {
        if let Value::Num(n) = key {
            if n.fract() == 0.0 && n >= 1.0 {
                let idx = n as usize;
                if idx <= self.arr.len() {
                    if matches!(val, Value::Nil) && idx == self.arr.len() {
                        self.arr.pop();
                    } else {
                        self.arr[idx - 1] = val;
                    }
                    return Ok(());
                }
                if idx == self.arr.len() + 1 {
                    if !matches!(val, Value::Nil) {
                        self.arr.push(val);
                        // Migrate any contiguous entries that now extend the array.
                        loop {
                            let next = Key::Int(self.arr.len() as i64 + 1);
                            if let Some(pos) = self.entries.iter().position(|(k, _)| *k == next) {
                                let (_, v) = self.entries.remove(pos);
                                self.arr.push(v);
                            } else {
                                break;
                            }
                        }
                    }
                    return Ok(());
                }
            }
        }
        let k = value_key(&key)?;
        if let Some(slot) = self.entries.iter_mut().find(|(ek, _)| *ek == k) {
            if matches!(val, Value::Nil) {
                let pos = self.entries.iter().position(|(ek, _)| *ek == k).unwrap();
                self.entries.remove(pos);
            } else {
                slot.1 = val;
            }
        } else if !matches!(val, Value::Nil) {
            self.entries.push((k, val));
        }
        Ok(())
    }

    fn border(&self) -> usize {
        self.arr.len()
    }
}

pub struct Vm {
    globals: Rc<RefCell<Table>>,
    pub output: Vec<String>,
}

struct Frame {
    proto: Rc<Proto>,
    regs: Vec<Cell>,
    upvals: Vec<Cell>,
    varargs: Vec<Value>,
    pc: usize,
    top: usize,
}

impl Frame {
    fn read(&self, r: u16) -> Value {
        self.regs[r as usize].borrow().clone()
    }
    fn write(&mut self, r: u16, v: Value) {
        self.ensure(r as usize);
        *self.regs[r as usize].borrow_mut() = v;
    }
    fn ensure(&mut self, idx: usize) {
        while self.regs.len() <= idx {
            self.regs.push(Rc::new(RefCell::new(Value::Nil)));
        }
    }
}

pub fn run(proto: &Proto) -> R<Vec<String>> {
    let mut vm = Vm { globals: Rc::new(RefCell::new(Table::default())), output: Vec::new() };
    vm.install_stdlib();
    let closure = Rc::new(Closure { proto: Rc::new(proto.clone()), upvals: Vec::new() });
    vm.call_closure(&closure, Vec::new())?;
    Ok(vm.output)
}

impl Vm {
    fn call_value(&mut self, callee: Value, args: Vec<Value>) -> R<Vec<Value>> {
        match callee {
            Value::Closure(c) => self.call_closure(&c, args),
            Value::Native(n) => (n.f)(self, args),
            other => Err(format!("attempt to call a {} value", type_name(&other))),
        }
    }

    /// Produce the `(iter, state, control)` triple for Luau generalized
    /// iteration over a table: via `__iter` if present, else `next`-based.
    fn generalized_iter(&mut self, t: Rc<RefCell<Table>>) -> R<(Value, Value, Value)> {
        if let Some(Value::Table(mt)) = t.borrow().meta.clone() {
            let im = mt.borrow().raw_get(&Value::Str(Rc::new(b"__iter".to_vec())));
            if !matches!(im, Value::Nil) {
                let res = self.call_value(im, vec![Value::Table(t.clone())])?;
                let it = res.first().cloned().unwrap_or(Value::Nil);
                let st = res.get(1).cloned().unwrap_or(Value::Nil);
                let ct = res.get(2).cloned().unwrap_or(Value::Nil);
                return Ok((it, st, ct));
            }
        }
        let next = self.globals.borrow().raw_get(&Value::Str(Rc::new(b"next".to_vec())));
        Ok((next, Value::Table(t), Value::Nil))
    }

    fn call_closure(&mut self, closure: &Rc<Closure>, mut args: Vec<Value>) -> R<Vec<Value>> {
        let proto = closure.proto.clone();
        let nparams = proto.num_params as usize;
        let varargs = if proto.is_vararg && args.len() > nparams {
            args.split_off(nparams)
        } else {
            Vec::new()
        };
        args.resize(nparams, Value::Nil);
        let mut regs: Vec<Cell> = Vec::with_capacity(proto.num_regs as usize);
        for a in args.into_iter() {
            regs.push(Rc::new(RefCell::new(a)));
        }
        while regs.len() < proto.num_regs as usize {
            regs.push(Rc::new(RefCell::new(Value::Nil)));
        }
        let mut frame = Frame {
            proto: proto.clone(),
            regs,
            upvals: closure.upvals.clone(),
            varargs,
            pc: 0,
            top: 0,
        };
        self.exec(&mut frame)
    }

    fn exec(&mut self, f: &mut Frame) -> R<Vec<Value>> {
        let code = f.proto.clone();
        loop {
            let insn = code.code[f.pc].clone();
            f.pc += 1;
            match insn {
                Insn::Move { dst, src } => { let v = f.read(src); f.write(dst, v); }
                Insn::DebugInfo{..}=>return Err("debug.info reflection requires a Luau runtime".into()),
                Insn::LoadNil { dst } => f.write(dst, Value::Nil),
                Insn::LoadBool { dst, val } => f.write(dst, Value::Bool(val)),
                Insn::LoadK { dst, k } => { let v = const_value(&code.consts[k as usize]); f.write(dst, v); }
                Insn::GetGlobal { dst, name } => {
                    let key = const_value(&code.consts[name as usize]);
                    let g = self.globals.clone();
                    let v = self.index(Value::Table(g), key)?;
                    f.write(dst, v);
                }
                Insn::SetGlobal { name, src } => {
                    let key = const_value(&code.consts[name as usize]);
                    let v = f.read(src);
                    let g = self.globals.clone();
                    self.set_index(Value::Table(g), key, v)?;
                }
                Insn::GetUpval { dst, up } => { let v = f.upvals[up as usize].borrow().clone(); f.write(dst, v); }
                Insn::SetUpval { up, src } => { let v = f.read(src); *f.upvals[up as usize].borrow_mut() = v; }
                Insn::NewTable { dst } => f.write(dst, Value::Table(Rc::new(RefCell::new(Table::default())))),
                Insn::GetIndex { dst, tbl, key } => {
                    let t = f.read(tbl); let k = f.read(key);
                    let v = self.index(t, k)?; f.write(dst, v);
                }
                Insn::SetIndex { tbl, key, val } => {
                    let t = f.read(tbl); let k = f.read(key); let v = f.read(val);
                    self.set_index(t, k, v)?;
                }
                Insn::GetField { dst, tbl, name } => {
                    let t = f.read(tbl); let k = const_value(&code.consts[name as usize]);
                    let v = self.index(t, k)?; f.write(dst, v);
                }
                Insn::SetField { tbl, name, val } => {
                    let t = f.read(tbl); let k = const_value(&code.consts[name as usize]); let v = f.read(val);
                    self.set_index(t, k, v)?;
                }
                Insn::SetList { tbl, start, count, first_index } => {
                    let t = f.read(tbl);
                    let end = if count == MULTI { f.top } else { start as usize + count as usize };
                    let Value::Table(tt) = &t else { return Err("SetList on non-table".into()) };
                    for i in (start as usize)..end {
                        let v = f.regs[i].borrow().clone();
                        tt.borrow_mut().raw_set(Value::Num((first_index as usize + i - start as usize) as f64), v)?;
                    }
                }
                Insn::SelfOp { dst, obj, name } => {
                    let o = f.read(obj);
                    let k = const_value(&code.consts[name as usize]);
                    let m = self.index(o.clone(), k)?;
                    f.write(dst + 1, o);
                    f.write(dst, m);
                }
                Insn::Binop { op, dst, lhs, rhs } => {
                    let a = f.read(lhs); let b = f.read(rhs);
                    let v = self.binop(op, a, b)?; f.write(dst, v);
                }
                Insn::Unop { op, dst, src } => {
                    let a = f.read(src); let v = self.unop(op, a)?; f.write(dst, v);
                }
                Insn::Concat { dst, start, end } => {
                    let mut acc = f.read(end);
                    let mut i = end as i32 - 1;
                    while i >= start as i32 {
                        let left = f.read(i as u16);
                        acc = self.concat(left, acc)?;
                        i -= 1;
                    }
                    f.write(dst, acc);
                }
                Insn::Jmp { target } => f.pc = target as usize,
                Insn::TestJmp { src, want, target } => {
                    if truthy(&f.read(src)) == want {
                        f.pc = target as usize;
                    }
                }
                Insn::Call { func, nargs, nres } => {
                    let callee = f.read(func);
                    let argend = if nargs == MULTI { f.top } else { func as usize + 1 + nargs as usize };
                    let mut args = Vec::new();
                    for i in (func as usize + 1)..argend {
                        f.ensure(i);
                        args.push(f.regs[i].borrow().clone());
                    }
                    let results = self.call_value(callee, args)?;
                    if nres == MULTI {
                        for (i, v) in results.iter().enumerate() {
                            f.write(func + i as u16, v.clone());
                        }
                        f.top = func as usize + results.len();
                    } else {
                        for i in 0..nres as usize {
                            let v = results.get(i).cloned().unwrap_or(Value::Nil);
                            f.write(func + i as u16, v);
                        }
                    }
                }
                Insn::Return { start, count } => {
                    let end = if count == MULTI { f.top } else { start as usize + count as usize };
                    let mut out = Vec::new();
                    for i in (start as usize)..end {
                        f.ensure(i);
                        out.push(f.regs[i].borrow().clone());
                    }
                    return Ok(out);
                }
                Insn::Vararg { dst, want } => {
                    if want == MULTI {
                        for (i, v) in f.varargs.clone().into_iter().enumerate() {
                            f.write(dst + i as u16, v);
                        }
                        f.top = dst as usize + f.varargs.len();
                    } else {
                        for i in 0..want as usize {
                            let v = f.varargs.get(i).cloned().unwrap_or(Value::Nil);
                            f.write(dst + i as u16, v);
                        }
                    }
                }
                Insn::Closure { dst, idx } => {
                    let child = Rc::new(code.protos[idx as usize].clone());
                    let mut upvals = Vec::new();
                    for uv in &child.upvals {
                        match uv {
                            Upval::ParentLocal(reg) => { f.ensure(*reg as usize); upvals.push(f.regs[*reg as usize].clone()); }
                            Upval::ParentUpval(i) => upvals.push(f.upvals[*i as usize].clone()),
                        }
                    }
                    f.write(dst, Value::Closure(Rc::new(Closure { proto: child, upvals })));
                }
                // The reference VM does not emit visible packs; a raw function
                // is semantically just a closure over the same captured cells.
                Insn::RawFunc { dst, idx, .. } => {
                    let descriptor=&code.protos[idx as usize];
                    let child = Rc::new(descriptor.reference_body.as_deref().unwrap_or(descriptor).clone());
                    let mut upvals = Vec::new();
                    for uv in &descriptor.upvals {
                        match uv {
                            Upval::ParentLocal(reg) => { f.ensure(*reg as usize); upvals.push(f.regs[*reg as usize].clone()); }
                            Upval::ParentUpval(i) => upvals.push(f.upvals[*i as usize].clone()),
                        }
                    }
                    f.write(dst, Value::Closure(Rc::new(Closure { proto: child, upvals })));
                }
                Insn::ForPrep { base, target } => {
                    let init = as_num(&f.read(base), "'for' initial value")?;
                    let step = as_num(&f.read(base + 2), "'for' step")?;
                    f.write(base, Value::Num(init - step));
                    f.pc = target as usize;
                }
                Insn::ForLoop { base, target } => {
                    let v = as_num(&f.read(base), "'for' value")? + as_num(&f.read(base + 2), "'for' step")?;
                    let limit = as_num(&f.read(base + 1), "'for' limit")?;
                    let step = as_num(&f.read(base + 2), "'for' step")?;
                    let go = if step >= 0.0 { v <= limit } else { v >= limit };
                    if go {
                        f.write(base, Value::Num(v));
                        f.write(base + 3, Value::Num(v));
                        f.pc = target as usize;
                    }
                }
                Insn::TForCall { base, nvars } => {
                    let mut iter = f.read(base);
                    // Luau generalized iteration: a non-function iterand is a
                    // table, iterated via its `__iter` metamethod or, by
                    // default, like `next`. Resolve it once (the slots then
                    // hold a function, so later iterations skip this).
                    if let Value::Table(t) = &iter {
                        let (it, st, ct) = self.generalized_iter(t.clone())?;
                        f.write(base, it.clone());
                        f.write(base + 1, st);
                        f.write(base + 2, ct);
                        iter = it;
                    }
                    let state = f.read(base + 1);
                    let ctrl = f.read(base + 2);
                    let results = self.call_value(iter, vec![state, ctrl])?;
                    for i in 0..nvars as usize {
                        let v = results.get(i).cloned().unwrap_or(Value::Nil);
                        f.write(base + 3 + i as u16, v);
                    }
                }
                Insn::TForLoop { base, target } => {
                    let first = f.read(base + 3);
                    if !matches!(first, Value::Nil) {
                        f.write(base + 2, first);
                        f.pc = target as usize;
                    }
                }
                Insn::CloseUpvals { from } => {
                    for i in from as usize..f.regs.len() {
                        let v = f.regs[i].borrow().clone();
                        f.regs[i] = Rc::new(RefCell::new(v));
                    }
                }
                Insn::ClearScalars { start, count } => {
                    for reg in start as usize..start as usize + count as usize {
                        f.ensure(reg);
                        let scalar = matches!(*f.regs[reg].borrow(), Value::Nil | Value::Bool(_) | Value::Num(_) | Value::Str(_));
                        if scalar { *f.regs[reg].borrow_mut() = Value::Nil; }
                    }
                }
                Insn::Crash => return Err("LF_CRASH".into()),
                Insn::Move2 { dst1, src1, dst2, src2 } => {
                    let v1 = f.read(src1);
                    f.write(dst1, v1);
                    let v2 = f.read(src2);
                    f.write(dst2, v2);
                }
                Insn::BinopK { op, dst, lhs, k } => {
                    let a = f.read(lhs);
                    let b = const_value(&code.consts[k as usize]);
                    let v = self.binop(op, a, b)?;
                    f.write(dst, v);
                }
                Insn::GetIndexK { dst, tbl, k } => {
                    let t = f.read(tbl);
                    let key = const_value(&code.consts[k as usize]);
                    let v = self.index(t, key)?;
                    f.write(dst, v);
                }
                Insn::GetUpvalIndexK { dst, up, k } => {
                    let t = f.upvals[up as usize].borrow().clone();
                    let key = const_value(&code.consts[k as usize]);
                    let v = self.index(t, key)?;
                    f.write(dst, v);
                }
                Insn::Call0 { func } => {
                    let callee = f.read(func);
                    let results = self.call_value(callee, Vec::new())?;
                    f.write(func, results.into_iter().next().unwrap_or(Value::Nil));
                }
                Insn::Call1 { func } => {
                    let callee = f.read(func);
                    let a1 = f.read(func + 1);
                    let results = self.call_value(callee, vec![a1])?;
                    f.write(func, results.into_iter().next().unwrap_or(Value::Nil));
                }
                Insn::Call2 { func } => {
                    let callee = f.read(func);
                    let a1 = f.read(func + 1);
                    let a2 = f.read(func + 2);
                    let results = self.call_value(callee, vec![a1, a2])?;
                    f.write(func, results.into_iter().next().unwrap_or(Value::Nil));
                }
                Insn::Call3 { func } => {
                    let callee = f.read(func);
                    let a1 = f.read(func + 1);
                    let a2 = f.read(func + 2);
                    let a3 = f.read(func + 3);
                    let results = self.call_value(callee, vec![a1, a2, a3])?;
                    f.write(func, results.into_iter().next().unwrap_or(Value::Nil));
                }
                Insn::Call4 { func } => {
                    let callee = f.read(func);
                    let args = (1..=4).map(|k| f.read(func + k)).collect();
                    let results = self.call_value(callee, args)?;
                    f.write(func, results.into_iter().next().unwrap_or(Value::Nil));
                }
                Insn::Call5 { func } => {
                    let callee = f.read(func);
                    let args = (1..=5).map(|k| f.read(func + k)).collect();
                    let results = self.call_value(callee, args)?;
                    f.write(func, results.into_iter().next().unwrap_or(Value::Nil));
                }
                Insn::Call6 { func } => {
                    let callee = f.read(func);
                    let args = (1..=6).map(|k| f.read(func + k)).collect();
                    let results = self.call_value(callee, args)?;
                    f.write(func, results.into_iter().next().unwrap_or(Value::Nil));
                }
                Insn::Fma { dst, a, b, c } => {
                    let p = self.binop(BinOp::Mul, f.read(a), f.read(b))?;
                    let v = self.binop(BinOp::Add, p, f.read(c))?;
                    f.write(dst, v);
                }
                Insn::Fms { dst, a, b, c } => {
                    let p = self.binop(BinOp::Mul, f.read(a), f.read(b))?;
                    let v = self.binop(BinOp::Sub, p, f.read(c))?;
                    f.write(dst, v);
                }
                Insn::FmaR { dst, a, b, c } => {
                    let p = self.binop(BinOp::Mul, f.read(a), f.read(b))?;
                    let v = self.binop(BinOp::Add, f.read(c), p)?;
                    f.write(dst, v);
                }
                Insn::FmsR { dst, a, b, c } => {
                    let p = self.binop(BinOp::Mul, f.read(a), f.read(b))?;
                    let v = self.binop(BinOp::Sub, f.read(c), p)?;
                    f.write(dst, v);
                }
                Insn::BinopKL { op, dst, k, rhs } => {
                    let a = const_value(&code.consts[k as usize]);
                    let b = f.read(rhs);
                    let v = self.binop(op, a, b)?;
                    f.write(dst, v);
                }
                Insn::CmpJmp { lhs, rhs, target, mode } => {
                    let a = f.read(lhs);
                    let b = f.read(rhs);
                    let take = match mode {
                        0 => truthy(&self.binop(BinOp::Lt, a, b)?),
                        1 => !truthy(&self.binop(BinOp::Lt, a, b)?),
                        2 => truthy(&self.binop(BinOp::Le, a, b)?),
                        3 => !truthy(&self.binop(BinOp::Le, a, b)?),
                        4 => truthy(&self.binop(BinOp::Eq, a, b)?),
                        _ => truthy(&self.binop(BinOp::Ne, a, b)?),
                    };
                    if take {
                        f.pc = target as usize;
                    }
                }
                Insn::CmpJmpK { lhs, k, target, mode } => {
                    let a = f.read(lhs);
                    let b = const_value(&code.consts[k as usize]);
                    let take = match mode {
                        0 => truthy(&self.binop(BinOp::Lt, a, b)?),
                        1 => !truthy(&self.binop(BinOp::Lt, a, b)?),
                        2 => truthy(&self.binop(BinOp::Le, a, b)?),
                        3 => !truthy(&self.binop(BinOp::Le, a, b)?),
                        4 => truthy(&self.binop(BinOp::Eq, a, b)?),
                        5 => truthy(&self.binop(BinOp::Ne, a, b)?),
                        6 => truthy(&self.binop(BinOp::Lt, b, a)?),
                        7 => !truthy(&self.binop(BinOp::Lt, b, a)?),
                        8 => truthy(&self.binop(BinOp::Le, b, a)?),
                        _ => !truthy(&self.binop(BinOp::Le, b, a)?),
                    };
                    if take {
                        f.pc = target as usize;
                    }
                }
                Insn::BinopUpvalK { op, dst, lhs, up, k, rhs_upval } => {
                    let t = f.upvals[up as usize].borrow().clone();
                    let key = const_value(&code.consts[k as usize]);
                    let u = self.index(t, key)?;
                    let x = f.read(lhs);
                    let v = if rhs_upval { self.binop(op, x, u)? } else { self.binop(op, u, x)? };
                    f.write(dst, v);
                }
                Insn::GetGlobalField { dst, name, field } => {
                    let gkey = const_value(&code.consts[name as usize]);
                    let g = self.globals.clone();
                    let base = self.index(Value::Table(g), gkey)?;
                    let fkey = const_value(&code.consts[field as usize]);
                    let v = self.index(base, fkey)?;
                    f.write(dst, v);
                }
                Insn::SelfCall0 { func, obj, field } => {
                    let o = f.read(obj);
                    let fkey = const_value(&code.consts[field as usize]);
                    let method = self.index(o.clone(), fkey)?;
                    let results = self.call_value(method, vec![o])?;
                    f.write(func, results.into_iter().next().unwrap_or(Value::Nil));
                }
                Insn::SelfCall1R { func, obj, field, arg } => {
                    let o = f.read(obj);
                    let a1 = f.read(arg);
                    let fkey = const_value(&code.consts[field as usize]);
                    let method = self.index(o.clone(), fkey)?;
                    let results = self.call_value(method, vec![o, a1])?;
                    f.write(func, results.into_iter().next().unwrap_or(Value::Nil));
                }
                Insn::AddField { dst, lhs, tbl, field } => {
                    let x = f.read(lhs);
                    let t = f.read(tbl);
                    let fkey = const_value(&code.consts[field as usize]);
                    let y = self.index(t, fkey)?;
                    let v = self.binop(BinOp::Add, x, y)?;
                    f.write(dst, v);
                }
                Insn::AddIndex { dst, lhs, tbl, key } => {
                    let x = f.read(lhs);
                    let t = f.read(tbl);
                    let k = f.read(key);
                    let y = self.index(t, k)?;
                    let v = self.binop(BinOp::Add, x, y)?;
                    f.write(dst, v);
                }
                Insn::MulIndex { dst, lhs, tbl, key } => {
                    let x = f.read(lhs);
                    let t = f.read(tbl);
                    let k = f.read(key);
                    let y = self.index(t, k)?;
                    let v = self.binop(BinOp::Mul, x, y)?;
                    f.write(dst, v);
                }
                Insn::LoadFlow { dst, mask } => {
                    f.write(dst, Value::Num((mask & 0xFFFF) as f64));
                }
            }
        }
    }

    // ---- indexing with metatables ----------------------------------------

    fn index(&mut self, obj: Value, key: Value) -> R<Value> {
        match &obj {
            Value::Table(t) => {
                let raw = t.borrow().raw_get(&key);
                if !matches!(raw, Value::Nil) {
                    return Ok(raw);
                }
                let meta = t.borrow().meta.clone();
                if let Some(m) = meta {
                    if let Value::Table(mt) = &m {
                        let idx = mt.borrow().raw_get(&Value::Str(Rc::new(b"__index".to_vec())));
                        match idx {
                            Value::Nil => {}
                            Value::Table(_) => return self.index(idx, key),
                            f => return Ok(self.call_value(f, vec![obj, key])?.into_iter().next().unwrap_or(Value::Nil)),
                        }
                    }
                }
                Ok(Value::Nil)
            }
            Value::Str(_) => {
                // Allow `("x"):method()` style via the string library table.
                let g = self.globals.clone();
                let strlib = self.index(Value::Table(g), Value::Str(Rc::new(b"string".to_vec())))?;
                self.index(strlib, key)
            }
            other => Err(format!("attempt to index a {} value", type_name(other))),
        }
    }

    fn set_index(&mut self, obj: Value, key: Value, val: Value) -> R<()> {
        let Value::Table(t) = &obj else {
            return Err(format!("attempt to index a {} value", type_name(&obj)));
        };
        let has = !matches!(t.borrow().raw_get(&key), Value::Nil);
        if !has {
            let meta = t.borrow().meta.clone();
            if let Some(Value::Table(mt)) = meta {
                let ni = mt.borrow().raw_get(&Value::Str(Rc::new(b"__newindex".to_vec())));
                match ni {
                    Value::Nil => {}
                    Value::Table(_) => return self.set_index(ni, key, val),
                    func => { self.call_value(func, vec![obj.clone(), key, val])?; return Ok(()); }
                }
            }
        }
        t.borrow_mut().raw_set(key, val)
    }

    // ---- operators --------------------------------------------------------

    fn binop(&mut self, op: BinOp, a: Value, b: Value) -> R<Value> {
        use BinOp::*;
        match op {
            Eq => return Ok(Value::Bool(values_equal(&a, &b))),
            Ne => return Ok(Value::Bool(!values_equal(&a, &b))),
            Lt | Le | Gt | Ge => return self.compare(op, a, b),
            _ => {}
        }
        let (x, y) = (coerce_num(&a), coerce_num(&b));
        match (x, y) {
            (Some(x), Some(y)) => {
                let r = match op {
                    Add => x + y,
                    Sub => x - y,
                    Mul => x * y,
                    Div => x / y,
                    Mod => x - (x / y).floor() * y,
                    Pow => x.powf(y),
                    IDiv => (x / y).floor(),
                    _ => unreachable!(),
                };
                Ok(Value::Num(r))
            }
            _ => Err(format!(
                "attempt to perform arithmetic on a {} value",
                type_name(if coerce_num(&a).is_none() { &a } else { &b })
            )),
        }
    }

    fn compare(&mut self, op: BinOp, a: Value, b: Value) -> R<Value> {
        let ord = match (&a, &b) {
            (Value::Num(x), Value::Num(y)) => x.partial_cmp(y),
            (Value::Str(x), Value::Str(y)) => Some(x.cmp(y)),
            _ => return Err(format!("attempt to compare {} with {}", type_name(&a), type_name(&b))),
        };
        use std::cmp::Ordering::*;
        let res = match (op, ord) {
            (_, None) => false, // NaN
            (BinOp::Lt, Some(o)) => o == Less,
            (BinOp::Le, Some(o)) => o != Greater,
            (BinOp::Gt, Some(o)) => o == Greater,
            (BinOp::Ge, Some(o)) => o != Less,
            _ => unreachable!(),
        };
        Ok(Value::Bool(res))
    }

    fn unop(&mut self, op: UnOp, a: Value) -> R<Value> {
        match op {
            UnOp::Neg => coerce_num(&a).map(|n| Value::Num(-n)).ok_or_else(|| "attempt to negate a non-number".into()),
            UnOp::Not => Ok(Value::Bool(!truthy(&a))),
            UnOp::Len => match &a {
                Value::Str(s) => Ok(Value::Num(s.len() as f64)),
                Value::Table(t) => Ok(Value::Num(t.borrow().border() as f64)),
                other => Err(format!("attempt to get length of a {} value", type_name(other))),
            },
        }
    }

    fn concat(&mut self, a: Value, b: Value) -> R<Value> {
        let mut out = concat_bytes(&a)?;
        out.extend_from_slice(&concat_bytes(&b)?);
        Ok(Value::Str(Rc::new(out)))
    }
}

fn const_value(k: &Const) -> Value {
    match k {
        Const::Nil => Value::Nil,
        Const::Bool(b) => Value::Bool(*b),
        Const::Num(n) | Const::EncNum(n) => Value::Num(*n),
        Const::Str(s) | Const::EncStr(s) => Value::Str(Rc::new(s.clone())),
    }
}

fn truthy(v: &Value) -> bool {
    !matches!(v, Value::Nil | Value::Bool(false))
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Nil => "nil",
        Value::Bool(_) => "boolean",
        Value::Num(_) => "number",
        Value::Str(_) => "string",
        Value::Table(_) => "table",
        Value::Closure(_) | Value::Native(_) => "function",
    }
}

fn coerce_num(v: &Value) -> Option<f64> {
    match v {
        Value::Num(n) => Some(*n),
        Value::Str(s) => std::str::from_utf8(s).ok().and_then(|t| t.trim().parse::<f64>().ok()),
        _ => None,
    }
}

fn as_num(v: &Value, what: &str) -> R<f64> {
    coerce_num(v).ok_or_else(|| format!("{what} must be a number"))
}

fn values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Nil, Value::Nil) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Num(x), Value::Num(y)) => x == y,
        (Value::Str(x), Value::Str(y)) => x == y,
        (Value::Table(x), Value::Table(y)) => Rc::ptr_eq(x, y),
        (Value::Closure(x), Value::Closure(y)) => Rc::ptr_eq(x, y),
        (Value::Native(x), Value::Native(y)) => Rc::ptr_eq(x, y),
        _ => false,
    }
}

fn concat_bytes(v: &Value) -> R<Vec<u8>> {
    match v {
        Value::Str(s) => Ok((**s).clone()),
        Value::Num(n) => Ok(num_to_string(*n).into_bytes()),
        other => Err(format!("attempt to concatenate a {} value", type_name(other))),
    }
}

fn num_to_string(n: f64) -> String {
    if n.is_finite() && n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else if n.is_infinite() {
        if n > 0.0 { "inf".into() } else { "-inf".into() }
    } else if n.is_nan() {
        "nan".into()
    } else {
        format!("{n}")
    }
}

pub fn tostring(v: &Value) -> String {
    match v {
        Value::Nil => "nil".into(),
        Value::Bool(b) => b.to_string(),
        Value::Num(n) => num_to_string(*n),
        Value::Str(s) => String::from_utf8_lossy(s).into_owned(),
        Value::Table(t) => format!("table: 0x{:012x}", Rc::as_ptr(t) as usize),
        Value::Closure(c) => format!("function: 0x{:012x}", Rc::as_ptr(c) as usize),
        Value::Native(n) => format!("function: builtin {}", n.name),
    }
}

// ---- standard library (focused subset) -----------------------------------

impl Vm {
    fn install_stdlib(&mut self) {
        macro_rules! native {
            ($name:literal, $f:expr) => {
                Value::Native(Rc::new(Native { name: $name, f: Box::new($f) }))
            };
        }
        let set = |vm: &Vm, name: &str, v: Value| {
            vm.globals.borrow_mut().raw_set(Value::Str(Rc::new(name.as_bytes().to_vec())), v).unwrap();
        };
        set(self,"getfenv",native!("getfenv",|vm:&mut Vm,_:Vec<Value>| {
            Ok(vec![Value::Table(vm.globals.clone())])
        }));

        set(self, "print", native!("print", |vm: &mut Vm, args: Vec<Value>| {
            let line = args.iter().map(tostring).collect::<Vec<_>>().join("\t");
            vm.output.push(line);
            Ok(vec![])
        }));
        set(self, "type", native!("type", |_vm, args: Vec<Value>| {
            Ok(vec![Value::Str(Rc::new(type_name(args.first().unwrap_or(&Value::Nil)).as_bytes().to_vec()))])
        }));
        set(self, "tostring", native!("tostring", |_vm, args: Vec<Value>| {
            Ok(vec![Value::Str(Rc::new(tostring(args.first().unwrap_or(&Value::Nil)).into_bytes()))])
        }));
        set(self, "tonumber", native!("tonumber", |_vm, args: Vec<Value>| {
            Ok(vec![coerce_num(args.first().unwrap_or(&Value::Nil)).map(Value::Num).unwrap_or(Value::Nil)])
        }));
        set(self, "assert", native!("assert", |_vm, args: Vec<Value>| {
            if truthy(args.first().unwrap_or(&Value::Nil)) {
                Ok(args)
            } else {
                let msg = args.get(1).map(tostring).unwrap_or_else(|| "assertion failed!".into());
                Err(msg)
            }
        }));
        set(self, "error", native!("error", |_vm, args: Vec<Value>| {
            Err(tostring(args.first().unwrap_or(&Value::Nil)))
        }));
        set(self, "select", native!("select", |_vm, args: Vec<Value>| {
            match args.first() {
                Some(Value::Str(s)) if &***s == b"#" => Ok(vec![Value::Num((args.len() - 1) as f64)]),
                Some(Value::Num(n)) => Ok(args.iter().skip(*n as usize).cloned().collect()),
                _ => Err("bad argument to 'select'".into()),
            }
        }));
        set(self, "rawget", native!("rawget", |_vm, args: Vec<Value>| {
            if let Some(Value::Table(t)) = args.first() {
                Ok(vec![t.borrow().raw_get(args.get(1).unwrap_or(&Value::Nil))])
            } else { Err("bad argument to 'rawget'".into()) }
        }));
        set(self, "rawset", native!("rawset", |_vm, args: Vec<Value>| {
            if let Some(Value::Table(t)) = args.first().cloned() {
                t.borrow_mut().raw_set(args.get(1).cloned().unwrap_or(Value::Nil), args.get(2).cloned().unwrap_or(Value::Nil))?;
                Ok(vec![Value::Table(t)])
            } else { Err("bad argument to 'rawset'".into()) }
        }));
        set(self, "setmetatable", native!("setmetatable", |_vm, args: Vec<Value>| {
            if let Some(Value::Table(t)) = args.first().cloned() {
                t.borrow_mut().meta = match args.get(1) { Some(Value::Nil) | None => None, Some(m) => Some(m.clone()) };
                Ok(vec![Value::Table(t)])
            } else { Err("bad argument to 'setmetatable'".into()) }
        }));
        set(self, "getmetatable", native!("getmetatable", |_vm, args: Vec<Value>| {
            Ok(vec![match args.first() { Some(Value::Table(t)) => t.borrow().meta.clone().unwrap_or(Value::Nil), _ => Value::Nil }])
        }));
        set(self, "next", native!("next", |_vm, args: Vec<Value>| {
            let Some(Value::Table(t)) = args.first() else { return Err("bad argument to 'next'".into()) };
            Ok(table_next(&t.borrow(), args.get(1).unwrap_or(&Value::Nil)))
        }));
        set(self, "ipairs", native!("ipairs", |_vm, args: Vec<Value>| {
            let t = args.first().cloned().unwrap_or(Value::Nil);
            let iter = Value::Native(Rc::new(Native { name: "ipairs_iter", f: Box::new(|_vm: &mut Vm, a: Vec<Value>| {
                let (Some(Value::Table(t)), Some(Value::Num(i))) = (a.first(), a.get(1)) else { return Ok(vec![Value::Nil]) };
                let ni = *i as usize + 1;
                let v = t.borrow().raw_get(&Value::Num(ni as f64));
                if matches!(v, Value::Nil) { Ok(vec![Value::Nil]) } else { Ok(vec![Value::Num(ni as f64), v]) }
            })}));
            Ok(vec![iter, t, Value::Num(0.0)])
        }));
        set(self, "pairs", native!("pairs", |vm: &mut Vm, args: Vec<Value>| {
            let t = args.first().cloned().unwrap_or(Value::Nil);
            let next = vm.globals.borrow().raw_get(&Value::Str(Rc::new(b"next".to_vec())));
            Ok(vec![next, t, Value::Nil])
        }));
        set(self, "pcall", native!("pcall", |vm: &mut Vm, mut args: Vec<Value>| {
            if args.is_empty() { return Err("bad argument to 'pcall'".into()); }
            let f = args.remove(0);
            match vm.call_value(f, args) {
                Ok(mut rets) => { let mut out = vec![Value::Bool(true)]; out.append(&mut rets); Ok(out) }
                Err(e) => Ok(vec![Value::Bool(false), Value::Str(Rc::new(e.into_bytes()))]),
            }
        }));

        // Library tables.
        let table_lib = self.new_lib(&[
            ("insert", native!("table.insert", |_vm, args: Vec<Value>| {
                let Some(Value::Table(t)) = args.first().cloned() else { return Err("bad argument to 'insert'".into()) };
                if args.len() >= 3 {
                    let pos = coerce_num(&args[1]).unwrap_or(1.0) as usize;
                    let mut tb = t.borrow_mut();
                    let at = (pos - 1).min(tb.arr.len());
                    tb.arr.insert(at, args[2].clone());
                } else {
                    let v = args.get(1).cloned().unwrap_or(Value::Nil);
                    t.borrow_mut().arr.push(v);
                }
                Ok(vec![])
            })),
            ("remove", native!("table.remove", |_vm, args: Vec<Value>| {
                let Some(Value::Table(t)) = args.first().cloned() else { return Err("bad argument to 'remove'".into()) };
                let mut tb = t.borrow_mut();
                let v = if let Some(p) = args.get(1).and_then(coerce_num) {
                    let i = p as usize;
                    if i >= 1 && i <= tb.arr.len() { tb.arr.remove(i - 1) } else { Value::Nil }
                } else if !tb.arr.is_empty() { tb.arr.pop().unwrap() } else { Value::Nil };
                Ok(vec![v])
            })),
            ("concat", native!("table.concat", |_vm, args: Vec<Value>| {
                let Some(Value::Table(t)) = args.first() else { return Err("bad argument to 'concat'".into()) };
                let sep = args.get(1).map(|v| concat_bytes(v).unwrap_or_default()).unwrap_or_default();
                let tb = t.borrow();
                let mut out = Vec::new();
                for (i, v) in tb.arr.iter().enumerate() {
                    if i > 0 { out.extend_from_slice(&sep); }
                    out.extend_from_slice(&concat_bytes(v)?);
                }
                Ok(vec![Value::Str(Rc::new(out))])
            })),
            ("unpack", native!("table.unpack", |_vm, args: Vec<Value>| {
                let Some(Value::Table(t)) = args.first() else { return Err("bad argument to 'unpack'".into()) };
                let tb = t.borrow();
                let i = args.get(1).and_then(coerce_num).unwrap_or(1.0) as usize;
                let j = args.get(2).and_then(coerce_num).unwrap_or(tb.border() as f64) as usize;
                let mut out = Vec::new();
                for idx in i..=j { out.push(tb.raw_get(&Value::Num(idx as f64))); }
                Ok(out)
            })),
            ("freeze", native!("table.freeze", |_vm, args: Vec<Value>| Ok(vec![args.into_iter().next().unwrap_or(Value::Nil)]))),
            ("clone", native!("table.clone", |_vm, args: Vec<Value>| {
                let Some(Value::Table(t)) = args.first() else { return Err("bad argument to 'clone'".into()) };
                let src = t.borrow();
                Ok(vec![Value::Table(Rc::new(RefCell::new(Table { arr: src.arr.clone(), entries: src.entries.clone(), meta: None })))])
            })),
        ]);
        set(self, "table", table_lib);

        let math_lib = self.new_lib(&[
            ("floor", native!("math.floor", |_vm, a: Vec<Value>| Ok(vec![Value::Num(coerce_num(a.first().unwrap_or(&Value::Nil)).unwrap_or(0.0).floor())]))),
            ("ceil", native!("math.ceil", |_vm, a: Vec<Value>| Ok(vec![Value::Num(coerce_num(a.first().unwrap_or(&Value::Nil)).unwrap_or(0.0).ceil())]))),
            ("abs", native!("math.abs", |_vm, a: Vec<Value>| Ok(vec![Value::Num(coerce_num(a.first().unwrap_or(&Value::Nil)).unwrap_or(0.0).abs())]))),
            ("sqrt", native!("math.sqrt", |_vm, a: Vec<Value>| Ok(vec![Value::Num(coerce_num(a.first().unwrap_or(&Value::Nil)).unwrap_or(0.0).sqrt())]))),
            ("max", native!("math.max", |_vm, a: Vec<Value>| Ok(vec![Value::Num(a.iter().filter_map(coerce_num).fold(f64::NEG_INFINITY, f64::max))]))),
            ("min", native!("math.min", |_vm, a: Vec<Value>| Ok(vec![Value::Num(a.iter().filter_map(coerce_num).fold(f64::INFINITY, f64::min))]))),
        ]);
        {
            if let Value::Table(t) = &math_lib {
                t.borrow_mut().raw_set(Value::Str(Rc::new(b"pi".to_vec())), Value::Num(std::f64::consts::PI)).unwrap();
                t.borrow_mut().raw_set(Value::Str(Rc::new(b"huge".to_vec())), Value::Num(f64::INFINITY)).unwrap();
            }
        }
        set(self, "math", math_lib);

        let string_lib = self.new_lib(&[
            ("rep", native!("string.rep", |_vm, a: Vec<Value>| {
                let s = concat_bytes(a.first().unwrap_or(&Value::Nil))?;
                let n = coerce_num(a.get(1).unwrap_or(&Value::Nil)).unwrap_or(0.0) as usize;
                Ok(vec![Value::Str(Rc::new(s.repeat(n)))])
            })),
            ("len", native!("string.len", |_vm, a: Vec<Value>| Ok(vec![Value::Num(concat_bytes(a.first().unwrap_or(&Value::Nil))?.len() as f64)]))),
            ("upper", native!("string.upper", |_vm, a: Vec<Value>| Ok(vec![Value::Str(Rc::new(concat_bytes(a.first().unwrap_or(&Value::Nil))?.to_ascii_uppercase()))]))),
            ("lower", native!("string.lower", |_vm, a: Vec<Value>| Ok(vec![Value::Str(Rc::new(concat_bytes(a.first().unwrap_or(&Value::Nil))?.to_ascii_lowercase()))]))),
            ("sub", native!("string.sub", |_vm, a: Vec<Value>| {
                let s = concat_bytes(a.first().unwrap_or(&Value::Nil))?;
                let len = s.len() as i64;
                let norm = |x: i64| if x < 0 { (len + x + 1).max(1) } else if x == 0 { 1 } else { x };
                let i = norm(coerce_num(a.get(1).unwrap_or(&Value::Nil)).unwrap_or(1.0) as i64);
                let j = a.get(2).and_then(coerce_num).map(|x| x as i64).map(|x| if x < 0 { len + x + 1 } else { x.min(len) }).unwrap_or(len);
                if i > j { return Ok(vec![Value::Str(Rc::new(vec![]))]); }
                Ok(vec![Value::Str(Rc::new(s[(i as usize - 1)..(j as usize)].to_vec()))])
            })),
            ("format", native!("string.format", |_vm, a: Vec<Value>| Ok(vec![Value::Str(Rc::new(string_format(&a)?))]))),
        ]);
        set(self, "string", string_lib);

        // task.* helpers (deterministic no-ops / immediate execution).
        let task_lib = self.new_lib(&[
            ("wait", native!("task.wait", |_vm, _a: Vec<Value>| Ok(vec![Value::Num(0.0)]))),
            ("spawn", native!("task.spawn", |vm: &mut Vm, mut a: Vec<Value>| {
                if a.is_empty() { return Ok(vec![]); }
                let f = a.remove(0);
                vm.call_value(f, a)?;
                Ok(vec![])
            })),
            ("defer", native!("task.defer", |vm: &mut Vm, mut a: Vec<Value>| {
                if a.is_empty() { return Ok(vec![]); }
                let f = a.remove(0);
                vm.call_value(f, a)?;
                Ok(vec![])
            })),
        ]);
        set(self, "task", task_lib);
    }

    fn new_lib(&self, entries: &[(&str, Value)]) -> Value {
        let t = Rc::new(RefCell::new(Table::default()));
        for (name, v) in entries {
            t.borrow_mut().raw_set(Value::Str(Rc::new(name.as_bytes().to_vec())), v.clone()).unwrap();
        }
        Value::Table(t)
    }
}

fn table_next(t: &Table, key: &Value) -> Vec<Value> {
    // Iterate array part (1..n) then hash entries in insertion order.
    let arr_len = t.arr.len();
    match key {
        Value::Nil => {
            if arr_len > 0 {
                return vec![Value::Num(1.0), t.arr[0].clone()];
            }
            if let Some((k, v)) = t.entries.first() {
                return vec![key_to_value(k), v.clone()];
            }
            vec![Value::Nil]
        }
        Value::Num(n) if n.fract() == 0.0 && *n >= 1.0 && (*n as usize) <= arr_len => {
            let i = *n as usize;
            if i < arr_len {
                return vec![Value::Num((i + 1) as f64), t.arr[i].clone()];
            }
            if let Some((k, v)) = t.entries.first() {
                return vec![key_to_value(k), v.clone()];
            }
            vec![Value::Nil]
        }
        _ => {
            let Ok(k) = value_key(key) else { return vec![Value::Nil] };
            if let Some(pos) = t.entries.iter().position(|(ek, _)| *ek == k) {
                if let Some((nk, nv)) = t.entries.get(pos + 1) {
                    return vec![key_to_value(nk), nv.clone()];
                }
            }
            vec![Value::Nil]
        }
    }
}

fn key_to_value(k: &Key) -> Value {
    match k {
        Key::Bool(b) => Value::Bool(*b),
        Key::Int(i) => Value::Num(*i as f64),
        Key::NumBits(b) => Value::Num(f64::from_bits(*b)),
        Key::Str(s) => Value::Str(Rc::new(s.clone())),
        Key::Obj(_) => Value::Nil, // object keys not reproducible by value
    }
}

fn string_format(args: &[Value]) -> R<Vec<u8>> {
    let fmt = concat_bytes(args.first().unwrap_or(&Value::Nil))?;
    let mut out = Vec::new();
    let mut arg = 1;
    let mut i = 0;
    while i < fmt.len() {
        if fmt[i] != b'%' {
            out.push(fmt[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= fmt.len() { break; }
        // Minimal spec: optional flags/width/precision, then a conversion.
        let start = i;
        while i < fmt.len() && !fmt[i].is_ascii_alphabetic() && fmt[i] != b'%' {
            i += 1;
        }
        let spec = String::from_utf8_lossy(&fmt[start..i]).into_owned();
        let conv = fmt[i];
        i += 1;
        let next = || args.get(arg).cloned().unwrap_or(Value::Nil);
        match conv {
            b'%' => out.push(b'%'),
            b'd' | b'i' => {
                let n = coerce_num(&next()).unwrap_or(0.0) as i64;
                out.extend_from_slice(format!("{n}").as_bytes());
                arg += 1;
            }
            b's' => {
                let s = tostring(&next());
                out.extend_from_slice(s.as_bytes());
                arg += 1;
            }
            b'f' => {
                let prec = spec.strip_prefix('.').and_then(|p| p.parse::<usize>().ok()).unwrap_or(6);
                let n = coerce_num(&next()).unwrap_or(0.0);
                out.extend_from_slice(format!("{n:.prec$}").as_bytes());
                arg += 1;
            }
            b'x' => {
                let n = coerce_num(&next()).unwrap_or(0.0) as i64;
                out.extend_from_slice(format!("{n:x}").as_bytes());
                arg += 1;
            }
            other => return Err(format!("unsupported format conversion %{}", other as char)),
        }
    }
    Ok(out)
}

#[allow(unused_imports)]
use std::fmt;
// Keep HashMap referenced for potential future keyed maps without warnings.
#[allow(dead_code)]
fn _hashmap_marker() -> HashMap<u8, u8> { HashMap::new() }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{lower, parser};

    fn run_src(src: &str) -> Vec<String> {
        let ast = parser::parse(src).unwrap_or_else(|e| panic!("parse: {e}"));
        let proto = lower::lower(&ast).unwrap_or_else(|e| panic!("lower: {e}"));
        run(&proto).unwrap_or_else(|e| panic!("run: {e}"))
    }

    fn out(src: &str) -> String {
        run_src(src).join("\n")
    }

    #[test]
    fn arithmetic_and_print() {
        assert_eq!(out("print(1 + 2 * 3)"), "7");
        assert_eq!(out("print(2 ^ 10)"), "1024");
        assert_eq!(out("print(7 // 2, 7 % 2)"), "3\t1");
        assert_eq!(out("print(10 / 4)"), "2.5");
    }

    #[test]
    fn strings_and_concat() {
        assert_eq!(out("print('a' .. 'b' .. 'c')"), "abc");
        assert_eq!(out("print('n=' .. 42)"), "n=42");
        assert_eq!(out("print(#'hello')"), "5");
    }

    #[test]
    fn locals_and_multiple_assignment() {
        assert_eq!(out("local a, b = 1, 2; a, b = b, a; print(a, b)"), "2\t1");
        assert_eq!(out("local x = 5; x += 3; x *= 2; print(x)"), "16");
    }

    #[test]
    fn conditionals_and_logic() {
        assert_eq!(out("if 1 < 2 then print('y') else print('n') end"), "y");
        assert_eq!(out("print(nil and 1, nil or 2, 3 and 4)"), "nil\t2\t4");
        assert_eq!(out("local m = if true then 'a' else 'b'; print(m)"), "a");
    }

    #[test]
    fn numeric_for_and_break_continue() {
        assert_eq!(out("local s=0; for i=1,5 do s += i end; print(s)"), "15");
        assert_eq!(out("local s=0; for i=1,10 do if i>3 then break end; s+=i end; print(s)"), "6");
        assert_eq!(out("local s=0; for i=1,5 do if i%2==0 then continue end; s+=i end; print(s)"), "9");
        assert_eq!(out("local s=0; for i=10,1,-1 do s+=1 end; print(s)"), "10");
    }

    #[test]
    fn while_and_repeat() {
        assert_eq!(out("local i=0; while i<3 do i+=1 end; print(i)"), "3");
        assert_eq!(out("local i=0; repeat i+=1 until i>=4; print(i)"), "4");
    }

    #[test]
    fn functions_closures_upvalues() {
        assert_eq!(out("local function add(a,b) return a+b end; print(add(3,4))"), "7");
        assert_eq!(
            out("local function counter() local n=0; return function() n+=1; return n end end; local c=counter(); print(c(),c(),c())"),
            "1\t2\t3"
        );
    }

    #[test]
    fn recursion() {
        assert_eq!(
            out("local function fib(n) if n<2 then return n end return fib(n-1)+fib(n-2) end; print(fib(10))"),
            "55"
        );
    }

    #[test]
    fn varargs_and_multiple_returns() {
        assert_eq!(out("local function f(...) return ... end; print(f(1,2,3))"), "1\t2\t3");
        assert_eq!(out("local function f() return 1,2,3 end; local a,b,c=f(); print(a,b,c)"), "1\t2\t3");
        assert_eq!(out("local function f(...) return select('#', ...) end; print(f(1,2,3,4))"), "4");
        assert_eq!(out("print((function() return 1,2 end)())"), "1\t2");
    }

    #[test]
    fn tables_and_methods() {
        assert_eq!(out("local t={10,20,30}; print(t[1]+t[2]+t[3], #t)"), "60\t3");
        assert_eq!(out("local t={a=1,b=2}; print(t.a, t.b)"), "1\t2");
        assert_eq!(
            out("local o={}; function o:set(v) self.v=v end; function o:get() return self.v end; o:set(99); print(o:get())"),
            "99"
        );
    }

    #[test]
    fn metatables_oop() {
        let src = r#"
            local Animal = {}
            Animal.__index = Animal
            function Animal.new(name) local self = setmetatable({}, Animal); self.name = name; return self end
            function Animal:speak() return self.name .. " speaks" end
            local a = Animal.new("Rex")
            print(a:speak())
        "#;
        assert_eq!(out(src), "Rex speaks");
    }

    #[test]
    fn generic_for_ipairs_pairs() {
        assert_eq!(out("local s=0; for _,v in ipairs({1,2,3,4}) do s+=v end; print(s)"), "10");
        assert_eq!(out("local t={10,20,30}; local s=0; for i,v in ipairs(t) do s+=i*v end; print(s)"), "140");
    }

    #[test]
    fn string_interpolation() {
        assert_eq!(out("local n=42; print(`value is {n}!`)"), "value is 42!");
        assert_eq!(out("local a,b=3,4; print(`{a} + {b} = {a+b}`)"), "3 + 4 = 7");
    }

    #[test]
    fn stdlib_calls() {
        assert_eq!(out("print(math.floor(3.7), math.max(1,5,2))"), "3\t5");
        assert_eq!(out("print(string.format('%d-%s', 7, 'x'))"), "7-x");
        assert_eq!(out("local t={}; table.insert(t, 'a'); table.insert(t, 'b'); print(table.concat(t, ','))"), "a,b");
    }
}
