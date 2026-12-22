//! Conservative build-time reachability, including literal truth branches.
//! Captured registers are never assumed stable across callbacks or reentry.
use crate::ir::{Const,Insn,Proto,UnOp,Upval};
use std::collections::VecDeque;

pub fn prune(p:&mut Proto) {
    let n=p.code.len();let nr=p.num_regs as usize;
    if n==0 {return;}
    let mut captured=vec![false;nr];
    for child in &p.protos {for up in &child.upvals {if let Upval::ParentLocal(r)=up {captured[*r as usize]=true;}}}
    // None at the outer level means unreachable; None per register is unknown.
    let mut incoming:Vec<Option<Vec<Option<bool>>>>=vec![None;n];
    incoming[0]=Some(vec![None;nr]);let mut queue=VecDeque::from([0usize]);
    while let Some(pc)=queue.pop_front() {
        let mut facts=incoming[pc].as_ref().unwrap().clone();
        let ins=&p.code[pc];
        let moved=match ins {Insn::Move{src,..}=>facts[*src as usize],_=>None};
        let negated=match ins {Insn::Unop{op:UnOp::Not,src,..}=>facts[*src as usize].map(|v|!v),_=>None};
        let sequential=if let Insn::Move2{dst1,src1,src2,..}=ins {
            Some((facts[*src1 as usize],if src2==dst1 {facts[*src1 as usize]} else {facts[*src2 as usize]}))
        } else {None};
        for r in crate::lifetime::possible_writes(ins,p) {facts[r]=None;}
        match ins {
            Insn::LoadNil{dst}=>facts[*dst as usize]=Some(false),
            Insn::LoadBool{dst,val}=>facts[*dst as usize]=Some(*val),
            Insn::LoadK{dst,k}=>facts[*dst as usize]=Some(match &p.consts[*k as usize] {Const::Nil=>false,Const::Bool(v)=>*v,_=>true}),
            Insn::Move{dst,..}=>facts[*dst as usize]=moved,
            Insn::Move2{dst1,dst2,..}=>{let (a,b)=sequential.unwrap();facts[*dst1 as usize]=a;facts[*dst2 as usize]=b;},
            Insn::Unop{op:UnOp::Not,dst,..}=>facts[*dst as usize]=negated,
            Insn::NewTable{dst}|Insn::Closure{dst,..}|Insn::RawFunc{dst,..}=>facts[*dst as usize]=Some(true),
            Insn::ClearScalars{start,count}=>for r in *start as usize..(*start as usize+*count as usize).min(nr) {facts[r]=None;},
            _=>{},
        }
        for (r,flag) in captured.iter().enumerate() {if *flag {facts[r]=None;}}
        let mut edges=Vec::new();
        match ins {
            Insn::Return{..}|Insn::Crash=>{},
            Insn::Jmp{target}|Insn::ForPrep{target,..}=>edges.push(*target as usize),
            Insn::TestJmp{src,want,target}=>match facts[*src as usize] {
                Some(v)=>edges.push(if v==*want {*target as usize} else {pc+1}),
                None=>edges.extend([pc+1,*target as usize]),
            },
            Insn::CmpJmp{target,..}|Insn::CmpJmpK{target,..}|Insn::ForLoop{target,..}|Insn::TForLoop{target,..}=>edges.extend([pc+1,*target as usize]),
            _=>edges.push(pc+1),
        }
        for to in edges.into_iter().filter(|&to|to<n) {
            let changed=if let Some(old)=&mut incoming[to] {
                let mut changed=false;
                for (a,b) in old.iter_mut().zip(&facts) {if a.is_some() && a!=b {*a=None;changed=true;}}
                changed
            } else {incoming[to]=Some(facts.clone());true};
            if changed {queue.push_back(to);}
        }
    }
    let mut map=vec![usize::MAX;n];let mut code=Vec::new();let mut origins=Vec::new();
    for (pc,state) in incoming.iter().enumerate() {
        let Some(facts)=state else {continue};
        let mut ins=p.code[pc].clone();
        if let Insn::TestJmp{src,want,target}=ins {
            if let Some(v)=facts[src as usize] {ins=Insn::Jmp{target:if v==want {target} else {(pc+1) as u32}};}
        }
        map[pc]=code.len();code.push(ins);
        if !p.source_origins.is_empty() {origins.push(p.source_origins.get(pc).copied().flatten());}
    }
    for ins in &mut code {
        let target=match ins {Insn::Jmp{target}|Insn::TestJmp{target,..}|Insn::CmpJmp{target,..}|Insn::CmpJmpK{target,..}|Insn::ForPrep{target,..}|Insn::ForLoop{target,..}|Insn::TForLoop{target,..}=>Some(target),_=>None};
        if let Some(target)=target {assert!(map[*target as usize]!=usize::MAX);*target=map[*target as usize] as u32;}
    }
    p.code=code;p.source_origins=origins;
    // Reachability can strand constant slots after the permutation pass. Keep
    // every IR reference, including globals and method/field names, then remap
    // before per-site keys and cache retirement plans are serialized.
    let mut used=vec![false;p.consts.len()];
    for ins in &mut p.code {crate::protect::constant_indices(ins,|k|used[*k as usize]=true);}
    let mut pool_map=vec![u32::MAX;p.consts.len()];let mut constants=Vec::new();
    for (i,c) in std::mem::take(&mut p.consts).into_iter().enumerate() {if used[i] {pool_map[i]=constants.len() as u32;constants.push(c);}}
    for ins in &mut p.code {crate::protect::constant_indices(ins,|k|*k=pool_map[*k as usize]);}
    p.consts=constants;

    let mut live=vec![false;p.protos.len()];
    for ins in &p.code {match ins {Insn::Closure{idx,..}|Insn::RawFunc{idx,..}=>live[*idx as usize]=true,_=>{}}}
    let mut indices=vec![0;p.protos.len()];let mut children=Vec::new();
    for (i,mut child) in std::mem::take(&mut p.protos).into_iter().enumerate() {
        if live[i] {indices[i]=children.len() as u32;prune(&mut child);children.push(child);}
    }
    for ins in &mut p.code {match ins {Insn::Closure{idx,..}|Insn::RawFunc{idx,..}=>*idx=indices[*idx as usize],_=>{}}}
    p.protos=children;
}

#[cfg(test)]
mod tests {
    #[test]
    fn removed_blocks_drop_orphan_constants_and_preserve_field_names() {
        let source="local t={};function t:show()print(self.tag)end;t.tag='kept';if false then print('DEAD_POOL_SENTINEL')end;t:show()";
        let mut p=crate::lower::lower(&crate::parser::parse(source).unwrap()).unwrap();
        let expected=crate::vm_ref::run(&p).unwrap();
        p.consts.push(crate::ir::Const::Str(b"ORPHAN_POOL_SENTINEL".to_vec()));
        let count=p.consts.len();super::prune(&mut p);
        assert!(p.consts.len()<count);
        assert!(!p.consts.iter().any(|c|matches!(c,crate::ir::Const::Str(s) if s.ends_with(b"POOL_SENTINEL"))));
        assert_eq!(crate::vm_ref::run(&p).unwrap(),expected);
        let before=p.clone();super::prune(&mut p);assert_eq!(p,before);
    }
    #[test]
    fn dead_branches_and_callback_mutations() {
        for source in [
            "local v=false;if v then print(2^3) else print('live') end",
            "local v=nil;if not v then print('live') else print(2^3) end",
            "local v=true;local function set() v=false end;set();if v then print('bad') else print('live') end",
            "local v=true;local o=setmetatable({}, {__index=function() v=false;return 1 end});local x=o.x;if v then print('bad') else print('live') end",
            "local s=0;for i=1,9 do if i%2==0 then continue end;s+=i end;print(s)",
            "local v=false;local i=0;repeat i+=1;if i==2 then v=true end until v;print(i)",
        ] {
            let original=crate::lower::lower(&crate::parser::parse(source).unwrap()).unwrap();
            let expected=crate::vm_ref::run(&original).unwrap();
            for seed in [1,7,42] {
                let mut p=original.clone();crate::protect::fuse_custom_ops(&mut p);crate::lifetime::release_dead_scalars(&mut p);crate::protect::insert_junk(&mut p,seed);super::prune(&mut p);
                assert_eq!(crate::vm_ref::run(&p).unwrap(),expected,"{source}");crate::package::preflight(&p).unwrap();
            }
        }
        let mut p=crate::lower::lower(&crate::parser::parse("if false then local function dead() return 2^3 end;print(dead()) end;print('live')").unwrap()).unwrap();
        super::prune(&mut p);assert!(p.protos.is_empty());
        let mut flat=Vec::new();crate::emit::flatten(&p,&mut flat);
        for seed in 1..=40 {
            let isa=crate::codec::IsaTable::build(seed,0);
            let wires=crate::codec::used_wires(&flat,&isa,seed);
            assert!(!isa.active.iter().any(|(wire,id,_,_)|*id==crate::emit::op::POW && wires.contains(wire)));
            assert_eq!(isa.active.iter().filter(|(wire,id,_,_)|*id==crate::emit::op::RETURN && wires.contains(wire)).count(),1,"unused split variant survived seed {seed}");
        }
    }
}
