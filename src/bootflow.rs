//! Cold boot routing: shuffled one-use closures, encoded transitions and a
//! checked phase transcript. Runtime VM dispatch remains outside this router.
use crate::ast::{Block,Expr,Func,Stat,TableItem};
use crate::emit::Rng;
use std::collections::HashSet;
pub const MARKER:&str="__LF_BOOT_FLOW";
pub const VM1_MARKER:&str="__LF_VM1_BOOT_FLOW";

/// Cold-only state routing. The pad changes at each edge, so a state word is
/// meaningful only with the current pad and invocation key. This is routing
/// obfuscation, not an additional cipher or a replacement for the XTEA helper.
struct ColdFlow {
    ids:Vec<u32>, xor:String, rotate:String, key:String,
    pad:String, state:String, selector:String, salt:u32, rotation:u32,
}
impl ColdFlow {
    fn new(count:usize,name:&str,xor:String,rotate:String,key:String,rng:&mut Rng)->Self {
        assert!((1..=89).contains(&count),"cold helper needs room for two trap states");
        let mut pool=(10u32..=100).collect::<Vec<_>>();rng.shuffle(&mut pool);
        let ids=pool.into_iter().take(count).collect();
        Self {ids,xor,rotate,key,pad:format!("{name}Pad"),state:format!("{name}State"),selector:format!("{name}Selector"),salt:rng.next() as u32,rotation:(rng.next()%31+1) as u32}
    }
    fn next(&self,to:usize)->String {
        let Self{ids,xor,rotate,key,pad,state,selector,salt,rotation}=self;
        format!("{pad}={xor}({rotate}({pad},{rotation}),{selector},{salt});{state}={xor}({},{pad},{key})",ids[to])
    }
    fn render(&self,cases:Vec<(u32,String)>,fail:&str,rng:&mut Rng)->String {
        let Self{ids,xor,key,pad,state,selector,salt,..}=self;
        let used:HashSet<u32>=cases.iter().map(|(id,_)|*id).collect();
        assert_eq!(used.len(),cases.len());
        assert!(used.iter().all(|id|(10..=100).contains(id)));
        let mut all=cases;
        let mut unused=(10u32..=100).filter(|id|!used.contains(id)).collect::<Vec<_>>();rng.shuffle(&mut unused);
        // Inject 2 seeded decoy trap states into every cold boot state machine.
        for decoy_id in unused.into_iter().take(2) {
            let decoy_salt=(rng.next() as u32)|1;
            all.push((decoy_id,format!("{pad}={xor}({pad},{decoy_salt});{fail}")));
        }
        rng.shuffle(&mut all);
        // Helpers have at most eleven states. One exact equality per arm avoids
        // the range tree's repeated bounds/leaf checks and keeps unknown states
        // on the existing failure path. No caller/key/phase check is removed.
        let mut dispatch=String::new();
        for (index,(id,body)) in all.iter().enumerate() {
            dispatch.push_str(&format!("{} {selector}=={id} then {body}\n",if index==0 {"if"}else{"elseif"}));
        }
        dispatch.push_str(&format!("else {fail} end"));
        format!("local {pad}={xor}({key},{salt});local {state}={xor}({},{pad},{key});while true do local {selector}={xor}({state},{pad},{key});{dispatch} end",ids[0])
    }
}

/// Splice a phase directly into its dispatch arm, preserving its lexical scope
/// and caller identity rather than adding a wrapper closure around the phase.
fn insert_phase(block:&mut Block,marker:&str,phase:&mut Option<Block>)->usize {
    let mut count=0;let mut i=0;
    while i<block.len() {
        if matches!(&block[i],Stat::Call(Expr::Call(c,args)) if matches!(&**c,Expr::Name(n) if n==marker) && args.is_empty()) {
            let body=phase.take().expect("duplicate cold phase marker");let n=body.len();
            block.splice(i..=i,body);count+=1;i+=n;continue;
        }
        match &mut block[i] {
            Stat::If{arms,else_body}=>{for(_,b)in arms{count+=insert_phase(b,marker,phase);}if let Some(b)=else_body{count+=insert_phase(b,marker,phase);}},
            Stat::Do(b)|Stat::While{body:b,..}|Stat::Repeat{body:b,..}|Stat::NumericFor{body:b,..}|Stat::GenericFor{body:b,..}=>count+=insert_phase(b,marker,phase),
            _=>{},
        }
        i+=1;
    }
    count
}

fn is_marker(s:&Stat)->bool {
    matches!(s,Stat::Call(Expr::Call(c,args)) if matches!(&**c,Expr::Name(n) if n==MARKER || n==VM1_MARKER) && args.is_empty())
}

/// Vary VM1 setup boundaries without reordering dependent statements. The hot
/// aliases/interpreter remain together in the final phase.
fn partition_vm1(body:&Block,budget:usize,rng:&mut Rng)->Vec<Block> {
    let count=body.len().min(budget).min(16+(rng.next()%16) as usize);
    if count<=1{return vec![body.clone()];}
    let mut cuts=HashSet::new();
    while cuts.len()<count-1{cuts.insert(1+(rng.next() as usize%(body.len()-1)));}
    let mut cuts=cuts.into_iter().collect::<Vec<_>>();cuts.sort_unstable();cuts.push(body.len());
    let mut start=0;cuts.into_iter().map(|end|{let b=body[start..end].to_vec();start=end;b}).collect()
}

fn path(e:&Expr)->Option<String> {match e {Expr::Name(n)=>Some(n.clone()),Expr::Field(a,n)=>Some(format!("{}.{n}",path(a)?)),_=>None}}
fn returns(b:&mut Block,receiver:&str,pack:&str,final_return:bool) {
    let len=b.len();
    for (i,s) in b.iter_mut().enumerate() {match s {
        Stat::Return(values)=>{
            let packet=Expr::Call(Box::new(Expr::Field(Box::new(Expr::Name(receiver.into())),pack.into())),std::mem::take(values));
            *values=vec![Expr::Nil,packet,Expr::Bool(!(final_return && i+1==len))];
        },
        Stat::If{arms,else_body}=>{for(_,b)in arms {returns(b,receiver,pack,false);}if let Some(b)=else_body {returns(b,receiver,pack,false);}},
        Stat::Do(b)|Stat::While{body:b,..}|Stat::Repeat{body:b,..}|Stat::NumericFor{body:b,..}|Stat::GenericFor{body:b,..}=>returns(b,receiver,pack,false),
        // Returns inside nested functions belong to those functions.
        _=>{},
    }}
}

pub fn apply(items:&mut Vec<TableItem>,seed:u64)->Result<Vec<String>,String> {
    if !items.iter().any(|i|matches!(i,TableItem::Named(_,Expr::Function(f)) if f.body.iter().any(is_marker))) {return Ok(Vec::new());}
    let mut prefix="__BootRoute".to_string();
    while crate::pretty::render_expr(&Expr::Table(items.clone()))?.contains(&prefix) {prefix.push('_');}
    let router=format!("{prefix}Router");
    let capture=|wanted:&str|items.iter().find_map(|i|match i {TableItem::Named(k,v) if path(v).as_deref()==Some(wanted)=>Some(k.clone()),_=>None}).ok_or_else(||format!("missing boot API {wanted}"));
    let bx=capture("bit32.bxor")?;let rol=capture("bit32.lrotate")?;let pack=capture("table.pack")?;
    let unpack=capture("table.unpack")?;let gm=capture("getmetatable")?;let ty=capture("type")?;
    let mut rng=Rng::new(seed^0xc871_6a3f_205d_49b2);
    let (ticket_slot,ticket)=crate::core2::boot_ticket(seed);
    let mut guard_used=HashSet::new();
    let guard=(0..9).map(|_|loop {let slot=-((rng.next()%50000+1000) as i64);if guard_used.insert(slot) {break slot;}}).collect::<Vec<_>>();
    let di=items.iter().find_map(|i|match i {TableItem::Named(k,v) if path(v).as_deref()==Some("debug.info")=>Some(k.clone()),_=>None}).unwrap_or_else(||format!("{prefix}Info"));
    if !items.iter().any(|i|matches!(i,TableItem::Named(k,_) if k==&di)) {
        items.push(TableItem::Named(di.clone(),Expr::Field(Box::new(Expr::Name("debug".into())),"info".into())));
    }
    let shl=capture_shift(items,"bit32.lshift",&format!("{prefix}Left"));
    let shr=capture_shift(items,"bit32.rshift",&format!("{prefix}Right"));
    let schar=capture_shift(items,"string.char",&format!("{prefix}Char"));
    let derive=format!("{prefix}Derive");
    let shuffle=format!("{prefix}Shuffle");
    let fold_mult = ((rng.next() % 15) as u32) * 2 + 1;
    let fold_bias = (rng.next() % 31) as u32;
    let mut abi_table: [[usize; 3]; 6] = [[0,1,2],[0,2,1],[1,0,2],[1,2,0],[2,0,1],[2,1,0]];
    rng.shuffle(&mut abi_table);
    let mut function_slots=HashSet::new();
    let mut additions=Vec::new();let mut registries=Vec::new();
    for (method,item) in items.iter_mut().enumerate() {
        let TableItem::Named(_,Expr::Function(f))=item else {continue};
        let Some(at)=f.body.iter().position(is_marker) else {continue};
        let vm1=matches!(&f.body[at],Stat::Call(Expr::Call(c,_)) if matches!(&**c,Expr::Name(n) if n==VM1_MARKER));
        if f.is_vararg {return Err("boot routing expects fixed-argument factories".into());}
        let receiver=f.params.first().ok_or("boot route has no root receiver")?.clone();
        let mut body=f.body.split_off(at);body.remove(0);
        if body.is_empty() {return Err("empty boot route".into());}
        // Keep the direct native aliases and the VM closures that consume them
        // together. Hoisting those aliases through mutable captured bindings
        // would discard Luau's builtin-call optimizations in the hot VM.
        let hot=body.iter().position(|s|matches!(s,Stat::Local(_,v) if v.iter().any(|e|
            path(e).is_some_and(|p|p.starts_with("bit32."))
            || matches!(e, Expr::Field(base, field) if matches!(&**base, Expr::Name(n) if n==&receiver) && field==&bx)
        )));
        let mut chunks=if let Some(at)=hot.filter(|&at|at>0) {
            let mut c=if vm1{partition_vm1(&body[..at].to_vec(),31,&mut rng)}else{let width=at.div_ceil(31);body[..at].chunks(width).map(|c|c.to_vec()).collect::<Vec<_>>()};c.push(body[at..].to_vec());c
        } else if vm1{partition_vm1(&body,32,&mut rng)}else{let width=body.len().div_ceil(body.len().min(32));body.chunks(width).map(|c|c.to_vec()).collect::<Vec<_>>()};
        let mut definitions=std::collections::HashMap::new();
        for (i,c) in chunks.iter().enumerate() {for s in c {match s {
            Stat::Local(n,_)=>for n in n {definitions.insert(n.clone(),i);},
            Stat::LocalFunction(n,_)=>{definitions.insert(n.clone(),i);},_=>{},
        }}}
        let mut cross=HashSet::new();
        for (i,c) in chunks.iter_mut().enumerate() {crate::compact::block(c,&mut |e|if let Expr::Name(n)=e {
            if definitions.get(n).is_some_and(|&at|at!=i) {cross.insert(n.clone());}
        });}
        // Determine which bindings remain immutable after their declaration.
        // Cache those at phase entry so nested VM helpers retain local/upvalue
        // reads rather than repeatedly fetching fields from the shared context.
        let mut writes=std::collections::HashMap::<String,usize>::new();
        fn expr_writes(e:&Expr,w:&mut std::collections::HashMap<String,usize>) {
            match e {
                Expr::Function(f)=>count_writes(&f.body,w),
                Expr::Index(a,b)|Expr::Binop(_,a,b)=>{expr_writes(a,w);expr_writes(b,w);},
                Expr::Field(a,_)|Expr::Unop(_,a)|Expr::Paren(a)=>expr_writes(a,w),
                Expr::Call(a,v)|Expr::Method(a,_,v)=>{expr_writes(a,w);for e in v {expr_writes(e,w);}},
                Expr::Table(v)=>for i in v {match i {TableItem::Keyed(k,v)=>{expr_writes(k,w);expr_writes(v,w);},TableItem::Named(_,v)|TableItem::Positional(v)=>expr_writes(v,w)}},
                Expr::IfElse{cond,then_,else_}|Expr::IfLet{value:cond,then_,else_,..}=>{expr_writes(cond,w);expr_writes(then_,w);expr_writes(else_,w);},
                _=>{},
            }
        }
        fn count_writes(b:&Block,w:&mut std::collections::HashMap<String,usize>) {
            fn write(e:&Expr,w:&mut std::collections::HashMap<String,usize>) {if let Expr::Name(n)=e {*w.entry(n.clone()).or_default()+=1;}}
            for s in b {match s {
                Stat::Local(n,v)=>{for n in n {*w.entry(n.clone()).or_default()+=1;}for e in v {expr_writes(e,w);}},
                Stat::LocalFunction(n,f)=>{*w.entry(n.clone()).or_default()+=1;count_writes(&f.body,w);},
                Stat::FunctionDecl{func,..}=>count_writes(&func.body,w),
                Stat::Assign(targets,v)=>{for e in targets {write(e,w);expr_writes(e,w);}for e in v {expr_writes(e,w);}},
                Stat::CompoundAssign{target,value,..}=>{write(target,w);expr_writes(target,w);expr_writes(value,w);},
                Stat::If{arms,else_body}=>{for(e,b)in arms {expr_writes(e,w);count_writes(b,w);}if let Some(b)=else_body {count_writes(b,w);}},
                Stat::Do(b)=>count_writes(b,w),
                Stat::While{cond,body}|Stat::Repeat{cond,body}=>{expr_writes(cond,w);count_writes(body,w);},
                Stat::NumericFor{start,end,step,body,..}=>{expr_writes(start,w);expr_writes(end,w);if let Some(e)=step {expr_writes(e,w);}count_writes(body,w);},
                Stat::GenericFor{exprs,body,..}=>{for e in exprs {expr_writes(e,w);}count_writes(body,w);},
                Stat::Return(v)=>for e in v {expr_writes(e,w);},
                Stat::Call(e)=>expr_writes(e,w),
                _=>{},
            }}
        }
        count_writes(&body,&mut writes);
        let mut hoisted=Vec::new();
        for c in &mut chunks {for s in c {match s {
            Stat::Local(bindings,values) if bindings.iter().any(|n|cross.contains(n))=>{
                hoisted.extend(bindings.iter().cloned());
                let lhs=bindings.iter().cloned().map(Expr::Name).collect();
                let rhs=if values.is_empty() {vec![Expr::Nil]} else {std::mem::take(values)};
                *s=Stat::Assign(lhs,rhs);
            },
            Stat::LocalFunction(name,fun) if cross.contains(name)=>{
                hoisted.push(name.clone());*s=Stat::Assign(vec![Expr::Name(name.clone())],vec![Expr::Function(fun.clone())]);
            },
            _=>{},
        }}}
        let mask=format!("{prefix}Mask{method}");let steps=format!("{prefix}Steps{method}");
        let frame=format!("{prefix}Frame{method}");
        let mut frame_used=HashSet::new();
        let slots=hoisted.iter().map(|n|{let slot=loop {let slot=rng.next()%60000+100;if frame_used.insert(slot) {break slot;}};(n.clone(),slot)}).collect::<std::collections::HashMap<_,_>>();
        let salt=rng.next() as u32;
        let meta=format!("{prefix}Meta{method}");
        let mut used=HashSet::new();
        let ids=(0..chunks.len()).map(|_|loop {let id=(rng.next() as u32)|1;if used.insert(id) {break id;}}).collect::<Vec<_>>();
        let mut digest=0u32;let mut entries=Vec::new();
        for (i,chunk) in chunks.iter_mut().enumerate() {
            let before=digest;
            let rot = ((i as u32 + 1).wrapping_mul(fold_mult).wrapping_add(fold_bias)) % 31 + 1;
            digest=digest.wrapping_add(ids[i]) ^ ids[i].rotate_left(rot);
            returns(chunk,&receiver,&pack,i+1==ids.len());
            if !matches!(chunk.last(),Some(Stat::Return(_))) {
                let next=ids.get(i+1).map(|id|Expr::Call(Box::new(Expr::Field(Box::new(Expr::Name(receiver.clone())),bx.clone())),vec![Expr::Num(*id as f64),Expr::Name(mask.clone()),Expr::Index(Box::new(Expr::Name(frame.clone())),Box::new(Expr::Num(guard[8] as f64)))])).unwrap_or(Expr::Nil);
                chunk.push(Stat::Return(vec![next]));
            }
            let mut referenced=HashSet::new();
            crate::compact::block(chunk,&mut |e|if let Expr::Name(n)=e {referenced.insert(n.clone());});
            let cached=hoisted.iter().filter(|n|definitions[*n]<i && writes.get(*n)==Some(&1) && referenced.contains(*n)).cloned().collect::<Vec<_>>();
            let cached_set=cached.iter().cloned().collect::<HashSet<_>>();
            crate::compact::block(chunk,&mut |e|if let Expr::Name(n)=e {
                if !cached_set.contains(n) {if let Some(slot)=slots.get(n) {
                    *e=Expr::Index(Box::new(Expr::Name(frame.clone())),Box::new(Expr::Num(*slot as f64)));
                }}
            });
            if !cached.is_empty() {
                let values=cached.iter().map(|n|Expr::Index(Box::new(Expr::Name(frame.clone())),Box::new(Expr::Num(slots[n] as f64)))).collect();
                chunk.insert(0,Stat::Local(cached,values));
            }
            let proof=format!("{prefix}Key{method}");
            let flow=ColdFlow::new(4,&format!("{prefix}Phase{method}_{i}"),format!("{receiver}.{bx}"),format!("{receiver}.{rol}"),proof.clone(),&mut rng);
            let fail="return nil,nil,true";
            // Validate the key before bit32 can coerce a malformed argument.
            let preflight=format!("if {receiver}.{ty}({frame})~=\"table\" or {receiver}.{ty}({proof})~=\"number\" then {fail} end;if not ({proof}>=0 and {proof}<4294967296 and {proof}%1==0) then {fail} end;");
            let marker=format!("{prefix}Execute{method}_{i}");
            let cases=vec![
                (flow.ids[0],format!("if {frame}[{}]~={receiver} or {frame}[{}]~={mask} or {receiver}.{steps}[0]~={frame} then {fail} end;{}",guard[0],guard[1],flow.next(1))),
                (flow.ids[1],format!("local Expected={frame}[{}];{frame}[{}]=nil;if {proof}~=Expected or {frame}[{}]~={} or {receiver}.{di}(2,\"f\")~={frame}[{}] then {fail} end;{frame}[{}]=nil;{}",guard[5],guard[5],guard[6],ids[i],guard[7],guard[6],flow.next(2))),
                // Install the handoff seal only after all entry checks succeed.
                (flow.ids[2],format!("{frame}[{}]={proof};{}",guard[8],flow.next(3))),
                (flow.ids[3],format!("{marker}()")),
            ];
            let mut routed=crate::parser::parse(&(preflight+&flow.render(cases,fail,&mut rng)))?;
            assert_eq!(insert_phase(&mut routed,&marker,&mut Some(std::mem::take(chunk))),1);
            *chunk=routed;
            let slot=loop {let v=1_100_000_000u32+(rng.next()%1_000_000_000) as u32;if function_slots.insert(v) {break v;}};
            let abi=(rng.next()%6) as usize;
            let arguments=[proof,frame.clone(),mask.clone()];
            let mut params=vec![receiver.clone()];
            params.extend(abi_table[abi].iter().map(|&j|arguments[j].clone()));
            additions.push(TableItem::Keyed(Expr::Num(-(slot as f64)),Expr::Function(Func{debug_name:None,noinline:false,native_hint:false,params,is_vararg:false,body:std::mem::take(chunk)})));
            entries.push(TableItem::Keyed(Expr::Num(ids[i] as f64),Expr::Table(vec![
                TableItem::Positional(Expr::Num((slot^salt^ticket) as f64)),
                TableItem::Positional(Expr::Num(before as f64)),
                TableItem::Positional(Expr::Num((abi as u32^salt^ticket) as f64)),
            ])));
        }
        rng.shuffle(&mut entries);
        // The functions and transcript records live in the constructor. Only
        // per-invocation state is installed at boot, directly into that root.
        additions.push(TableItem::Named(steps.clone(),Expr::Table(entries)));
        registries.push(steps.clone());
        let factory=ColdFlow::new(6,&format!("{prefix}Factory{method}"),format!("{receiver}.{bx}"),format!("{receiver}.{rol}"),ticket.to_string(),&mut rng);
        let fail="return function(...) end";
        let cases=vec![
            (factory.ids[0],format!("{meta}={receiver}.{gm}({receiver});{}",factory.next(1))),
            (factory.ids[1],format!("if {receiver}.{ty}({meta})~=\"table\" or {meta}[{ticket_slot}]~={ticket} then {fail} end;{}",factory.next(2))),
            (factory.ids[2],format!("{mask}={receiver}.{bx}({salt},{meta}[{ticket_slot}]);{}",factory.next(3))),
            (factory.ids[3],format!("if {receiver}.{steps}[0]~=nil then {fail} end;{receiver}.{steps}[0]={{}};{}",factory.next(4))),
            (factory.ids[4],format!("{receiver}.{steps}[0][{}],{receiver}.{steps}[0][{}],{receiver}.{steps}[0][{}],{receiver}.{steps}[0][{}],{receiver}.{steps}[0][{}]={receiver},{mask},{receiver}.{steps},{},{digest};{}",guard[0],guard[1],guard[2],guard[3],guard[4],ids.len(),factory.next(5))),
            (factory.ids[5],format!("return {receiver}:{router}({receiver}.{steps},{receiver}.{bx}({}, {mask}),{mask},{},{digest})",ids[0],ids.len())),
        ];
        f.body.extend(crate::parser::parse(&format!("local {meta},{mask};{}",factory.render(cases,fail,&mut rng)))?);
    }
    if registries.is_empty() {return Ok(registries);}
    let route_flow=ColdFlow::new(8,&format!("{prefix}Route"),"Xor".into(),"Rotate".into(),"Mask".into(),&mut rng);
    let [gate,fetch,check,detach,fold,invoke,finish,advance]=route_flow.ids[..] else {unreachable!()};
    let fail="return Fail()";
    let mut cases=vec![
        (gate,format!("if Frame[{}]~=RouteRoot or Frame[{}]~=Mask or Frame[{}]~=Steps or Frame[{}]~=Total or Frame[{}]~=Expected or Steps[0]~=Frame then {fail} end;if Count>=Total or Token==nil then {fail} end;Phase={fetch}",guard[0],guard[1],guard[2],guard[3],guard[4])),
        (fetch,format!("Wire=Xor(Token,Mask,Seal);Record=Steps[Wire];if Type(Record)~=TableType then {fail} end;Phase={check}")),
        (check,format!("if Record[2]~=Digest or Type(Record[1])~=NumberType or Type(Record[3])~=NumberType then {fail} end;Slot=-Xor(Record[1],Mask);Step=RouteRoot[Slot];if Type(Step)~=FunctionType then {fail} end;Phase={detach}")),
        (detach,format!("Abi=Xor(Record[3],Mask);RouteRoot[Slot]=nil;Steps[Wire]=nil;Record=nil;Phase={fold}")),
        (fold,format!("Count=Count+1;Digest=Xor((Digest+Wire)%4294967296,Rotate(Wire,(Count*{fold_mult}+{fold_bias})%31+1));Phase={invoke}")),
        (invoke,format!("local Key=RouteRoot:{derive}(Frame,Wire,Count,Digest,Mask);if Key==nil then {fail} end;Frame[{}],Frame[{}]=Key,Wire;local A,B,C=RouteRoot:{shuffle}(Abi,Key,Frame,Mask);Token,Packet,Abort=Step(RouteRoot,A,B,C);if Frame[{}]~=nil or Frame[{}]~=nil or Frame[{}]~=Key then {fail} end;Frame[{}]=nil;Seal=Key;Step=nil;Phase={finish}",guard[5],guard[6],guard[5],guard[6],guard[8],guard[8])),
        (finish,format!("if Packet~=nil then if Abort or (Token==nil and Count==Total and Digest==Expected) then Clear();return Unpack(Packet,1,Packet.n) end;{fail} end;Phase={advance}")),
        (advance,format!("if Token==nil then {fail} end;Phase={gate}")),
    ];
    for (_,body) in &mut cases {
        for (i,phase) in route_flow.ids.iter().enumerate() {
            if let Some(prefix)=body.strip_suffix(&format!("Phase={phase}")) {
                *body=format!("{prefix}{}",route_flow.next(i));break;
            }
        }
    }
    let dispatch=route_flow.render(cases,fail,&mut rng);
    let root_name=format!("{prefix}Root");
    let dispatch=dispatch.replace("RouteRoot",&root_name);
    let cleanup=guard.iter().map(|slot|format!("Frame[{slot}]=nil")).collect::<Vec<_>>().join(";");
    let source=format!(r#"return function({root_name},Steps,Token,Mask,Total,Expected)
local Xor,Rotate,Unpack,Type={root_name}.{bx},{root_name}.{rol},{root_name}.{unpack},{root_name}.{ty}
local NativeTag={root_name}.{schar}(91,67,93)
if {root_name}.{di}(Xor,"s")~=NativeTag or {root_name}.{di}(Rotate,"s")~=NativeTag or {root_name}.{di}(Unpack,"s")~=NativeTag then return function(...) end end
local FunctionType=Type(function() end)
local TableType=Type({{}})
local NumberType=Type(0)
if Type(Steps)~=TableType then return function(...) end end
local Frame=Steps[0]
local function Clear() Steps[0]=nil;if Type(Frame)==TableType then {cleanup} end end
local function Fail() Clear();return function(...) end end
local Meta={root_name}.{gm}({root_name});if Type(Meta)~=TableType or Meta[{ticket_slot}]~={ticket} or Type(Frame)~=TableType then {fail} end
Frame[{}]={root_name}.{di}(1,"f")
local Count,Digest,Seal=0,0,0
local Wire,Step,Packet,Abort,Record,Slot,Abi
{dispatch}
end
"#,guard[7]);
    let mut parsed=crate::parser::parse(&source)?;
    let Stat::Return(v)=parsed.remove(0) else {unreachable!()};
    additions.push(TableItem::Named(router,v.into_iter().next().unwrap()));
    let helper=ColdFlow::new(5,&format!("{prefix}KeyFlow"),"X".into(),"O".into(),"M".into(),&mut rng);
    let x_b = if rng.next() & 1 == 0 { "X(L(B,4),H(B,5))+B" } else { "B+X(H(B,5),L(B,4))" };
    let v_b = if rng.next() & 1 == 0 { "S+K[S%4+1]" } else { "K[S%4+1]+S" };
    let a_u = if rng.next() & 1 == 0 { "A+X(U,V)" } else { "X(V,U)+A" };
    let x_a = if rng.next() & 1 == 0 { "X(L(A,4),H(A,5))+A" } else { "A+X(H(A,5),L(A,4))" };
    let v_a = if rng.next() & 1 == 0 { "S+K[H(S,11)%4+1]" } else { "K[H(S,11)%4+1]+S" };
    let b_u = if rng.next() & 1 == 0 { "B+X(U,V)" } else { "X(V,U)+B" };
    let helper_cases=vec![
        (helper.ids[0],format!("U=({x_b})%4294967296;V=({v_b})%4294967296;{}",helper.next(1))),
        (helper.ids[1],format!("A=({a_u})%4294967296;S=(S+2654435769)%4294967296;{}",helper.next(2))),
        (helper.ids[2],format!("U=({x_a})%4294967296;V=({v_a})%4294967296;{}",helper.next(3))),
        (helper.ids[3],format!("B=({b_u})%4294967296;I=I+1;if I==32 then {} else {} end",helper.next(4),helper.next(0))),
        (helper.ids[4],"return X(A,B)".into()),
    ];
    let helper_dispatch=helper.render(helper_cases,"return",&mut rng);
    let numeric_check=["W","C","D","M"].iter().map(|n|format!("if R.{ty}({n})~=\"number\" then return end;if not ({n}>=0 and {n}<4294967296 and {n}%1==0) then return end;")).collect::<String>();
    let code=format!(r#"return function(R,F,W,C,D,M,Unused0,Unused1)
if R.{ty}(F)~="table" or F[{}]~=R or F[{}]~=M or R.{di}(2,"f")~=F[{}] then return end
{numeric_check}
local X,L,H,O=R.{bx},R.{shl},R.{shr},R.{rol};local K={{M,{ticket},D,C}};local A,B,S=W,D,0
local I,U,V=0,nil,nil
{helper_dispatch}
end"#,guard[0],guard[1],guard[7]);
    let mut parsed=crate::parser::parse(&code)?;
    let Stat::Return(v)=parsed.remove(0) else {unreachable!()};
    additions.push(TableItem::Named(derive,v.into_iter().next().unwrap()));
    let arg_names = ["K", "F", "M"];
    let flow=ColdFlow::new(9,&format!("{prefix}AbiFlow"),format!("R.{bx}"),format!("R.{rol}"),"K".into(),&mut rng);
    let select=abi_table.iter().enumerate().map(|(i,_)|(i as i64,flow.next(i+3))).collect::<Vec<_>>();
    let mut select_dispatch=String::new();
    crate::core2::build_range_dispatch(&mut select_dispatch,"I",&select,"return",1,&mut rng);
    let mut cases=vec![
        (flow.ids[0],format!("if F[{}]~=R or F[{}]~=M then return end;{}",guard[0],guard[1],flow.next(1))),
        (flow.ids[1],format!("if F[{}]~=K or R.{di}(2,\"f\")~=F[{}] then return end;{}",guard[5],guard[7],flow.next(2))),
        (flow.ids[2],select_dispatch),
    ];
    for (abi, perm) in abi_table.iter().enumerate() {
        let joined = perm.iter().map(|&j| arg_names[j]).collect::<Vec<_>>().join(",");
        cases.push((flow.ids[abi+3], format!("return {joined}")));
    }
    let dispatch=flow.render(cases,"return",&mut rng);
    let code=format!("return function(R,I,K,F,M) if R.{ty}(F)~=\"table\" or R.{ty}(K)~=\"number\" or R.{ty}(I)~=\"number\" then return end;if not (K>=0 and K<4294967296 and K%1==0 and I>=0 and I<6 and I%1==0) then return end;{dispatch} end");
    let mut parsed=crate::parser::parse(&code)?;
    let Stat::Return(v)=parsed.remove(0) else {unreachable!()};
    additions.push(TableItem::Named(shuffle,v.into_iter().next().unwrap()));
    items.extend(additions);
    Ok(registries)
}

fn capture_shift(items:&mut Vec<TableItem>,wanted:&str,fallback:&str)->String {
    if let Some(k)=items.iter().find_map(|i|match i {TableItem::Named(k,v) if path(v).as_deref()==Some(wanted)=>Some(k.clone()),_=>None}) {return k;}
    let (base,member)=wanted.split_once('.').unwrap();
    items.push(TableItem::Named(fallback.into(),Expr::Field(Box::new(Expr::Name(base.into())),member.into())));fallback.into()
}

#[cfg(test)]
mod tests {
    #[test]
    fn compact_cold_dispatch_runs_all_phases_and_rejects_other_ids() {
        let mut fixture=String::from("local X,O=bit32.bxor,bit32.lrotate\n");
        let mut cases_checked=0;
        for seed in [1,7,42,9023744658744808297] {
            for count in [4,5,6,8,9] {
                let mut rng=crate::emit::Rng::new(seed);
                let flow=super::ColdFlow::new(count,"Cold","X".into(),"O".into(),"Key".into(),&mut rng);
                let cases=(0..count).map(|i|(flow.ids[i],format!("Trace[#Trace+1]={i};{}",if i+1==count {"return true".into()}else{flow.next(i+1)}))).collect();
                let source=flow.render(cases,"return false",&mut rng);
                assert_eq!(source.matches("ColdSelector==").count(),count+2);
                let prefix=format!("local ColdState=X({},ColdPad,Key)",flow.ids[0]);
                assert_eq!(source.matches(&prefix).count(),1);
                let injected=source.replacen(&prefix,&format!("local ColdState=X(EntryOverride or {},ColdPad,Key)",flow.ids[0]),1);
                fixture.push_str(&format!("do local function Run(Key,EntryOverride)local Trace={{}};local function Execute() {injected} end;local Ok=Execute();return Ok,Trace end\n"));
                fixture.push_str(&format!("for _,Key in {{0,4294967295,305419896}} do local Ok,T=Run(Key);assert(Ok and #T=={count});for I=1,#T do assert(T[I]==I-1) end end\n"));
                let live=flow.ids.iter().map(|id|format!("[{id}]=true")).collect::<Vec<_>>().join(",");
                fixture.push_str(&format!("local Live={{{live}}};for Bad=0,101 do if not Live[Bad] then local Ok,T=Run(305419896,Bad);assert(Ok==false and #T==0) end end;local Ok,T=Run(305419896,4294967295);assert(Ok==false and #T==0);end\n"));
                cases_checked+=103-count;
            }
        }
        fixture.push_str(&format!("print('COMPACT_HELPER_STATES_OK:{cases_checked}')\n"));
        crate::parser::parse(&fixture).unwrap();
        std::fs::create_dir_all("target/helper-states").unwrap();
        std::fs::write("target/helper-states/states.luau",fixture).unwrap();
    }
    #[test]
    fn cold_flow_is_seeded_keyed_and_leaves_unmarked_functions_unchanged() {
        let mut layouts=std::collections::HashSet::new();
        for seed in 1..=8 {
            let mut rng=crate::emit::Rng::new(seed);
            let flow=super::ColdFlow::new(4,"Cold","X".into(),"O".into(),"Key".into(),&mut rng);
            assert_eq!(flow.ids.iter().collect::<std::collections::HashSet<_>>().len(),4);
            assert!(flow.ids.iter().all(|id|(10..=100).contains(id)));
            let cases=(0..4).map(|i|(flow.ids[i],if i==3{"return".into()}else{flow.next(i+1)})).collect();
            let source=flow.render(cases,"return",&mut rng);
            assert!(source.contains("while true do"));
            assert!(source.contains("O(ColdPad,"));
            assert!(source.contains(",ColdPad,Key)"));
            assert_eq!(source.matches("ColdSelector==").count(),6);
            assert!(!source.contains("ColdSelector<") && !source.contains("ColdSelector>"));
            crate::parser::parse(&source).unwrap();layouts.insert(source);
        }
        assert_eq!(layouts.len(),8);
        let mut root=vec![crate::ast::TableItem::Named("vm3".into(),crate::ast::Expr::Function(crate::ast::Func{debug_name:None,noinline:false,native_hint:false,
            params:vec!["R".into()],is_vararg:false,body:crate::parser::parse("while true do local opcode=R[1];if opcode==1 then return end end").unwrap(),
        }))];
        let before=root.clone();assert!(super::apply(&mut root,42).unwrap().is_empty());assert_eq!(root,before);
    }
    #[test]
    fn vm1_partitions_vary_without_reordering_dependencies() {
        let body=crate::parser::parse(&(0..100).map(|i|format!("consume({i});")).collect::<String>()).unwrap();
        let mut layouts=std::collections::HashSet::new();
        for seed in 1..=8 {
            let pieces=super::partition_vm1(&body,31,&mut crate::emit::Rng::new(seed));
            assert!((16..=31).contains(&pieces.len()));
            assert_eq!(pieces.iter().flatten().cloned().collect::<Vec<_>>(),body);
            layouts.insert(pieces.iter().map(Vec::len).collect::<Vec<_>>());
        }
        assert!(layouts.len()>1);
    }
    #[test]
    fn lifted_phases_share_mutations_and_keep_returned_closures() {
        let (slot,key)=crate::core2::boot_ticket(42);
        let source=format!(r#"
local root={{bx=bit32.bxor,rot=bit32.lrotate,pack=table.pack,unpack=table.unpack,gm=getmetatable,ty=type,
boot=function(self)
__LF_VM1_BOOT_FLOW()
local value=0
local factory=function() local function change() value+=1 end;return change end
local first=factory()
local a,b,c,d,e,f,g,h,i,j,k,l=1,2,3,4,5,6,7,8,9,10,11,12
first();a+=1;b+=1;c+=1;d+=1;e+=1;f+=1;g+=1;h+=1;i+=1;j+=1;k+=1;l+=1
local function change() value+=2;return value end
change();first()
local function read() return value end
return read,change,value,a+l,nil,false
end}}
setmetatable(root,{{[{slot}]={key}}})
local read,change,value,sum,missing,flag=root:boot()
assert(value==4 and sum==15 and missing==nil and flag==false)
assert(read()==4 and change()==6 and read()==6)
print('ROOT_PHASE_STATE_OK')
"#);
        let canonical=crate::parser::unique_generated_locals(&source,42).unwrap();
        let mut block=crate::parser::parse(&canonical).unwrap();
        let crate::ast::Stat::Local(_,values)=&mut block[0] else {panic!("fixture root missing")};
        let crate::ast::Expr::Table(items)=&mut values[0] else {panic!("fixture root is not a table")};
        let registries=super::apply(items,42).unwrap();assert_eq!(registries.len(),1);
        crate::lower::lower(&block).unwrap();
        // The Rust reference VM has no bit32 library. Execute this generated
        // fixture through the actual Luau runtimes in tests/boot_routes.py.
        let directory=std::path::Path::new("target/rootphase-fixtures");std::fs::create_dir_all(directory).unwrap();
        std::fs::write(directory.join("shared-state.luau"),crate::pretty::render_block(&block).unwrap()).unwrap();
        let mut denied=block.clone();
        let crate::ast::Stat::Local(names,_)=&denied[0] else {unreachable!()};
        let root_name=names[0].clone();
        let crate::ast::Stat::Local(_,values)=&block[0] else{unreachable!()};
        let crate::ast::Expr::Table(items)=&values[0] else{unreachable!()};
        let (derive,fun)=items.iter().find_map(|item|if let crate::ast::TableItem::Named(n,crate::ast::Expr::Function(f))=item{n.ends_with("Derive").then_some((n,f))}else{None}).unwrap();
        let crate::ast::Stat::If{arms,..}=&fun.body[0] else{unreachable!()};
        fn number(e:&crate::ast::Expr)->Option<i64>{match e{crate::ast::Expr::Num(n)=>Some(*n as i64),crate::ast::Expr::Unop(op,e) if op=="-"=>Some(-number(e)?),_=>None}}
        let mut condition=arms[0].0.clone();let mut fields=vec![];
        crate::compact::expr(&mut condition,&mut |e|if let crate::ast::Expr::Index(base,key)=e{if matches!(&**base,crate::ast::Expr::Name(n) if n=="F"){fields.push(number(key).unwrap());}});
        assert_eq!(fields.len(),3);
        let mut oracle=crate::pretty::render_block(&vec![block[0].clone()]).unwrap();
        oracle.push_str(&format!("local function Check(W,C,D,M,Expected) local F={{[{}]={root_name},[{}]=M,[{}]=debug.info(1,'f')}};local Key={root_name}:{derive}(F,W,C,D,M);assert(Key==Expected) end\n",fields[0],fields[1],fields[2]));
        for (wire,count,digest,mask) in [(0u32,0u32,0u32,0u32),(1,1,7,19),(u32::MAX,5,0x5d3,u32::MAX),(123,32,0xaabbccdd,0x7fffffff)] {
            let (a,b)=crate::emit::xtea_encrypt_block(wire,digest,&[mask,key,digest,count]);
            oracle.push_str(&format!("Check({wire},{count},{digest},{mask},{})\n",a^b));
        }
        oracle.push_str("print('BOOT_HELPER_ORACLE_OK')");
        std::fs::write(directory.join("helper-oracle.luau"),oracle).unwrap();
        let at=denied.iter().position(|s|matches!(s,crate::ast::Stat::Local(_,v) if v.iter().any(|e|matches!(e,crate::ast::Expr::Method(_,n,_) if n=="boot")))).unwrap();
        denied.truncate(at);
        denied.extend(crate::parser::parse(&format!("local result={root_name}:boot();assert(type(result)=='function');print('HELPER_DENIED_OK')")).unwrap());
        for (name,text) in [("wrong-number","return (Key+1)%4294967296"),("string-key","return 'key'"),("nil-key","return nil"),("nan-key","return 0/0"),("fractional-key","return 0.5"),("overflow-key","return 4294967296"),("negative-key","return -1")] {
            let mut mutant=denied.clone();let mut changed=0;
            let replacement=crate::parser::parse(text).unwrap();
            let crate::ast::Stat::Return(v)=&replacement[0] else {unreachable!()};
            crate::compact::block(&mut mutant,&mut |e|if let crate::ast::Expr::Method(_,n,args)=e {
                if n.ends_with("Shuffle") && args.len()==4 {args[1]=v[0].clone();changed+=1;}
            });
            assert_eq!(changed,1);
            std::fs::write(directory.join(format!("{name}.luau")),crate::pretty::render_block(&mutant).unwrap()).unwrap();
        }
        let mut stripped=denied.clone();let mut changed=0;
        crate::compact::block(&mut stripped,&mut |e|if let crate::ast::Expr::Call(f,args)=e {
            if matches!(&**f,crate::ast::Expr::Field(_,n) if n=="bx") && args.len()==3 && matches!(args[2],crate::ast::Expr::Index(..)){args.pop();changed+=1;}
        });
        assert!(changed>0);
        std::fs::write(directory.join("stripped-seal.luau"),crate::pretty::render_block(&stripped).unwrap()).unwrap();
        let mut receipt=denied.clone();let mut changed=0;
        let crate::ast::Stat::Local(_,values)=&mut receipt[0] else{unreachable!()};
        let crate::ast::Expr::Table(items)=&mut values[0] else{unreachable!()};
        fn corrupt_receipt(block:&mut crate::ast::Block,changed:&mut usize) {
            for s in block {match s {
                crate::ast::Stat::Assign(_,values)=>{
                if values.len()==1 && matches!(&values[0],crate::ast::Expr::Name(n) if n.starts_with("__BootRouteKey")) {
                    values[0]=crate::ast::Expr::Binop("%".into(),Box::new(crate::ast::Expr::Binop("+".into(),Box::new(values[0].clone()),Box::new(crate::ast::Expr::Num(1.0)))),Box::new(crate::ast::Expr::Num(4294967296.0)));*changed+=1;
                }
                },
                crate::ast::Stat::If{arms,else_body}=>{for(_,b)in arms{corrupt_receipt(b,changed);}if let Some(b)=else_body{corrupt_receipt(b,changed);}},
                crate::ast::Stat::While{body,..}|crate::ast::Stat::Do(body)=>corrupt_receipt(body,changed),
                _=>{},
            }}
        }
        for item in items {if let crate::ast::TableItem::Keyed(_,crate::ast::Expr::Function(f))=item {
            assert!(f.body.iter().any(|s|matches!(s,crate::ast::Stat::While{cond:crate::ast::Expr::Bool(true),..})));
            corrupt_receipt(&mut f.body,&mut changed);
        }}
        assert!(changed>0);
        std::fs::write(directory.join("bad-receipt.luau"),crate::pretty::render_block(&receipt).unwrap()).unwrap();
        let mut state=denied.clone();let mut changed=0;
        let crate::ast::Stat::Local(_,values)=&mut state[0] else{unreachable!()};
        let crate::ast::Expr::Table(items)=&mut values[0] else{unreachable!()};
        for item in items {if let crate::ast::TableItem::Keyed(_,crate::ast::Expr::Function(f))=item {
            for s in &mut f.body {if let crate::ast::Stat::Local(names,values)=s {
                if names.len()==1 && names[0].starts_with("__BootRoutePhase") && names[0].ends_with("State") {
                    let crate::ast::Expr::Call(_,args)=&mut values[0] else{unreachable!()};
                    let crate::ast::Expr::Num(id)=&mut args[0] else{unreachable!()};
                    *id=(*id as u32 ^ u32::MAX) as f64;changed+=1;
                }
            }}
        }}
        assert!(changed>0);
        std::fs::write(directory.join("wrong-phase-state.luau"),crate::pretty::render_block(&state).unwrap()).unwrap();
    }
}
