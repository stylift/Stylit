//! Cold reader receipts and seeded operand snapshot representations. These
//! complicate independent reuse; a host controlling execution can still inspect
//! the receipts and decoded values. Neither mechanism is a new cipher.
use crate::emit::Rng;

/// Two dense slots, with a seeded role order. All closures that capture one
/// local still share its exact descriptor; closing it retains the usual
/// individual value box and garbage-collection semantics.
#[derive(Clone,Copy,Debug)]
pub(crate) struct CaptureLayout {pub storage:usize,pub index:usize}
impl CaptureLayout {
    pub fn derive(seed:u64)->Self {
        if Rng::new(seed^0x5f31_9a0d_c84e_627b).next()&1==0 {Self{storage:1,index:2}}else{Self{storage:2,index:1}}
    }
    pub fn handler(&self,source:&str)->String {
        if self.storage==1 {return source.into();}
        source.replace("u[1]","u[@CAP_STORAGE@]").replace("u[2]","u[@CAP_INDEX@]")
            .replace("PH[1]","PH[@CAP_STORAGE@]").replace("PH[2]","PH[@CAP_INDEX@]")
            .replace("u={R,sr}","u={sr,R}")
            .replace("@CAP_STORAGE@",&self.storage.to_string()).replace("@CAP_INDEX@",&self.index.to_string())
    }
}

/// Re-mask a reached instruction's mutable cache once, before publishing its
/// frozen snapshot. The wire stream and cipher rounds do not change. Callers
/// supply already-decoded row/offset values, never guest-controlled indices.
pub(crate) fn rewrite_row(row:&str,mask:&str,key:&str,factor:u32,mode:&str)->String {
    format!("local RwMix=Bxor({key},{row}*{factor});local RwMode={mode};if RwMode==0 then RwMix=Bxor(RwMix,Brol(RwMix,7),Brol(RwMix,19)) elseif RwMode==1 then RwMix=(RwMix+Brol(RwMix,11))%4294967296 elseif RwMode==2 then RwMix=Bxor(Brol(RwMix,13),Brsh(RwMix,3)) else RwMix=Bxor((RwMix+Brol(RwMix,17))%4294967296,Brol(RwMix,29)) end;local RwMask=Bxor({mask},RwMix);if RwMask=={mask} then RwMask=Bxor({mask},1) end;local RwDelta=Bxor({mask},RwMask);for RwI=1,4 do OpCols[RowOff+RwI]=Bxor(OpCols[RowOff+RwI],RwDelta) end;proto[9][{row}]=Bxor(proto[9][{row}],Bband(RwDelta,255));{mask}=RwMask;")
}

/// Referenced keys are prepared at reached sites, not while walking the CFB
/// prefix. Full capsule unwrapping/rewrapping is the same as the eager path.
pub(crate) fn capsule_preparer(seed:u64,has_synth:bool)->String {
    let [_,_,_,_,off,id]=crate::constants::slots(seed);
    let caller_guard=if has_synth {"Caller~=RUN and (Caller~=FetchTail or dinfo(3,\"f\")~=RUN)"}else{"Caller~=RUN"};
    format!(r#"local CapsulePermit
local function PrepareCapsule(Pc)
 local Grant=CapsulePermit;CapsulePermit=nil
 if Guard[1] or Grant==nil or Grant~=Pc then Guard[1]=true;return end
 local Ref=proto[16][Pc];local Owned=CapsuleBank[CodeMeta]
 if Ref==nil then if Owned and Owned[Pc] then Guard[1]=true;return end;return true end
 local Caller=dinfo(2,"f");if {caller_guard} then Guard[1]=true;return end
 if Bty(Ref)==TyTb then if Owned and Owned[Pc]==Ref and isfrz(Ref) then return true end;Guard[1]=true;return end
 if Owned and Owned[Pc] then Guard[1]=true;return end
 if Bty(Ref)~=TyNu or Ref<1 or Ref%1~=0 then Guard[1]=true;return end
 local Ki=Ref-1;local Desc=proto[6][Ref];local Key=CodeMeta[8]
 if not Desc or Bxor(Desc[{id}],VmPcKey)~=Ki or not Key or not isfrz(Key) then Guard[1]=true;return end
 local P0,P1,P2,P3=Bsun(Fmt4,readstr(PAY,Desc[{off}],16))
 local A,B,C,D=nbd2(Bxor(Ki,3305111552),Key[1],Key[2],Key[3],Key[4])
 local E,F,G,H=nbd2(Pc-1,Key[1],Key[2],Key[3],Key[4])
 local Cap=frz({{Bxor(P0,A,E),Bxor(P1,B,F),Bxor(P2,C,G),Bxor(P3,D,H),Ki}})
 if not Owned then Owned={{}};CapsuleBank[CodeMeta]=Owned end;Owned[Pc]=Cap;proto[16][Pc]=Cap
 return true
end
"#)
}

/// Derive an existing per-prototype capsule key on first authorized invocation.
/// The key domain and full XTEA combiner are unchanged. Buffers hold temporary
/// numeric material only and are wiped; frozen numeric words are cached.
pub(crate) fn function_key_cache()->&'static str {
    r#"local FunctionKeyBind,FunctionKeyFor=(function()
local Keys=sm({},{__mode="k"});local Core
local function Fail()Guard[1]=true end
return function(F)
 if Core~=nil then return Fail() end;Core=F
end,function(proto,Meta)
 if Guard[1] or dinfo(2,"f")~=Core or Meta~=proto[14] then return Fail() end
 local Entry=Keys[Meta]
 if Entry then
  if Entry[1]~=proto or Meta[8]~=Entry[2] or Meta[6]~=nil then return Fail() end
  return Entry[2],Entry[3]
 end
 local Seed=Meta[6]
 if Meta[8]~=nil or Bty(Seed)~=TySt or #Seed~=16 then return Fail() end
 local Bytes=bfs(Seed)
 local A,B,C,D=Bru32(Bytes,0),Bru32(Bytes,4),Bru32(Bytes,8),Bru32(Bytes,12)
 A,B,C,D=xcombw(A,B,C,D,KeyRoot0,KeyRoot1,KeyRoot2,KeyRoot3)
 Bwu32(Bytes,0,A);Bwu32(Bytes,4,B);Bwu32(Bytes,8,C);Bwu32(Bytes,12,D)
 local Key=frz({Bru32(Bytes,0),Bru32(Bytes,4),Bru32(Bytes,8),Bru32(Bytes,12)})
 local E,F=xbd(1396982577,0,A,B,C,D)
 local G,H=xbd(1396982578,0,A,B,C,D)
 local DataKey=frz({E,F,G,H});E,F,G,H=nil,nil,nil,nil
 Bfl(Bytes,0,0,16);A,B,C,D,Bytes,Seed=nil,nil,nil,nil,nil,nil
 Keys[Meta]=frz({proto,Key,DataKey});Meta[8]=Key;Meta[6]=nil
 return Key,DataKey
end
end)()
"#
}

/// A ticket word is not authority to execute an arbitrary VM1 prototype. The
/// registry stays in this factory's closure rather than in boot phase cells.
/// Captured owner identities and registered caller/upvalue pairs are required;
/// the entry is consumed once, and only RUN can register a reached child.
pub(crate) fn bootstrap_owners(entry:usize)->String {
    format!(r#"local V1BindCore,V1Register,V1Authorize,V1RegisterEntry=(function(OwnerEnv,OwnerProtos,OwnerPay,OwnerGuard,OwnerEntry)
local Allowed=sm({{}},{{__mode="k"}})
local Core,EntryRegistered=nil,false
local function Fail()OwnerGuard[1]=true;return false end
return function(F)
 if Core~=nil then return Fail() end;Core=F
end,function(F,P,U)
 if OwnerGuard[1] or dinfo(2,"f")~=Core then return Fail() end
 Allowed[F]=frz({{P,U,false}})
end,function(F,P,U,E,Ps,Pay,G)
 local Rec=Allowed[F]
 if OwnerGuard[1] or not Rec or not isfrz(Rec) or Rec[1]~=P or Rec[2]~=U or E~=OwnerEnv or Ps~=OwnerProtos or Pay~=OwnerPay or G~=OwnerGuard then return Fail() end
 if Rec[3] then Allowed[F]=nil end
 return true
end,function(F,U)
 if OwnerGuard[1] or EntryRegistered or Core==nil then return Fail() end
 EntryRegistered=true;Allowed[F]=frz({{OwnerEntry,U,true}})
end
end)(GTAB,PROTOS,PAY,Guard,PROTOS[{entry}])
"#)
}

/// Apply the VM1 read boundary to its decoder. Keep anchors exact so a decoder
/// refactor cannot silently omit an ownership or instruction-use check.
pub(crate) fn bootstrap_constant_access(decoder:&str)->String {
    let caller="if Guard[1] then return end";
    let slot="local ki=cap[3];";
    assert_eq!(decoder.matches(caller).count(),1);
    assert_eq!(decoder.matches(slot).count(),1);
    decoder.replacen(caller,"if Guard[1] then return end;if dinfo(2,\"f\")~=V1Executor then Guard[1]=true;return end",1)
        .replacen(slot,"local ki=cap[3];local Use=V1Sites[cap[1]];if not Use or not isfrz(Use) or Use[1]~=cap[2] or Use[2]~=ki then Guard[1]=true;return end;",1)
}

/// Private VM vector field names, decoded once after the root key is available.
/// Numeric slots and byte masks vary by build. These are public builtin words,
/// not guest constants or secrets retained from protected function execution.
/// Resolve indexed names into one-hot selectors at startup: generic vector
/// string indexing is expensive. Only finite instruction/byte vectors use this
/// helper; guest vector values and their NaN/infinity/signed-zero semantics are
/// never rewritten into dot products.
pub(crate) struct VectorFields {
    slots:[u32;3],
    encoded:[u8;3],
    pads:[u8;3],
    roots:[usize;3],
    rotations:[u32;3],
    order:[usize;3],
}
impl VectorFields {
    pub fn derive(seed:u64,words:[u32;4])->Self {
        let mut rng=Rng::new(seed^0x32ac_658f_0de4_b791);
        let mut pool=(64..=255).collect::<Vec<u32>>();rng.shuffle(&mut pool);
        let slots=[pool[0],pool[1],pool[2]];
        let pads=std::array::from_fn(|_|rng.next() as u8);
        let roots=std::array::from_fn(|_|(rng.next()%4) as usize);
        let rotations=std::array::from_fn(|_|(rng.next()%31+1) as u32);
        let encoded=std::array::from_fn(|i|b"xyz"[i]^(words[roots[i]].rotate_right(rotations[i]) as u8)^pads[i]);
        let mut order=[0,1,2];rng.shuffle(&mut order);
        Self{slots,encoded,pads,roots,rotations,order}
    }
    pub fn prelude(&self)->String {
        let entries=self.order.iter().map(|&i|format!("[{}]=schar(Bxor({},Bband(Bror(Root{},{}),255),{}))",
            self.slots[i],self.encoded[i],self.roots[i],self.rotations[i],self.pads[i])).collect::<Vec<_>>().join(",");
        let mut text=format!("local VectorAxes=frz({{{entries}}})\nlocal VectorProbe=Vcr(1,2,4)\nlocal VectorProjectors={{[0]=VectorAxes}}\n");
        for &i in &self.order {
            text.push_str(&format!("do local VectorCode=VectorProbe[VectorAxes[{}]];VectorProjectors[{}]=Vcr(VectorCode==1 and 1 or 0,VectorCode==2 and 1 or 0,VectorCode==4 and 1 or 0) end\n",self.slots[i],self.slots[i]));
        }
        text.push_str("frz(VectorProjectors)\n");
        text
    }
    pub fn bind(&self)->String {
        format!("local VectorPick0,VectorPick1,VectorPick2=VectorProjectors[{}],VectorProjectors[{}],VectorProjectors[{}]\n",self.slots[0],self.slots[1],self.slots[2])
    }
    pub fn read(&self,vector:&str,axis:usize)->String {
        format!("Vdot({vector},VectorPick{axis})")
    }
}

/// A reversible, opcode/prototype-bound cyclic operand transform. Seven-bit
/// taps preserve compact varint widths above the lowest group. This diversifies
/// the custom wire representation; it is not an additional cipher. Restoration
/// happens only during first block unlock, never in warm operand reads.
#[derive(Clone, Debug)]
pub(crate) struct OperandBraid {
    order:[usize;4],
    factors:[u32;4],
    wire:[u32;4],
    salts:[u32;4],
    modes:[u8;4],
}
impl OperandBraid {
    pub fn derive(seed:u64)->Self {
        let mut rng=Rng::new(seed^0x438c_d975_16b2_ef0a);
        let mut order=[0,1,2,3];rng.shuffle(&mut order);
        let mut modes=[0,1,2,(rng.next()%3)as u8];rng.shuffle(&mut modes);
        Self{order,factors:std::array::from_fn(|_|((rng.next()%31)as u32)*2+3),
            wire:std::array::from_fn(|_|((rng.next()%31)as u32)*2+1),
            salts:std::array::from_fn(|_|(rng.next()%128)as u32),
            modes}
    }
    fn tap(&self,from:u32,opcode:u8,prototype:u16,i:usize)->u32 {
        ((from&127)*self.factors[i]+u32::from(opcode)*self.wire[i]+u32::from(prototype)+self.salts[i])&127
    }
    pub fn encode(&self,cols:&mut [u32;4],opcode:u8,prototype:u16) {
        for i in 0..4 {
            let to=self.order[(i+1)%4];let tap=self.tap(cols[self.order[i]],opcode,prototype,i);
            cols[to]=match self.modes[i] {
                0=>cols[to]^tap,
                1=>(cols[to]&!127)|((cols[to].wrapping_add(tap))&127),
                _=>(cols[to]&!127)|((cols[to].wrapping_sub(tap))&127),
            };
        }
    }
    #[cfg(test)]
    fn decode(&self,cols:&mut [u32;4],opcode:u8,prototype:u16) {
        for i in (0..4).rev() {
            let to=self.order[(i+1)%4];let tap=self.tap(cols[self.order[i]],opcode,prototype,i);
            cols[to]=match self.modes[i] {
                0=>cols[to]^tap,
                1=>(cols[to]&!127)|((cols[to].wrapping_sub(tap))&127),
                _=>(cols[to]&!127)|((cols[to].wrapping_add(tap))&127),
            };
        }
    }
    pub fn restore_luau(&self)->String {
        let names=["Bd0","Bd1","Bd2","Bd3"];
        let mut s=String::from("local Bd0,Bd1,Bd2,Bd3=Bxor(OpCols[RowOff+1],VmMask,BCs0),Bxor(OpCols[RowOff+2],VmMask,BCs1),Bxor(OpCols[RowOff+3],VmMask,BCs2),Bxor(OpCols[RowOff+4],VmMask,BCs3);");
        for i in (0..4).rev() {
            let from=names[self.order[i]];let to=names[self.order[(i+1)%4]];
            let tap=format!("Bband(Bband({from},127)*{}+Bw*{}+VmPcKey+{},127)",self.factors[i],self.wire[i],self.salts[i]);
            let value=match self.modes[i] {
                0=>format!("Bxor({to},{tap})"),
                1=>format!("Brep({to},Bband({to}-{tap},127),0,7)"),
                _=>format!("Brep({to},Bband({to}+{tap},127),0,7)"),
            };
            s.push_str(&format!("{to}={value};"));
        }
        s.push_str("OpCols[RowOff+1],OpCols[RowOff+2],OpCols[RowOff+3],OpCols[RowOff+4]=Bxor(Bd0,VmMask,BCs0),Bxor(Bd1,VmMask,BCs1),Bxor(Bd2,VmMask,BCs2),Bxor(Bd3,VmMask,BCs3);");
        s
    }
}

#[derive(Clone,Debug)]
pub(crate) struct Lanes {pub slots:[usize;4],pub reverse:[bool;4]}
impl Lanes {
    #[cfg(test)]
    pub fn identity()->Self {Self{slots:[6,7,8,9],reverse:[false;4]}}
    pub fn derive(seed:u64)->Self {
        let mut rng=Rng::new(seed^0x69a3_7b41_25de_80cf);
        let mut slots=[6,7,8,9];rng.shuffle(&mut slots);
        Self{slots,reverse:std::array::from_fn(|_|rng.next()&1!=0)}
    }
    pub fn read(&self,record:&str,mask:&str,lane:usize)->String {
        if self.reverse[lane]{format!("({mask}-{record}[{}])",self.slots[lane])}
        else{format!("({record}[{}]-{mask})",self.slots[lane])}
    }
    pub fn arrange(&self,values:[String;4])->String {
        let mut physical:[String;4]=std::array::from_fn(|_|String::new());
        for (i,value) in values.into_iter().enumerate(){physical[self.slots[i]-6]=value;}
        physical.join(",")
    }
}

fn replace_once(source:&str,old:&str,new:&str)->String {
    assert_eq!(source.matches(old).count(),1,"cold reader binding anchor changed");
    source.replacen(old,new,1)
}

/// The public framing-only mode cannot restore SMC operands. Full decode needs
/// a receipt and its exact ensure closure as caller. The receipt unmasks the
/// actual CFB state, rather than merely controlling a failure branch.
pub(crate) fn reader()->String {
    reader_for(0)
}
pub(crate) fn reader_for(seed:u64)->String {
    let base=if seed==0 {crate::codec::reader_helper().to_string()} else {crate::codec::reader_helper_for(seed)};
    let source=replace_once(&base,"function ContextOpen(","function OwnedCodeOpen(");
    replace_once(&source,"CodeState=CodeInitial;CodeOffset=CodePosition;CodeInvalid=false",r#"if not CodeKeep or not ensure or dinfo(2,"f")~=ensure then return end
    local CodeTicket=CodeReceipt;CodeReceipt=nil
    local CodeExpected,CodeAt=CodeExpectedState,CodeExpectedOffset
    CodeExpectedState,CodeExpectedOffset=nil,nil
    if CodeTicket==nil or CodeExpected==nil or CodePosition~=CodeAt or CodeInitial~=bxor(CodeExpected,CodeTicket) then Guard[1]=true;return end
    CodeState=bxor(CodeInitial,CodeTicket)
    CodeOffset=CodePosition;CodeInvalid=false"#)
}

/// No root helper accepts a caller-supplied permit/owner to reopen full decoding.
/// Framing validation reads outer records only; SMC restoration is absent.
pub(crate) fn framing_reader()->String {
    let mut source=crate::codec::reader_helper().to_string();
    let start=source.find("    if CodeCompact and CodeKeep then").expect("SMC reader block");
    let end=source.find("    local CodeRemain=").expect("reader trailer");
    source.replace_range(start..end,"");
    replace_once(&source,"CodeState=CodeInitial;CodeOffset=CodePosition;CodeInvalid=false","if CodeKeep or CodeMask~=nil or CodeSeedColumn~=nil then return end;CodeState=CodeInitial;CodeOffset=CodePosition;CodeInvalid=false")
}

pub(crate) fn bind_ensure(source:&str,seed:u64)->String {
    let mut rng=Rng::new(seed^0xa19c_6d30_58f2_47be);let salt=rng.next() as u32;
    let source=replace_once(source,"local CodeQ,CodeNext\n      ensure=function(idx)",&format!(r#"local CodeQ,CodeNext,CodeReceipt,CodeExpectedState,CodeExpectedOffset
      local CodeExecutor=dinfo(1,"f")
      {}
      ensure=function(idx)
        if dinfo(2,"f")~=CodeExecutor then Guard[1]=true;return end"#,reader_for(seed)));
    let source=replace_once(&source,"CodeNext=ContextOpen(","CodeNext=OwnedCodeOpen(");
    replace_once(&source,"local CodeOK;CodeOK,CodeState,CodeOffset=CodeNext(CodeQ,CodeState,CodeOffset,true)",&format!("local CodeOK;CodeExpectedState,CodeExpectedOffset=CodeState,CodeOffset;CodeReceipt=Bxor(CodeState,CodeOffset,idx,VmPcKey,VmSmcKey,{salt});CodeOK,CodeState,CodeOffset=CodeNext(CodeQ,Bxor(CodeState,CodeReceipt),CodeOffset,true)"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reached_row_rewrites_preserve_words_and_opcode_with_new_masks() {
        let mut fixture=String::from("local Bxor,Bband,Brol,Brsh=bit32.bxor,bit32.band,bit32.lrotate,bit32.rshift\n");
        for mask in [0u32,1,0x8000_0000,u32::MAX] {
            for row in [1u32,17,999999] {
                for factor in [1u32,32767] {
                    for key in [0u32,0x9513_0a71,row.wrapping_mul(factor)] {
                    for mode in 0..4 {
                        let vals=[0u32,u32::MAX,0x8000_0000,65535];
                        let encoded=vals.iter().map(|v|(v^mask).to_string()).collect::<Vec<_>>().join(",");
                        fixture.push_str(&format!("do local VmMask,VmRow,RowOff,VmRewriteKey={mask},{row},0,{key};local OpCols={{{encoded}}};local proto={{[9]={{[VmRow]={}}}}};\n{}\nassert(VmMask~={mask});assert(Bxor(proto[9][VmRow],Bband(VmMask,255))==137);\n",137^(mask&255),rewrite_row("VmRow","VmMask","VmRewriteKey",factor,&mode.to_string())));
                        for (i,value) in vals.iter().enumerate() {fixture.push_str(&format!("assert(Bxor(OpCols[{}],VmMask)=={value});",i+1));}
                        fixture.push_str("end\n");
                    }
                }
            }
        }
        }
        fixture.push_str("print('ROW_REWRITES_OK:288')\n");
        crate::parser::parse(&fixture).unwrap();
        std::fs::create_dir_all("target/dispatch4").unwrap();
        std::fs::write("target/dispatch4/rewrites.luau",fixture).unwrap();
    }
    #[test]
    fn capture_layouts_keep_two_dense_roles_and_do_not_join_closed_values() {
        let mut roles=std::collections::HashSet::new();
        for seed in 0..32 {
            let layout=CaptureLayout::derive(seed);roles.insert((layout.storage,layout.index));
            assert_eq!(layout.storage+layout.index,3);
            let source="local u={R,sr};local a=u[1][u[2]];u[1],u[2]={R[i]},1";
            let rewritten=layout.handler(source);
            crate::parser::parse(&rewritten).unwrap();
            assert!(rewritten.contains(&format!("u[{}][u[{}]]",layout.storage,layout.index)));
            assert!(rewritten.contains(&format!("u[{}],u[{}]={{R[i]}},1",layout.storage,layout.index)));
        }
        assert_eq!(roles.len(),2);
    }
    #[test]
    fn function_keys_match_the_cipher_domain_and_cache_once_per_prototype() {
        use crate::{crypto::BuildKeys,emit};
        let mut fixture=String::from("local Bxor,Bband,Blsh,Brsh=bit32.bxor,bit32.band,bit32.lshift,bit32.rshift\nlocal sm,frz,isfrz,dinfo,Bty,TySt=setmetatable,table.freeze,table.isfrozen,debug.info,type,'string'\nlocal Bru32,Bwu32=buffer.readu32,buffer.writeu32\n");
        fixture.push_str(&emit::direct_xtea_helpers(42));
        for seed in [1,7,42,9023744658744808297] {
            let keys=BuildKeys::deterministic_test(seed);
            let roots=keys.vm3_cipher_key();
            let _=std::fmt::Write::write_fmt(&mut fixture,format_args!("do local Root0,Root1,Root2,Root3={},{},{},{}\n",roots[0],roots[1],roots[2],roots[3]));
            let inner=keys.inner_stage_key();
            fixture.push_str(&format!("local KeyRoot0,KeyRoot1,KeyRoot2,KeyRoot3={},{},{},{}\n",inner[0],inner[1],inner[2],inner[3]));
            fixture.push_str("for Mode=0,8 do\nlocal Guard,Derivations,Buffers={},0,{}\nlocal bfs=function(S)local B=buffer.fromstring(S);Buffers[#Buffers+1]=B;return B end\nlocal Bfl=buffer.fill\nlocal xcombw=function(a0,a1,a2,a3,b0,b1,b2,b3)Derivations+=1;local A,B=xbd(Bxor(a0,b0),Bxor(a1,b1),b0,b1,b2,b3);local C,D=xbd(Bxor(a2,b2),Bxor(a3,b3),a0,a1,a2,a3);return A,B,C,D end\nlocal Protos={}\n");
            for i in 0..3 {
                let seed_bytes=emit::lua_string(&keys.proto_capsule_wrap_raw(i));
                let expected=keys.proto_capsule_key(i);
                fixture.push_str(&format!("Protos[{}]={{[14]={{[6]={seed_bytes}}}}}\n",i+1));
                fixture.push_str(&format!("local Expected{}={{{}}}\n",i+1,expected.iter().map(u32::to_string).collect::<Vec<_>>().join(",")));
                fixture.push_str(&format!("local ExpectedData{}={{{}}}\n",i+1,keys.proto_data_key(i).iter().map(u32::to_string).collect::<Vec<_>>().join(",")));
            }
            fixture.push_str(function_key_cache());
            fixture.push_str(r#"local Core=function(P,M)return FunctionKeyFor(P,M or P[14]) end
FunctionKeyBind(Core)
assert(Derivations==0 and Protos[3][14][8]==nil)
local A,DataA=Core(Protos[1]);assert(Derivations==1 and Protos[1][14][6]==nil and isfrz(A) and isfrz(DataA))
for I=1,4 do assert(A[I]==Expected1[I] and DataA[I]==ExpectedData1[I]) end
local WarmA,WarmDataA=Core(Protos[1]);assert(WarmA==A and WarmDataA==DataA and Derivations==1)
local B,DataB=Core(Protos[2]);assert(Derivations==2 and B~=A and DataB~=DataA and isfrz(B) and isfrz(DataB))
for I=1,4 do assert(B[I]==Expected2[I] and DataB[I]==ExpectedData2[I]) end
assert(Protos[3][14][8]==nil and type(Protos[3][14][6])=="string")
assert(#Buffers==2)
for _,Bytes in Buffers do for I=0,15 do assert(buffer.readu8(Bytes,I)==0) end end
if Mode==1 then assert(FunctionKeyFor(Protos[1],Protos[1][14])==nil)
elseif Mode==2 then Protos[1][14][8]=frz(table.clone(A));assert(Core(Protos[1])==nil)
elseif Mode==3 then Protos[1][14][8]=B;assert(Core(Protos[1])==nil)
elseif Mode==4 then Protos[1][14][6]="replacement seed";assert(Core(Protos[1])==nil)
elseif Mode==5 then assert(Core(Protos[1],Protos[2][14])==nil)
elseif Mode==6 then FunctionKeyBind(Core)
elseif Mode==7 then Protos[3][14][8]=A;assert(Core(Protos[3])==nil)
elseif Mode==8 then Protos[3][14][6]="short";assert(Core(Protos[3])==nil)
else assert(Core(Protos[2])==B and Derivations==2) end
assert((Guard[1]==true)==(Mode~=0))
assert(Derivations==2 and #Buffers==2)
end
end
"#);
        }
        fixture.push_str("print('FUNCTION_KEYS_OK')\n");
        crate::parser::parse(&fixture).unwrap();
        std::fs::create_dir_all("target/function-keys").unwrap();
        std::fs::write("target/function-keys/key-cache.luau",fixture).unwrap();
    }
    #[test]
    fn bootstrap_key_schedules_are_lazy_buffer_derived_and_cached() {
        use crate::crypto::BuildKeys;
        let keys=BuildKeys::deterministic_test(42);
        let mut fixture=String::from("local bcreate,readu32,writeu32,bfill,bxor,frz=buffer.create,buffer.readu32,buffer.writeu32,buffer.fill,bit32.bxor,table.freeze\nlocal Guard,V1KeyBank,Calls={},{},0\nlocal Scratch,Allocations=nil,0\nlocal function tnew(Size)assert(Size==4);Allocations+=1;Scratch=table.create(Size);assert(next(Scratch)==nil);return Scratch end\nlocal function xk(a,b,c,d)Calls+=1;return {a,b,c,d}end\nlocal function Use(proto)local PI=proto.Id\n");
        let code=crate::constants::bootstrap_frame_keys(&keys,48,42);
        let secondary=keys.inner_words();
        fixture.push_str(&format!("local V1Inner0,V1Inner1,V1Inner2,V1Inner3={},{},{},{}\nlocal V1InnerSchedule={{V1Inner0,V1Inner1,V1Inner2,V1Inner3}}\n",secondary[0],secondary[1],secondary[2],secondary[3]));
        fixture.push_str("local function xb(A,B,K)local S=0;for I=1,32 do A=(A+bxor(bxor(B*16,B//32)+B,S+K[S%4+1]))%4294967296;S=(S+2654435769)%4294967296;B=(B+bxor(bxor(A*16,A//32)+A,S+K[(S//2048)%4+1]))%4294967296 end;return A,B end\n");
        assert!(code.contains("local Qk=tnew(4)"));
        assert_eq!(code.matches("Qk[1],Qk[2],Qk[3],Qk[4]=").count(),48);
        assert!(!code.contains("Qk={"));
        fixture.push_str(&code);
        fixture.push_str("return Ck end\nlocal P,Q,R={Id=0},{Id=1},{Id=47}\nassert(Calls==0 and Allocations==0 and V1KeyBank[P]==nil and V1KeyBank[R]==nil)\nlocal A=Use(P);assert(A==Use(P) and Calls==2 and Allocations==1 and table.isfrozen(A) and next(Scratch)==nil)\nlocal B=Use(Q);assert(B==Use(Q) and Calls==4 and Allocations==2 and A~=B and V1KeyBank[R]==nil and next(Scratch)==nil)\nlocal C=Use(R);assert(C==Use(R) and Calls==6 and Allocations==3 and table.isfrozen(C) and next(Scratch)==nil)\n");
        for (name,pid) in [("A",0),("B",1),("C",47)] {
            let expected=BuildKeys::bytes_to_words(&keys.vm1_prototype_key(pid));
            for (i,word) in expected.iter().enumerate() {fixture.push_str(&format!("assert({name}[{}]=={word})\n",i+1));}
        }
        fixture.push_str("assert(not Guard[1]);for _,Bad in {-1,48,0.5,math.huge,0/0} do local Prev=Allocations;assert(Use({Id=Bad})==nil and Guard[1] and Calls==6 and Allocations==Prev+1 and next(Scratch)==nil);Guard[1]=nil end;print('BOOTSTRAP_KEYS_OK')\n");
        crate::parser::parse(&fixture).unwrap();
        std::fs::create_dir_all("target/function-keys").unwrap();
        std::fs::write("target/function-keys/bootstrap-cache.luau",fixture).unwrap();
    }
    #[test]
    fn bootstrap_constant_access_requires_the_current_use_site() {
        let decoder=bootstrap_constant_access(r#"local function getK()
if Guard[1] then return end
local cap=KC;KC=nil
if type(cap)~="table" or cap[4]~=KToken or cap[1]~=pc-1 or cap[2]~=PH then Guard[1]=true;return end
local ki=cap[3];return ki
end"#);
        let fixture=format!(r#"local dinfo,isfrz=debug.info,table.isfrozen
local function Test(Mode)
 local Guard,KC,KToken,pc,PH,V1Sites,V1Executor={{}},nil,{{}},2,77,{{[1]=table.freeze({{77,3}})}},nil
 {decoder}
 local Core=function()
  KC={{1,77,Mode==1 and 4 or 3,KToken}}
  if Mode==2 then V1Sites[1]=table.freeze({{78,3}})
  elseif Mode==3 then V1Sites[1]={{77,3}} elseif Mode==4 then V1Sites[1]=nil end
  if Mode==5 then return end
  local Value=getK();if Mode==0 then assert(Value==3) else assert(Value==nil) end
 end
 V1Executor=Core;Core()
 if Mode==5 then assert(getK()==nil) end
 assert((Guard[1]==true)==(Mode~=0))
end
for Mode=0,5 do Test(Mode) end
print("BOOTSTRAP_CONSTANT_ACCESS_OK")
"#);
        crate::parser::parse(&fixture).unwrap();
        std::fs::create_dir_all("target/recovery110").unwrap();
        std::fs::write("target/recovery110/bootstrap-constants.luau",fixture).unwrap();
    }
    #[test]
    fn bootstrap_registry_requires_registered_callers_and_fixed_owners() {
        let mut fixture=String::from("local sm,frz,isfrz,dinfo=setmetatable,table.freeze,table.isfrozen,debug.info\n");
        fixture.push_str("local function Test(Mode)\nlocal GTAB,PROTOS,PAY,Guard={},{ {} },buffer.create(1),{}\n");
        fixture.push_str(&bootstrap_owners(1));
        fixture.push_str(r#"
local Up,ChildUp={},{}
local Child,Entry,Core
local Ok
Core=function(P,U,Register)
 if Register then V1Register(Child,PROTOS[1],ChildUp);return end
 local E,Ps,Pay,G=GTAB,PROTOS,PAY,Guard
 if Mode==1 then E={} elseif Mode==2 then Ps={} elseif Mode==3 then Pay=buffer.create(1)
 elseif Mode==4 then G={} elseif Mode==5 then P={} elseif Mode==6 then U={} end
 Ok=V1Authorize(dinfo(2,"f"),P,U,E,Ps,Pay,G)
end
Child=function()Core(PROTOS[1],ChildUp) end
Entry=function()Core(PROTOS[1],Up) end
V1BindCore(Core)
V1RegisterEntry(Entry,Up)
if Mode==7 then local function Intruder()Core(PROTOS[1],Up) end;Intruder()
elseif Mode==8 then V1Register(Child,PROTOS[1],ChildUp)
elseif Mode==9 then V1BindCore(Core)
elseif Mode==10 then V1RegisterEntry(Entry,Up)
elseif Mode==11 then Entry();assert(Ok and not Guard[1]);Entry()
else Entry() end
if Mode==0 then
 assert(Ok and not Guard[1]);Core(nil,nil,true);Child();assert(Ok and not Guard[1]);Child();assert(Ok and not Guard[1])
else assert(Guard[1] and not (Ok==true and Mode<8)) end
end
for Mode=0,11 do Test(Mode) end
print("BOOTSTRAP_OWNERS_OK")
"#);
        crate::parser::parse(&fixture).unwrap();
        std::fs::create_dir_all("target/recovery110").unwrap();
        std::fs::write("target/recovery110/bootstrap-owners.luau",fixture).unwrap();
    }
    #[test]
    fn vector_fields_are_seeded_key_bound_and_cached_once() {
        let mut shapes=std::collections::HashSet::new();
        let mut fixture=String::from("local schar,Bxor,Bband,Bror,frz,Vcr,Vdot=string.char,bit32.bxor,bit32.band,bit32.rrotate,table.freeze,vector.create,vector.dot\n");
        for seed in [0,1,7,42,9023744658744808297] {
            for words in [[0;4],[u32::MAX;4],[11,22,33,44]] {
                let fields=VectorFields::derive(seed,words);let prelude=fields.prelude();
                shapes.insert(prelude.clone());
                assert!(!prelude.contains("\"x\"")&&!prelude.contains("\"y\"")&&!prelude.contains("\"z\""));
                for i in 0..3 {
                    assert_eq!(fields.encoded[i]^(words[fields.roots[i]].rotate_right(fields.rotations[i]) as u8)^fields.pads[i],b"xyz"[i]);
                    assert!(fields.read("V",i).starts_with("Vdot(V,VectorPick"));
                }
                assert_eq!(fields.slots.iter().collect::<std::collections::HashSet<_>>().len(),3);
                fixture.push_str(&format!("do local Root0,Root1,Root2,Root3={},{},{},{}\n{prelude}{}local V=vector.create(17,37,53)\n",words[0],words[1],words[2],words[3],fields.bind()));
                for (i,wanted) in [17,37,53].iter().enumerate() {
                    fixture.push_str(&format!("assert({}=={wanted})\n",fields.read("V",i)));
                }
                fixture.push_str("V=Vcr(0,8388607,65535)\n");
                for (i,wanted) in [0,8388607,65535].iter().enumerate() {
                    fixture.push_str(&format!("assert({}=={wanted})\n",fields.read("V",i)));
                }
                fixture.push_str(&format!("assert(table.isfrozen(VectorAxes) and table.isfrozen(VectorProjectors) and VectorProjectors[0]==VectorAxes);assert(not pcall(function()VectorAxes[{}]='bad'end));end\n",fields.slots[0]));
            }
        }
        assert!(shapes.len()>=10);
        fixture.push_str("print('VECTOR_FIELDS_OK')\n");
        crate::parser::parse(&fixture).unwrap();
        std::fs::create_dir_all("target/vector-fields").unwrap();
        std::fs::write("target/vector-fields/vectors.luau",fixture).unwrap();
    }
    #[test]
    fn operand_braids_preserve_full_width_values_and_vary_between_builds() {
        let mut shapes=std::collections::HashSet::new();
        let mut fixture=String::from("local Bxor,Bband,Brep=bit32.bxor,bit32.band,bit32.replace\n");
        for seed in 0..32 {
            let braid=OperandBraid::derive(seed);shapes.insert(braid.restore_luau());
            for mode in 0..3 {assert!(braid.modes.contains(&mode));}
            for (opcode,prototype) in [(0,1),(17,65535),(255,27011)] {
              for original in [[0,127,65535,u32::MAX],[u32::MAX,0x8000_0000,128,1],[0,0,0,0],[127,127,127,127]] {
                let mut cols=original;
                braid.encode(&mut cols,opcode,prototype);
                for i in 0..4 {assert_eq!(cols[i]>>7,original[i]>>7);}
                let masked=cols;
                braid.decode(&mut cols,opcode,prototype);assert_eq!(cols,original);
                fixture.push_str(&format!("do local VmMask,BCs0,BCs1,BCs2,BCs3=77,11,22,33,44;local Bw,VmPcKey,RowOff={opcode},{prototype},0;local OpCols={{}};"));
                for i in 0..4 {fixture.push_str(&format!("OpCols[{}]=Bxor({},VmMask,BCs{});",i+1,masked[i],i));}
                fixture.push_str(&braid.restore_luau());
                for i in 0..4 {fixture.push_str(&format!("assert(Bxor(OpCols[{}],VmMask,BCs{})=={});",i+1,i,original[i]));}
                fixture.push_str("end\n");
              }
            }
        }
        assert_eq!(shapes.len(),32);
        fixture.push_str("print('OPERAND_BRAIDS_OK')");
        crate::parser::parse(&fixture).unwrap();
        std::fs::create_dir_all("target/protected-upgrade").unwrap();
        std::fs::write("target/protected-upgrade/braid-vectors.luau",fixture).unwrap();
    }

    #[test]
    fn cyclic_operands_invert_every_low_group_without_width_expansion() {
        for seed in 0..64 {
            let braid=OperandBraid::derive(seed);
            for low in 0..128u32 {
                for (opcode,prototype) in [(0,0),(255,u16::MAX),(17,27011)] {
                    let original=[low,0x8000_0000|(127-low),0xffff_ff80|low,128|((low*3)&127)];
                    let mut cols=original;braid.encode(&mut cols,opcode,prototype);
                    for i in 0..4 {assert_eq!(cols[i]>>7,original[i]>>7);}
                    braid.decode(&mut cols,opcode,prototype);assert_eq!(cols,original);
                }
            }
        }
    }
    #[test]
    fn snapshot_lanes_round_trip_exactly_with_one_warm_arithmetic_op() {
        let mut shapes=std::collections::HashSet::new();
        for seed in 0..100 {
            let lanes=Lanes::derive(seed);let mut sorted=lanes.slots;sorted.sort();assert_eq!(sorted,[6,7,8,9]);
            shapes.insert((lanes.slots,lanes.reverse));
            for value in [0.0,1.0,4294967295.0] {for mask in [0.0,4294967295.0] {for i in 0..4 {
                let stored=if lanes.reverse[i]{mask-value}else{value+mask};
                assert_eq!(if lanes.reverse[i]{mask-stored}else{stored-mask},value);
                assert_eq!(lanes.read("S","M",i).matches('-').count(),1);
            }}}
        }
        assert!(shapes.len()>32);
    }
    #[test]
    fn bound_reader_keeps_framing_validation_separate() {
        let source=reader();crate::parser::parse(&source).unwrap();
        assert!(source.contains("CodeState=bxor(CodeInitial,CodeTicket)"));
        assert!(source.contains("dinfo(2,\"f\")~=ensure"));
        assert!(!source.contains("CodePermit,CodeOwner)"));
        let framing=framing_reader();crate::parser::parse(&framing).unwrap();
        assert!(!framing.contains("CodeBlockState=bxor"));
        assert!(framing.contains("if CodeKeep or CodeMask~=nil"));
    }
    #[test]
    fn reader_receipt_runtime_vectors() {
        use crate::{codec,crypto::BuildKeys,ir::{Proto,Insn,Const}};
        let dir=std::path::Path::new("target/execution-bound");std::fs::create_dir_all(dir).unwrap();
        let mut fixture=String::from("local bxor,lshift,rshift,band,readu8,schar,concat,dinfo=bit32.bxor,bit32.lshift,bit32.rshift,bit32.band,buffer.readu8,string.char,table.concat,debug.info\n");
        fixture.push_str(&framing_reader());
        for seed in [1,7,42,9023744658744808297] {
            let keys=BuildKeys::deterministic_test(seed);let isa=codec::IsaTable::build(seed,0);
            let mut p=Proto::new();p.num_regs=2;p.consts=vec![Const::Num(17.0),Const::Str(b"owned secret".to_vec())];
            p.code=vec![Insn::LoadK{dst:0,k:0},Insn::TestJmp{src:0,want:true,target:3},Insn::LoadK{dst:1,k:1},Insn::Return{start:0,count:2}];
            let hdr=codec::ProtoCodecHeader::derive(&keys,0);
            let (count,bytes)=codec::encode_v10(&p,&isa,&std::collections::HashMap::new(),&keys,0,seed,0,0);
            let args=format!("B,0,{}, {},{},{},{},{}",bytes.len(),hdr.op_inv,hdr.op_salt,hdr.proto_perm,keys.smc_key(),isa.wire_perm(isa.unlock_wire())[2]+1);
            fixture.push_str(&format!(r#"do
{}
local B=buffer.fromstring({})
local function Owner(Mode)
 local CodeReceipt,CodeExpectedState,CodeExpectedOffset;local Guard={{}}
 local ensure=Mode=="wrong-owner" and function()end or Owner
 {}
 local Read=OwnedCodeOpen({args})
 local Reference=ReferenceOpen({args})
 local State,Position={},0;local RefState,RefPosition=State,Position;local Q,Golden={{}},{{}}
 for I=1,{count} do
  CodeReceipt=bxor(State,Position,I,991);CodeExpectedState,CodeExpectedOffset=State,Position
  local Initial=bxor(State,CodeReceipt);local OK
  if Mode=="no-permit" then CodeReceipt=nil end
  if Mode=="state" then Initial=bxor(Initial,1) end
  if Mode=="offset" then Position+=1 end
  if Mode=="wrapped" then
   local function Wrapper()local A,C,D=Read(Q,Initial,Position,true);return A,C,D end
   OK,State,Position=Wrapper()
  else OK,State,Position=Read(Q,Initial,Position,Mode~="framing-bypass") end
  if Mode~="good" and Mode~="replay" then assert(not OK);return end
  assert(OK and CodeReceipt==nil and not Guard[1])
  local RefOK;RefOK,RefState,RefPosition=Reference(Golden,RefState,RefPosition,true)
  assert(RefOK and State==RefState and Position==RefPosition)
  for J=0,5 do assert(Q[J]==Golden[J])end
  if Mode=="replay" then assert(not Read(Q,Initial,0,true));return end
 end
 assert(Position=={})
end
for _,Mode in ipairs({{"good","state","offset","wrapped","wrong-owner","no-permit","replay","framing-bypass"}})do Owner(Mode)end
local Framing=ContextOpen(B,0,{}, {},{},{})
local OK=Framing({{}},{},0,false);assert(OK)
local function Reopen()
 local Bare=ContextOpen({args},function()return 0 end,Reopen)
 assert(not Bare({{}},{},0,true))
end
Reopen()
end
"#,codec::reader_helper_for(seed).replacen("function ContextOpen(","function ReferenceOpen(",1),crate::emit::lua_string(&bytes),reader_for(seed),hdr.start_state,bytes.len(),bytes.len(),hdr.op_inv,hdr.op_salt,hdr.proto_perm,hdr.start_state,hdr.start_state));
        }
        fixture.push_str("print('EXECUTION_RECEIPTS_OK')\n");
        crate::parser::parse(&fixture).unwrap();std::fs::write(dir.join("receipts.luau"),fixture).unwrap();
    }
}

#[cfg(test)]
mod capsule_permit_tests {
 #[test]
 fn extracted_helpers_require_live_one_use_caller_permits() {
  let slots=crate::constants::slots(42);
  let mut code=String::new();
  for synth in [false,true] {
   code.push_str(r#"do
local RUN,FetchTail
local Guard,CodeMeta,proto,CapsuleBank={}, {[8]=table.freeze({1,2,3,4})}, {[6]={{[@ID@]=77,[@OFF@]=0}},[16]={1}},setmetatable({},{__mode="k"})
local Bty,TyTb,TyNu,isfrz,frz,dinfo=type,"table","number",table.isfrozen,table.freeze,debug.info
local VmPcKey,PAY,Fmt4=77,buffer.fromstring(string.pack("<I4I4I4I4",11,22,33,44)),"<I4I4I4I4"
local Bxor,Bsun,readstr=bit32.bxor,string.unpack,buffer.readstring
local Calls=0
local function nbd2(...)Calls+=1;return 0,0,0,0 end
"#.replace("@ID@",&slots[5].to_string()).replace("@OFF@",&slots[4].to_string()).as_str());
   code.push_str(&super::capsule_preparer(42,synth));
   code.push_str(r#"
FetchTail=function(Pc)local Ok=PrepareCapsule(Pc);return Ok end
RUN=function(Kind)
 CapsulePermit=Kind=="wrong-pc" and 2 or 1
 local Ok
 if Kind=="tail" then Ok=FetchTail(1) else Ok=PrepareCapsule(1) end
 return Ok
end
assert(PrepareCapsule(1)==nil and Guard[1]);Guard[1]=nil
assert(RUN("wrong-pc")==nil and Guard[1]);Guard[1]=nil
CapsulePermit=1;assert(PrepareCapsule(1)==nil and Guard[1]);Guard[1]=nil
assert(RUN("head") and not Guard[1] and Calls==2)
local Saved=proto[16][1];assert(table.isfrozen(Saved) and Saved[1]==11 and Saved[2]==22 and Saved[3]==33 and Saved[4]==44 and Saved[5]==0)
assert(RUN("head") and proto[16][1]==Saved and Calls==2)
assert(PrepareCapsule(1)==nil and Guard[1]);Guard[1]=nil
"#);
   if synth {code.push_str("assert(RUN('tail') and not Guard[1] and Calls==2);CapsulePermit=1;assert(FetchTail(1)==nil and Guard[1]);Guard[1]=nil
");}
   code.push_str("end
");
  }
  code.push_str("print('CAPSULE_CALLER_PERMITS_OK')\n");crate::parser::parse(&code).unwrap();std::fs::create_dir_all("target/runtime-v2").unwrap();std::fs::write("target/runtime-v2/capsule-permits.luau",code).unwrap();
 }
}
