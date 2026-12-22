//! Data-driven branch routing for the Luau interpreter, not native LLVM passes.
use crate::{crypto::BuildKeys,emit::{op,Rng},ir::{Insn,Proto}};

#[derive(Debug,PartialEq,Eq)]
pub struct Options {pub enabled:bool,pub heavy:bool}
impl Options {
    pub fn parse(args:&[String])->Result<Self,String> {
        let has=|flag:&str|args.iter().any(|a|a==flag);
        let disabled=has("--no-cff");let explicit_heavy=has("--heavy-cff");let light=has("--light-cff");
        if explicit_heavy&&light {return Err("--heavy-cff cannot be combined with --light-cff".into());}
        if disabled&&(explicit_heavy||light||has("--cff")||has("--flatten")) {
            return Err("--no-cff cannot be combined with --cff, --flatten, --heavy-cff or --light-cff".into());
        }
        Ok(Self{enabled:!disabled,heavy:!disabled&&!light})
    }
}

pub fn target_slot(opcode:usize)->Option<usize> {
    match opcode {op::JMP=>Some(0),op::FORPREP|op::FORLOOP|op::TFORLOOP=>Some(1),op::TESTJMP|op::CMPJMP|op::CMPJMPK=>Some(2),_=>None}
}
fn target(insn:&Insn)->Option<u32> {
    match insn {
        Insn::Jmp{target}|Insn::ForPrep{target,..}|Insn::ForLoop{target,..}|Insn::TForLoop{target,..}
        |Insn::TestJmp{target,..}|Insn::CmpJmp{target,..}|Insn::CmpJmpK{target,..}=>Some(*target),_=>None,
    }
}
fn salts(seed:u64)->(u32,u32,u32,u32,u32,u32) {
    let mut r=Rng::new(seed^0x46ba_c28e_7350_19df);
    (r.next()as u32,r.next()as u32,(r.next()%31+1)as u32,r.next()as u32,r.next()as u32,(r.next()%31+1)as u32)
}
pub struct TargetCodec {mask:u32,pad:u32,rotation:u32,tag_mask:u32,tag_pad:u32,tag_rotation:u32}
impl TargetCodec {
    pub fn derive(keys:&BuildKeys,proto:u32,seed:u64)->Self {
        let k=keys.proto_capsule_key(proto);let(a,b,rotation,c,d,tag_rotation)=salts(seed);
        Self{mask:k[0]^k[2]^a,pad:k[1]^k[3]^b,rotation,tag_mask:k[0]^k[1]^c,tag_pad:k[2]^k[3]^d,tag_rotation}
    }
    pub fn tag(&self,site:u32)->u32 {(site^self.tag_mask).rotate_left(self.tag_rotation).wrapping_add(self.tag_pad)}
    fn encode(&self,target:u32,site:u32)->u32 {(target^site^self.mask).rotate_left(self.rotation).wrapping_add(self.pad)}
    #[cfg(test)]
    fn decode(&self,word:u32,site:u32)->u32 {word.wrapping_sub(self.pad).rotate_right(self.rotation)^self.mask^site}
}

/// Entries point at UNLOCK; sites identify branch instructions. Both are
/// one-based Lua PCs in the codec's physical block-unlock layout.
fn layout(p:&Proto)->(Vec<u32>,Vec<u32>) {
    let mut entries=vec![0;p.code.len()];let mut sites=entries.clone();let mut pos=1u32;
    for (start,end) in crate::codec::basic_blocks(p) {
        let entry=pos;pos+=1;
        for pc in start..end {sites[pc]=pos;entries[pc]=if pc==start {entry}else{pos};pos+=1;}
    }
    (entries,sites)
}

/// Frozen source-held directories contain encoded branch metadata only.
/// Bytecode carries per-site labels, never destination words.
#[cfg(test)]
pub fn directory_source(flat:&[crate::emit::FlatProto<'_>],keys:&BuildKeys,seed:u64,heavy:bool)->String {
    let (source,encoded)=directory_parts(flat,keys,seed,heavy);
    source.replace(crate::transport::BRANCH_SLICE,&format!("[==[{encoded}]==]"))
}

/// Keep encoded routing bytes separate from their reader so the production
/// emitter can store them in the shared root transport and slice them once.
pub fn directory_parts(flat:&[crate::emit::FlatProto<'_>],keys:&BuildKeys,seed:u64,heavy:bool)->(String,String) {
    let mut data=Vec::new();data.extend_from_slice(&(flat.len() as u32).to_le_bytes());
    for (pi,f) in flat.iter().enumerate() {
        let p=f.proto;let codec=TargetCodec::derive(keys,pi as u32,seed);
        let(entries,sites)=layout(p);let mut records=Vec::new();
        for (pc,insn) in p.code.iter().enumerate() {
            if let Some(dst)=target(insn) {records.push((sites[pc],codec.encode(entries[dst as usize],sites[pc])));}
        }
        data.extend_from_slice(&(records.len() as u32).to_le_bytes());
        let mut previous=0;for (site,word) in records {let delta=site-previous;previous=site;if delta<255 {data.push(delta as u8);}else{data.push(255);data.extend_from_slice(&delta.to_le_bytes());}data.extend_from_slice(&word.to_le_bytes());}
    }
    let encoded=crate::base91::encode(&data,&crate::base91::alphabet(seed));
    let mut out=format!("local BranchPacked=b91dec({},true);local BranchOffset=0;local BranchData={{}};local function BranchRead()local Value=readu32(BranchPacked,BranchOffset);BranchOffset=BranchOffset+4;return Value end;local BranchCount=BranchRead();for Pi=0,BranchCount-1 do local Routes={{}};local Count=BranchRead();local Site=0;",crate::transport::BRANCH_SLICE);
    if heavy {out.push_str("for I=1,4 do Routes[I]={} end;");}
    out.push_str("for I=1,Count do local Delta=readu8(BranchPacked,BranchOffset);BranchOffset=BranchOffset+1;if Delta==255 then Delta=BranchRead() end;Site=Site+Delta;local Tag,Word=Site,BranchRead();");
    if heavy {out.push_str("Routes[Tag%4+1][Tag]=Word;");}else{out.push_str("Routes[Tag]=Word;");}
    out.push_str("end;");if heavy {out.push_str("for I=1,4 do frz(Routes[I]) end;");}
    out.push_str("BranchData[Pi]=frz(Routes) end;BranchData=frz(BranchData);bfill(BranchPacked,0,0);BranchPacked=nil;BranchRead=nil;local BranchBank=sm({},{__mode=\"k\"})\n");(out,encoded)
}
pub fn bindings(seed:u64)->String {
    let(a,b,_,c,d,_)=salts(seed);
    format!("local BranchRoutes=BranchData[proto[17]];if not BranchRoutes then Guard[1]=true;return end;local BranchTargets=BranchBank[CodeMeta];if not BranchTargets then BranchTargets={{}};BranchBank[CodeMeta]=BranchTargets end;if TableNew and not TableReset(BranchTargets) then return end;local BranchMask,BranchPad,BranchTagMask,BranchTagPad=Bxor(CodeMeta[8][1],CodeMeta[8][3],{a}),Bxor(CodeMeta[8][2],CodeMeta[8][4],{b}),Bxor(CodeMeta[8][1],CodeMeta[8][2],{c}),Bxor(CodeMeta[8][3],CodeMeta[8][4],{d})\n")
}
pub fn resolve(operand:&str,seed:u64,heavy:bool)->String {
    let(_,_,r,_,_,tr)=salts(seed);
    let lookup=if heavy {"BranchRoutes[RawPc%4+1][RawPc]".to_string()}else{"BranchRoutes[RawPc]".to_string()};
    format!("do local BranchTarget=BranchTargets[RawPc];if not BranchTarget then if Bxor(Bror(({operand}-BranchTagPad)%4294967296,{tr}),BranchTagMask)~=RawPc then Guard[1]=true;return end;local BranchWord={lookup};if BranchWord==nil then Guard[1]=true;return end;BranchTarget=Bxor(Bror((BranchWord-BranchPad)%4294967296,{r}),BranchMask,RawPc);if BranchTarget<1 or BranchTarget>proto[8] then Guard[1]=true;return end;BranchTargets[RawPc]=BranchTarget end;{operand}=BranchTarget end;")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn default_and_explicit_cff_policy() {
        let args=|s:&[&str]|s.iter().map(|x|x.to_string()).collect::<Vec<_>>();
        assert_eq!(Options::parse(&[]).unwrap(),Options{enabled:true,heavy:true});
        assert_eq!(Options::parse(&args(&["--no-cff"])).unwrap(),Options{enabled:false,heavy:false});
        assert_eq!(Options::parse(&args(&["--heavy-cff"])).unwrap(),Options{enabled:true,heavy:true});
        assert_eq!(Options::parse(&args(&["--light-cff"])).unwrap(),Options{enabled:true,heavy:false});
        for flag in ["--cff","--flatten"] {assert_eq!(Options::parse(&args(&[flag])).unwrap(),Options{enabled:true,heavy:true});}
        assert!(Options::parse(&args(&["--heavy-cff","--light-cff"])).is_err());
        for flag in ["--cff","--flatten","--heavy-cff","--light-cff"] {assert!(Options::parse(&args(&["--no-cff",flag])).is_err());}
    }
    #[test]
    fn numeric_target_tokens_roundtrip_all_word_boundaries() {
        let mut fixture=String::from("local Bxor,Bror=bit32.bxor,bit32.rrotate\n");
        for seed in [1,7,42,9023744658744808297] {
            let keys=BuildKeys::deterministic_test(seed);
            for pi in [0,1,65535] {
                let codec=TargetCodec::derive(&keys,pi,seed);
                for site in [1,65535,0x7fff_ffff,u32::MAX] {for dst in [1,127,128,65535,0x7fff_ffff,u32::MAX] {
                    let token=codec.tag(site);let word=codec.encode(dst,site);assert_eq!(codec.decode(word,site),dst);
                    for heavy in [false,true] {
                        let routes=if heavy {let mut s=["{}".to_string(),"{}".to_string(),"{}".to_string(),"{}".to_string()];s[(site%4)as usize]=format!("{{[{site}]={word}}}");format!("{{{}}}",s.join(","))}else{format!("{{[{site}]={word}}}")};
                        fixture.push_str(&format!("do local BranchTargets,BranchRoutes={{}},{routes};local RawPc={site};local BranchMask,BranchPad,BranchTagMask,BranchTagPad={},{},{},{};local proto={{[8]=4294967295}};local Guard={{}};local function Run(T){}return T end;assert(Run({token})=={dst});assert(Run({token})=={dst});assert(not Guard[1]);BranchTargets={{}};assert(Run(({token}+1)%4294967296)==nil and Guard[1]);end\n",codec.mask,codec.pad,codec.tag_mask,codec.tag_pad,resolve("T",seed,heavy)));
                    }
                }}
            }
        }
        fixture.push_str("print('INDIRECT_TARGETS_OK')\n");crate::parser::parse(&fixture).unwrap();
        std::fs::create_dir_all("target/cff8").unwrap();std::fs::write("target/cff8/targets.luau",fixture).unwrap();
    }
    #[test]
    fn directory_addresses_match_physical_unlock_layout() {
        let p=crate::lower::lower(&crate::parser::parse("local s=0;for i=1,5 do if i%2==0 then s+=i end end;return s").unwrap()).unwrap();
        let(entries,sites)=layout(&p);let physical=crate::codec::physical_instructions(&p);
        for (at,orig) in physical.iter().enumerate() {if let Some(pc)=orig {
            assert_eq!(sites[*pc],at as u32+1);
            assert_eq!(entries[*pc],if at>0&&physical[at-1].is_none(){at as u32}else{at as u32+1});
        }}
    }
    #[test]
    fn shuffled_prototype_directories_use_encoded_order() {
        let mut p=crate::lower::lower(&crate::parser::parse("local function f(n)if n>1 then return n+3 end;return 0 end;for i=1,3 do f(i) end;return f(7)").unwrap()).unwrap();
        crate::protect::flatten_cff(&mut p,42,true);
        let mut flat=Vec::new();crate::emit::flatten(&p,&mut flat);flat.reverse();
        let keys=BuildKeys::deterministic_test(42);
        let mut fixture=String::from("local frz,sm,Bxor,Bror=table.freeze,setmetatable,bit32.bxor,bit32.rrotate\n");
        fixture.push_str("local uchar=utf8.char;local ty,sbyte,bcreate,writeu32,writeu8,band,rshift,btostring,vcreate,vdot,readu32,bfill,readu8=type,string.byte,buffer.create,buffer.writeu32,buffer.writeu8,bit32.band,bit32.rshift,buffer.tostring,vector.create,vector.dot,buffer.readu32,buffer.fill,buffer.readu8\n");
        fixture.push_str(&crate::base85::decoder(&crate::base85::alphabet(42)));
        fixture.push_str(&directory_source(&flat,&keys,42,true));
        for (pi,f) in flat.iter().enumerate() {
            let codec=TargetCodec::derive(&keys,pi as u32,42);let(entries,sites)=layout(f.proto);
            let key=keys.proto_capsule_key(pi as u32);let key=key.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
            fixture.push_str(&format!("do local proto={{[17]={pi},[8]={}}};local CodeMeta={{[8]={{{key}}}}};local Guard={{}};local TableNew=false;{}local function Run(RawPc,T){}return T end;",crate::codec::physical_instructions(f.proto).len(),bindings(42),resolve("T",42,true)));
            for (pc,insn) in f.proto.code.iter().enumerate() {if let Some(dst)=target(insn) {
                let tag=codec.tag(sites[pc]);let expected=entries[dst as usize];
                fixture.push_str(&format!("assert(Run({},{tag})=={expected});assert(Run({},{tag})=={expected});",sites[pc],sites[pc]));
            }}
            fixture.push_str("assert(not Guard[1]);end\n");
        }
        fixture.push_str("print('SHUFFLED_BRANCH_DIRECTORIES_OK')\n");crate::parser::parse(&fixture).unwrap();
        std::fs::create_dir_all("target/cff-default").unwrap();std::fs::write("target/cff-default/directories.luau",fixture).unwrap();
    }
}
