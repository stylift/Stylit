//! Opt-in, per-frame instruction routing. This adds processing, not another
//! application interpreter or public root boot. A controlled host can inspect it.
use crate::emit::Rng;
use std::collections::{HashMap,HashSet};

pub struct Routing {
    pub aliases:HashMap<i64,i64>,
    pub prelude:String,
    pub step:String,
}

/// Exact XTEA-32 routing primitive with root-key sums prepared once per chunk.
/// This schedule holds only cipher words, never decoded guest constants. The
/// protected router still evaluates all 64 half-rounds on every instruction.
pub(crate) fn protected_cipher(seed:u64)->String {
    let mut rng=Rng::new(seed^0x1e49_6b85_7f3a_c02d);
    let mut keys=Vec::with_capacity(64);
    let mut rounds=String::new();let mut sum=0u32;
    for r in 0..32 {
        keys.push(format!("(Root{}+{sum})%4294967296",sum&3));
        let mix=if rng.next()&1==0 {"Bxor(Pb*16,Pb//32)+Pb"}else{"Pb+Bxor(Pb//32,Pb*16)"};
        let term=if rng.next()&1==0 {format!("Bxor({mix},RouteKeys[{}])",2*r+1)}else{format!("Bxor(RouteKeys[{}],{mix})",2*r+1)};
        rounds.push_str(&format!("Pa=(Pa+{term})%4294967296;\n"));
        sum=sum.wrapping_add(0x9e3779b9);
        keys.push(format!("(Root{}+{sum})%4294967296",(sum>>11)&3));
        let mix=if rng.next()&1==0 {"Bxor(Pa*16,Pa//32)+Pa"}else{"Pa+Bxor(Pa//32,Pa*16)"};
        let term=if rng.next()&1==0 {format!("Bxor({mix},RouteKeys[{}])",2*r+2)}else{format!("Bxor(RouteKeys[{}],{mix})",2*r+2)};
        rounds.push_str(&format!("Pb=(Pb+{term})%4294967296;\n"));
    }
    format!("local RouteKeys\nlocal function ProtectedBlock(Pa,Pb)\nif not RouteKeys then RouteKeys=frz({{{}}}) end\n{rounds}return Pa,Pb\nend\n",keys.join(","))
}

#[cfg(test)]
pub fn generate(selectors:&[i64],seed:u64)->Routing {
    generate_with_lanes(selectors,seed,&crate::execution::Lanes::identity())
}
pub(crate) fn generate_with_lanes(selectors:&[i64],seed:u64,lanes:&crate::execution::Lanes)->Routing {
    let mut rng=Rng::new(seed^0x8ca1_6f32_097b_4de5);
    let mut used:HashSet<i64>=selectors.iter().copied().collect();
    let mut aliases=HashMap::new();let mut records=Vec::new();
    for &selector in selectors {
        let alias=loop {let n=(rng.next()%60000+3000) as i64;if used.insert(n) {break n;}};
        aliases.insert(selector,alias);
        records.push(format!("[Bxor({selector},IRouteMask)]=frz({{Bxor({alias},IRouteMask),Bxor({selector},{alias},Root2,PI)}})"));
    }
    rng.shuffle(&mut records);
    let salt=rng.next() as u32;
    let mut phase_used=HashSet::new();
    let phases=(0..3).map(|_|loop {let n=(rng.next()%50000+1000) as i64;if phase_used.insert(n){break n;}}).collect::<Vec<_>>();
    let fail="Guard[1]=true;return";
    let cases=vec![
        (phases[0],format!("IRow=IRoute[1][Bxor(IOp,IRouteMask)];if not IRow then {fail} end;IPadB,IPadC,IPadD=Brol(IKey,7),Bror(IKey,11),Bxor(IKey,IPos);IEncoded=Bxor(IRow[1],IKey);IA=Bxor({},IKey);IB=Bxor({},IPadB);IC=Bxor({},IPadC);ID=Bxor({},IPadD);IPhase={}+IKey",lanes.read("IRecord","IMask",0),lanes.read("IRecord","IMask",1),lanes.read("IRecord","IMask",2),lanes.read("IRecord","IMask",3),phases[1])),
        (phases[1],format!("IResult=Bxor(IEncoded,IKey,IRouteMask);if IRow[2]~=Bxor(IOp,IResult,Root2,PI) then {fail} end;IA=Bxor(IA,IKey);IB=Bxor(IB,IPadB);IC=Bxor(IC,IPadC);ID=Bxor(ID,IPadD);IPhase={}+IKey",phases[2])),
        (phases[2],"IState=Bxor(Brol(IState,7),ICount,IPos,IOp,IResult);return IResult,IA,IB,IC,ID".into()),
    ];
    let mut dispatch=String::new();
    crate::core2::build_range_dispatch(&mut dispatch,"IStage",&cases,fail,2,&mut rng);
    let prelude=format!(r#"local IRouteMask=Bxor(Root0,Root1,Root2,Root3,PI,VmPcKey,{salt})
local IRoute=CodeMeta[22]
if not IRoute then IRoute=frz({{frz({{{}}}),IRouteMask,CodeMeta[21],CodeMeta,CodeMeta[33],CodeMeta[34]}});CodeMeta[22]=IRoute end
if not isfrz(IRoute) or not isfrz(IRoute[1]) or IRoute[2]~=IRouteMask or IRoute[3]~=CodeMeta[21] or IRoute[4]~=CodeMeta or IRoute[5]~=CodeMeta[33] or IRoute[6]~=CodeMeta[34] then Guard[1]=true;return end
local ICaller=dinfo(1,"f")
local ISerial=((CodeMeta[23] or 0)+1)%4294967296;CodeMeta[23]=ISerial
local IState=nbd(PI,Bxor(VmPcKey,ISerial),Root0,Root1,Root2,Root3)
local ICount,ITicket=0,nil
local I0,I1,I2,I3,IRecord
local function IProcess(IOp,IPos,IAt,IMask,IProof)
local IKey=ITicket;ITicket=nil
if IKey==nil or IProof~=IKey or IKey~=Bxor(IState,ICount,IPos,IAt,IOp,IMask) or dinfo(2,"f")~=ICaller or IRoute[3]~=CodeMeta[21] or IRoute[5]~=CodeMeta[33] or IRoute[6]~=CodeMeta[34] then {fail} end
if not IRecord or not isfrz(IRecord) or IRecord[10]~=(CodeMeta[34] and CodeMeta[34][IPos]) or IRecord[3]~=IPos or IRecord[4]~=IAt or IRecord[5]~=IMask or IRecord[2]-IMask~=IOp or OPC[IAt]~=IRecord[1] then {fail} end
local IRow,IEncoded,IResult,IA,IB,IC,ID,IPadB,IPadC,IPadD
local IPhase={}+IKey
while true do local IStage=IPhase-IKey;{dispatch} end
end
"#,records.join(","),phases[0]);
    let step="IRecord=CodeMeta[16][VmRow];ICount=(ICount+1)%4294967296;ITicket=Bxor(IState,ICount,RawPc,VmRow,PH,VmMask);PH,I0,I1,I2,I3=IProcess(PH,RawPc,VmRow,VmMask,ITicket);IRecord=nil;if Guard[1] then return end".into();
    Routing{aliases,prelude,step}
}

/// Per-prototype Layer-2 cryptographic routing sub-VM for `LF_PROTECT_VIRTUALIZE(fn)`.
/// Runs ONLY when `CodeMeta[25] == 1` (zero overhead on normal sibling functions):
/// 7 live phases + 5 decoy states, live `OPC` verification, `debug.info` caller
/// identity check, XTEA-32 rolling state mixing (`xbd`), and polymorphic `PBag` morphing.
pub fn generate_protected_layer(selectors: &[i64], seed: u64, bk_ops: i64) -> (String, String) {
    let mut rng = Rng::new(seed ^ 0x4b7e_91d3_c05a_28f6);
    let mut used: HashSet<i64> = selectors.iter().copied().collect();
    let mut records = Vec::new();
    for &selector in selectors {
        let alias = loop {
            let n = (rng.next() % 60000 + 3000) as i64;
            if used.insert(n) {
                break n;
            }
        };
        records.push(format!(
            "[Bxor({selector},PRouteMask)]=frz({{Bxor({alias},PRouteMask),Bxor({selector},{alias},Root2,PI),Bxor({selector},{alias})}})"
        ));
    }
    rng.shuffle(&mut records);
    let salt = rng.next() as u32;
    let mut phase_used = HashSet::new();
    let mut phases = Vec::with_capacity(12);
    while phases.len() < 12 {
        let n = (rng.next() % 500000 + 1000) as i64;
        if phase_used.insert(n) {
            phases.push(n);
        }
    }
    let fail = "Guard[1]=true;return";
    let pad_salt=rng.next() as u32;
    let pad_rot=rng.next()%31+1;
    let xtea_c0 = (rng.next() as u32) | 1;
    let xtea_c1 = (rng.next() as u32) | 1;
    let next=|to:usize|format!("PPad=Bxor(Brol(PPad,{pad_rot}),PStage,PPos,PCount,{pad_salt});PPhase=Bxor({},PKey,PPad)",phases[to]);
    let cache_check=[12,14,28,29,30,31,32,33,34].iter().map(|i|format!("CodeMeta[{i}]~=nil")).collect::<Vec<_>>().join(" or ");
    let mut cases = vec![
        (
            phases[0],
            format!(
                "PRow=PRoute[1][Bxor(POp,PRouteMask)];if not PRow then {fail} end;PXl,PXr=ProtectedBlock(Bxor(PState,POp),PCount);PEnc=Bxor(PRow[1],PKey,PXl);{}",
                next(10)
            ),
        ),
        (
            phases[10],
            format!(
                "local PXt0,PXt1=PXl,PXr;PXt0=(PXt0+Bxor(Blsh(PXt1,4)+PXt1,Brsh(PXt1,5)+{xtea_c0}))%4294967296;PXt1=(PXt1+Bxor(PXt0,Blsh(PXt0,3)+{xtea_c1}))%4294967296;if PXt0<0 or PXt1<0 then {fail} end;{}",
                next(1)
            ),
        ),
        (
            phases[1],
            format!(
                "PAlias=Bxor(PEnc,PKey,PXl,PRouteMask);if PRow[2]~=Bxor(POp,PAlias,Root2,PI) then {fail} end;if PCount%4==0 then PBag=PCol elseif PCount%4==1 then PBag=PXr elseif PCount%4==2 then PBag=(PXl%2==0) else PBag=schar(65+PXr%26) end;{}",
                next(2)
            ),
        ),
        (
            phases[2],
            format!(
                "PVer=Bxor(PRow[3],PAlias,PKey);if PVer~=Bxor(POp,PKey) then {fail} end;PSeal=Bxor(PVer,PXr,PPos,PAt,PKey);{}",
                next(8)
            ),
        ),
        (
            phases[3],
            "if Bty(PBag)==Bty(PCol) then PCol=PBag end;local POut=Bxor(PVer,PKey);PRow,PEnc,PAlias,PVer,PXl,PXr,PSeal,PPad=nil,nil,nil,nil,nil,nil,nil,nil;return POut".into(),
        ),
        (phases[8],format!("if PSeal~=Bxor(PVer,PXr,PPos,PAt,PKey) then {fail} end;PSeal=nil;PState=Bxor(Brol(PState,7),Bbswap(PCount),PPos,POp,PAlias,PXr);Bwu32(PCol,0,Bbswap(PState));{}",next(9))),
        (phases[9],format!("if Bbswap(Bru32(PCol,0))~=PState or {cache_check} then {fail} end;{}",next(3))),
        (phases[4], format!("PXl=(PXl or 0+Bxor(Blsh(PState,4),Brsh(PState,5)+{xtea_c0}))%4294967296;PState=Bxor(PState,POp);{fail}")),
        (phases[5], format!("PCount=PCount+3;PBag=nil;{fail}")),
        (phases[6], format!("PPhase=Bxor(PKey,{xtea_c1});{fail}")),
        (phases[7], format!("PRow=nil;PVer=0;{fail}")),
        (phases[11], format!("local PXt=(PState+Bxor(Blsh(PCount,4),{xtea_c0}))%4294967296;if PXt>=0 then {fail} end")),
    ];
    rng.shuffle(&mut cases);
    let mut dispatch = String::new();
    crate::core2::build_range_dispatch(&mut dispatch, "PStage", &cases, fail, 4, &mut rng);
    let prelude = format!(
        "local PActive=CodeMeta[25]==1\n\
local PProcess,PRecord,PState,PCount,PTicket\n\
if PActive then if {cache_check} then Guard[1]=true;return end\n\
  local PRouteMask=Bxor(Root0,Root1,Root2,Root3,PI,VmPcKey,{salt})\n\
  local PRoute=CodeMeta[26]\n\
  if not PRoute then PRoute=frz({{frz({{{}}}),PRouteMask,CodeMeta[21],CodeMeta,CodeMeta[33],CodeMeta[34]}});CodeMeta[26]=PRoute end\n\
  if not isfrz(PRoute) or not isfrz(PRoute[1]) or PRoute[2]~=PRouteMask or PRoute[3]~=CodeMeta[21] or PRoute[4]~=CodeMeta or PRoute[5]~=CodeMeta[33] or PRoute[6]~=CodeMeta[34] then Guard[1]=true;return end\n\
  local PCaller=dinfo(1,\"f\")\n\
  local PSerial=((CodeMeta[27] or 0)+1)%4294967296;CodeMeta[27]=PSerial\n\
  PState=nbd(PI,Bxor(VmPcKey,PSerial),Root0,Root1,Root2,Root3)\n\
  PCount=0\n\
  local PCol=Bcr(4);Bwu32(PCol,0,Bbswap(PState))\n\
  local PBag=PCol\n\
  PProcess=function(POp,PPos,PAt,PMask,PProof)\n\
    local PKey=PTicket;PTicket=nil\n\
    if PKey==nil or PProof~=PKey or PKey~=Bxor(PState,PCount,PPos,PAt,POp,PMask) or dinfo(2,\"f\")~=PCaller or PRoute[3]~=CodeMeta[21] or PRoute[5]~=CodeMeta[33] or PRoute[6]~=CodeMeta[34] then {fail} end\n\
    if not PRecord or ProtectedSnapshots[PRecord]~=CodeMeta or not isfrz(PRecord) or PRecord[10]~=(CodeMeta[34] and CodeMeta[34][PPos]) or PRecord[3]~=PPos or PRecord[4]~=PAt or PRecord[5]~=PMask or PRecord[2]-PMask~=POp or OPC[PAt]~=PRecord[1] then {fail} end\n\
    local PRow,PEnc,PAlias,PVer,PXl,PXr,PSeal\n\
    local PPad=Bxor(Brol(PKey,{pad_rot}),PPos,PAt,PState,{pad_salt})\n\
    local PPhase=Bxor({},PKey,PPad)\n\
    while true do local PStage=Bxor(PPhase,PKey,PPad);\n{dispatch}\n    end\n\
  end\n\
end\n",
        records.join(","),
        phases[0]
    );
    let step = format!(
        "if PActive then PRecord=VCol[{bk_ops}][VmRow];if PRecord~=VmSite then Guard[1]=true;return end;PCount=(PCount+1)%4294967296;PTicket=Bxor(PState,PCount,RawPc,VmRow,PH,VmMask);PH=PProcess(PH,RawPc,VmRow,VmMask,PTicket);PRecord=nil;if Guard[1] then return end end"
    );
    (prelude, step)
}

#[cfg(test)]
mod tests {
    #[test]
    fn prepared_route_cipher_matches_xtea32_exactly() {
        let mut fixture=String::from("local Bxor,Blsh,Brsh,frz=bit32.bxor,bit32.lshift,bit32.rshift,table.freeze\n");
        for keys in [[0,0,0,0],[u32::MAX;4],[11,22,33,44],[0x80000000,0x12345678,0x9abcdef0,1]] {
            fixture.push_str(&format!("do local Root0,Root1,Root2,Root3={},{},{},{};\n{}",keys[0],keys[1],keys[2],keys[3],super::protected_cipher(u64::from(keys[1]))));
            for (a,b) in [(0,0),(u32::MAX,u32::MAX),(0x80000000,1),(17,292991)] {
                let (x,y)=crate::emit::xtea_encrypt_block(a,b,&keys);
                fixture.push_str(&format!("do local A,B=ProtectedBlock({a},{b});assert(A=={x} and B=={y});end\n"));
            }
            fixture.push_str("assert(table.isfrozen(RouteKeys) and #RouteKeys==64);end\n");
        }
        fixture.push_str("print('PROTECTED_CIPHER_OK')");
        crate::parser::parse(&fixture).unwrap();
        std::fs::create_dir_all("target/protected-upgrade").unwrap();
        std::fs::write("target/protected-upgrade/route-cipher-vectors.luau",fixture).unwrap();
    }
    #[test]
    fn runtime_permit_fixtures() {
        let directory=std::path::Path::new("target/intense-fixtures");std::fs::create_dir_all(directory).unwrap();
        for seed in [1,7,42] {
            let routing=super::generate(&[123,456],seed);
            let mut code=String::from("local Bxor,Brol,Bror=bit32.bxor,bit32.lrotate,bit32.rrotate\nlocal frz,isfrz,dinfo=table.freeze,table.isfrozen,debug.info\n");
            code.push_str(&crate::numeric::direct_helper(seed));
            code.push_str(&format!(r#"
local function Run(Mode,Shared,OldProof)
local Guard={{}};local Root0,Root1,Root2,Root3=11,22,33,44
local PI,VmPcKey=3,777;local CodeMeta=Shared or {{[21]=frz({{"owned art"}})}}
local OPA,OPB,OPC2={{[20]=4294967295+21+100,[-20]=66+21+400}},{{[20]=41+21+200}},{{[20]=55+21+300}}
local OPC={{[20]=17}}
{}
IRecord=frz({{17,123+21,7,20,21,4294967295+21,41+21,55+21,66+21}})
ICount=1;ITicket=Bxor(IState,ICount,7,20,123,21);local Proof=ITicket
if Mode=="number" then Proof=(Proof+1)%4294967296 elseif Mode=="string" then Proof="key" elseif Mode=="nil" then Proof=nil elseif Mode=="art" then CodeMeta[21]=frz({{"different"}}) elseif Mode=="cross" then Proof=OldProof elseif Mode=="cache-plan" then CodeMeta[33]=frz({{true}}) elseif Mode=="retire-plan" then CodeMeta[34]=frz({{}}) end
local Op,A,B,C,D;local Input=Mode=="opcode" and 456 or 123
if Mode=="source-word" then OPC[20]=18 elseif Mode=="columns" then OPA[20]=1;OPB[20]=1;OPC2[20]=1;OPA[-20]=1 elseif Mode=="record" then IRecord=frz({{17,123+21,8,20,21,1,2,3,4}}) end
if Mode=="stack" then local function Wrapped() local a,b,c,d,e=IProcess(Input,7,20,21,Proof);return a,b,c,d,e end;Op,A,B,C,D=Wrapped() else Op,A,B,C,D=IProcess(Input,7,20,21,Proof) end
if Mode=="good" or Mode=="replay" or Mode=="columns" then assert(not Guard[1] and Op=={} and A==4294967295 and B==41 and C==55 and D==66);assert(ITicket==nil)
 if Mode=="replay" then assert(IProcess(123,7,20,21,Proof)==nil and Guard[1]) end
else assert(Op==nil and Guard[1]) end
return Proof
end
for _,Mode in {{"good","number","string","nil","art","stack","replay","opcode","source-word","columns","record","cache-plan","retire-plan"}} do Run(Mode) end
local Shared={{[21]=frz({{"owned art"}})}};local Old=Run("good",Shared);Run("cross",Shared,Old);assert(Shared[23]==2);assert(Run("good",table.clone(Shared))==nil)
print("INTENSE_PERMITS_OK")
"#,routing.prelude,routing.aliases[&123]));
            crate::parser::parse(&code).unwrap();
            std::fs::write(directory.join(format!("{seed}.luau")),code).unwrap();
        }
    }
    #[test]
    fn aliases_are_bijective_and_never_reuse_input_selectors() {
        let input=vec![0,3,6012,65535];
        for seed in [1,7,42] {
            let routing=super::generate(&input,seed);
            let values=routing.aliases.values().collect::<std::collections::HashSet<_>>();
            assert_eq!(values.len(),input.len());
            assert!(values.iter().all(|v|!input.contains(v)));
        }
    }
}
