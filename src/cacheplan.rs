//! Compact boot-only representation of the string cache lifetime metadata.
//! VM lookups still use the same frozen tables after decoding.
use std::collections::BTreeMap;
use crate::codec::StringRetirement;

pub struct Plan {
    pub prototype: usize,
    pub slots: Vec<u32>,
    pub retirement: BTreeMap<usize, StringRetirement>,
}

fn uint(out: &mut Vec<u8>, mut value: u32) {
    while value >= 128 {out.push((value as u8 & 127) | 128);value >>= 7;}
    out.push(value as u8);
}

pub fn pack(plans: &[Plan]) -> Vec<u8> {
    let mut lists=BTreeMap::<Vec<u32>,u32>::new();
    let mut ordered=Vec::new();
    for p in plans {for r in p.retirement.values() {for ks in r.exits.values() {
        if !lists.contains_key(ks) {let id=ordered.len() as u32+1;lists.insert(ks.clone(),id);ordered.push(ks);}
    }}}
    let mut out=vec![1];
    uint(&mut out,ordered.len() as u32);
    for ks in ordered {
        uint(&mut out,ks.len() as u32);let mut previous=0;
        for &k in ks {uint(&mut out,k-previous);previous=k;}
    }
    uint(&mut out,plans.len() as u32);let mut prototype=0;
    for p in plans {
        uint(&mut out,p.prototype as u32+1-prototype);prototype=p.prototype as u32+1;
        let mut runs=Vec::<(u32,u32)>::new();
        for &k in &p.slots {
            let k=k+1;
            if let Some((start,len))=runs.last_mut() {if *start+*len==k {*len+=1;continue;}}
            runs.push((k,1));
        }
        uint(&mut out,runs.len() as u32);let mut previous=0;
        for (start,len) in runs {uint(&mut out,start-previous);uint(&mut out,len);previous=start+len-1;}
        uint(&mut out,p.retirement.len() as u32);let mut pc=0;
        for (&at,r) in &p.retirement {
            uint(&mut out,at as u32-pc);pc=at as u32;
            uint(&mut out,r.exits.len() as u32*2+u32::from(r.last_read));
            let mut destination=0;
            for (&to,ks) in &r.exits {
                uint(&mut out,to as u32-destination);destination=to as u32;
                uint(&mut out,lists[ks]);
            }
        }
    }
    out
}

pub fn helper() -> &'static str {include_str!("internal/CachePlans.luau")}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn packed_plan_fixture_and_empty_golden() {
        assert_eq!(pack(&[]),vec![1,0,0]);
        let mut first=BTreeMap::new();
        for pc in [2,4] {first.insert(pc,StringRetirement{last_read:true,exits:BTreeMap::new()});}
        first.insert(9,StringRetirement{last_read:false,exits:BTreeMap::from([(300,vec![1,2,130])])});
        let mut second=BTreeMap::new();
        second.insert(6,StringRetirement{last_read:false,exits:BTreeMap::from([(2,vec![1,2,130])])});
        second.insert(200,StringRetirement{last_read:true,exits:BTreeMap::from([(1,vec![1,2,130]),(300,vec![2,130])])});
        let plans=vec![
            Plan{prototype:0,slots:(0..131).chain([255]).collect(),retirement:first},
            Plan{prototype:2,slots:vec![0,1,129],retirement:second},
        ];
        let data=pack(&plans);
        assert!(data.len()<80,"runs, delta PCs and shared lists should stay compact");
        let mut code=String::from("local sbyte,tnew,frz=string.byte,table.create,table.freeze\n");
        code.push_str(helper());
        code.push_str(&format!("local Data={}\n",crate::emit::lua_string(&data)));
        code.push_str(r#"
local function Protos()
 local P={};for i=1,3 do P[i]={table.create(300,true),{},400} end;return P
end
local P=Protos();assert(CachePlans(P,Data,2,1,3))
local A,B=P[1][2],P[3][2]
for k=1,300 do assert((A[33][k]==true)==(k<=131 or k==256));assert((B[33][k]==true)==(k==1 or k==2 or k==130)) end
assert(P[2][2][33]==nil and A[33]~=B[33] and A[34]~=B[34])
assert(A[34][2]==A[34][4] and A[34][2][1] and next(A[34][2][2])==nil)
assert(not A[34][9][1] and #A[34][9][2][300]==3 and A[34][9][2][300][3]==130)
assert(A[34][9][2][300]==B[34][6][2][2] and B[34][200][1] and B[34][200][2][300][1]==2)
for _,M in {A,B} do
 assert(table.isfrozen(M[33]) and table.isfrozen(M[34]) and M[35]==nil)
 for _,R in M[34] do assert(table.isfrozen(R) and table.isfrozen(R[2]));for _,L in R[2] do assert(table.isfrozen(L)) end end
end
for n=0,#Data-1 do assert(not CachePlans(Protos(),string.sub(Data,1,n),2,1,3)) end
for _,Bad in {Data.."extra",string.char(2)..string.sub(Data,2),string.char(1,255,255,255,255,15),string.char(1,128,0,0)} do
 assert(not CachePlans(Protos(),Bad,2,1,3))
end
assert(CachePlans(Protos(),string.char(1,0,0),2,1,3))
print("PACKED_CACHE_PLANS_OK")
"#);
        crate::parser::parse(&code).unwrap();
        let path=std::path::Path::new("target/cache-plan-fixtures");std::fs::create_dir_all(path).unwrap();
        std::fs::write(path.join("packed.luau"),code).unwrap();
    }
}
