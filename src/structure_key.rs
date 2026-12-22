//! VM source shares, separate from serialized instructions and constants.
//! These are client-held keys, not a boundary against an instrumented host.
use crate::{crypto::BuildKeys,emit::Rng};

pub struct Plan {pub source:String,pub names:[String;4]}
pub fn install(entries:&mut Vec<String>,fields:[String;8],keys:&BuildKeys,seed:u64,prefix:&str,xor:&str,rotate:&str)->Plan {
    install_words(entries,fields,keys.structure_words(),keys.structure_pad(),seed,prefix,xor,rotate)
}
pub fn install_inner(entries:&mut Vec<String>,fields:[String;8],keys:&BuildKeys,seed:u64,prefix:&str,xor:&str,rotate:&str)->Plan {
    install_words(entries,fields,keys.inner_words(),keys.inner_pad(),seed^0x619a_b84c,prefix,xor,rotate)
}
fn install_words(entries:&mut Vec<String>,fields:[String;8],key:[u32;4],pad:[u32;4],seed:u64,prefix:&str,xor:&str,rotate:&str)->Plan {
    let mut rng=Rng::new(seed^0x781b_ee31_5a09_24df);
    let names=std::array::from_fn(|i|format!("{prefix}{i}"));let mut values=Vec::new();
    for i in 0..4 {
        let rotation=(rng.next()%31+1)as u32;
        entries.push(format!("{}={}",fields[i*2],key[i]^pad[i].rotate_left(rotation)));
        entries.push(format!("{}={}",fields[i*2+1],pad[i]));
        values.push(format!("{xor}(Sref.{},{rotate}(Sref.{},{rotation}))",fields[i*2],fields[i*2+1]));
    }
    let targets=fields.iter().map(|n|format!("Sref.{n}")).collect::<Vec<_>>().join(",");
    Plan{source:format!("local {}={}\n{targets}=nil,nil,nil,nil,nil,nil,nil,nil\n",names.join(","),values.join(",")),names}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn source_shares_reconstruct_then_unlink_all_eight_cells() {
        let mut fixture=String::from("local Bxor,Brol=bit32.bxor,bit32.lrotate\n");
        for seed in [1,42,9023744658744808297] {
            let keys=BuildKeys::deterministic_test(seed);let mut entries=Vec::new();
            let fields=std::array::from_fn(|i|format!("k{i}"));
            let plan=install(&mut entries,fields.clone(),&keys,seed,"Secondary","Bxor","Brol");
            fixture.push_str(&format!("do local Sref={{{}}}\n{}",entries.join(","),plan.source));
            for (i,w) in keys.structure_words().iter().enumerate(){fixture.push_str(&format!("assert(Secondary{i}=={w});"));}
            for field in fields {fixture.push_str(&format!("assert(Sref.{field}==nil);"));}
            fixture.push_str("end\n");
        }
        fixture.push_str("print('STRUCTURE_SHARES_OK')\n");
        crate::parser::parse(&fixture).unwrap();
        std::fs::create_dir_all("target/structure-key").unwrap();
        std::fs::write("target/structure-key/shares.luau",fixture).unwrap();
    }
}
