//! Dense printable transport around the already encrypted/authenticated VM3.
use crate::emit::Rng;

pub fn alphabet(seed:u64)->[u8;85] {
    let mut pool=(33u8..=126).filter(|b|!b"\"'\\[]=\x60".contains(b)).collect::<Vec<_>>();
    Rng::new(seed^0x85c7_d3a1_f640_20be).shuffle(&mut pool);
    std::array::from_fn(|i|pool[i])
}

pub fn encode(data:&[u8],alphabet:&[u8;85])->String {
    assert!(data.len()<=crate::package::MAX_PACKAGE);
    let mut out=Vec::with_capacity(5+data.len().div_ceil(4)*5);
    let mut word=|mut value:u32| {
        let mut digits=[0;5];
        for i in (0..5).rev(){digits[i]=alphabet[(value%85) as usize];value/=85;}
        out.extend(digits);
    };
    word(data.len() as u32);
    for chunk in data.chunks(4) {let mut bytes=[0;4];bytes[..chunk.len()].copy_from_slice(chunk);word(u32::from_le_bytes(bytes));}
    String::from_utf8(out).unwrap()
}

pub fn decoder(alphabet:&[u8;85])->String {
    // ASCII code points keep the alphabet out of quoted runtime literals.
    // `uchar` is the existing flat root capture of utf8.char, resolved at emit.
    let codes=alphabet.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
    format!(r#"local function b85dec(s,raw)
if ty(s)~="string" or #s<5 or #s%5~=0 or #s>83886085 then return end
local Map={{}};local Alpha=uchar({codes})
local sb,wu32,Vc,Vd=sbyte,writeu32,vcreate,vdot
local W85=Vc(7225,85,1)
for I=1,85 do Map[sb(Alpha,I)]=I-1 end
local A,B,C,D,E=sb(s,1,5)
A,B,C,D,E=Map[A],Map[B],Map[C],Map[D],Map[E]
if not (A and B and C and D and E) then return end
local N=(A*85+B)*614125+Vd(Vc(C,D,E),W85)
if N>67108864 or 5+((N+3)//4)*5~=#s then return end
local Out=bcreate(N);local Off=0
local Full=#s-(N%4==0 and 0 or 5)
for Pos=6,Full,5 do
 local A,B,C,D,E=sb(s,Pos,Pos+4)
 A,B,C,D,E=Map[A],Map[B],Map[C],Map[D],Map[E]
 if not (A and B and C and D and E) then return end
 local V=(A*85+B)*614125+Vd(Vc(C,D,E),W85)
 if V>4294967295 then return end
 wu32(Out,Off,V);Off=Off+4
end
if Off<N then
 local A,B,C,D,E=sb(s,Full+1,Full+5)
 A,B,C,D,E=Map[A],Map[B],Map[C],Map[D],Map[E]
 if not (A and B and C and D and E) then return end
 local V=(A*85+B)*614125+Vd(Vc(C,D,E),W85)
 local Rem=N-Off
 if V>4294967295 or V>=256^Rem then return end
 for J=0,Rem-1 do writeu8(Out,Off+J,band(rshift(V,J*8),255)) end
end
if raw then return Out end
local Res=btostring(Out);return Res
end
"#)
}

#[cfg(test)]
mod tests {
    #[test]
    fn bounded_transport_vectors() {
        let a=super::alphabet(42);
        assert_eq!(a.iter().copied().collect::<std::collections::HashSet<_>>().len(),85);
        let decoder=super::decoder(&a);
        for token in crate::lexer::lex(&decoder).unwrap() {
            if let crate::token::Tok::Str(bytes)|crate::token::Tok::LongStr(bytes)=token.tok {assert_ne!(bytes.as_slice(),a.as_slice());}
        }
        let mut lua=String::from("local uchar=utf8.char\nlocal ty,sbyte,bcreate,writeu32,writeu8,band,rshift,btostring,vcreate,vdot=type,string.byte,buffer.create,buffer.writeu32,buffer.writeu8,bit32.band,bit32.rshift,buffer.tostring,vector.create,vector.dot\n");
        lua.push_str(&decoder);
        for n in [0usize,1,2,3,4,5,255,4097] {
            let bytes=(0..n).map(|i|((i*73+19)%256) as u8).collect::<Vec<_>>();
            let encoded=super::encode(&bytes,&a);
            assert_eq!(encoded.len(),5+n.div_ceil(4)*5);
            assert!(!encoded.contains(['[',']','=', '\\','\n','\r']));
            let map=a.iter().enumerate().map(|(i,&b)|(b,i as u64)).collect::<std::collections::HashMap<_,_>>();
            let words=encoded.as_bytes().chunks(5).map(|c|c.iter().fold(0u64,|v,b|v*85+map[b])).collect::<Vec<_>>();
            assert_eq!(words[0],n as u64);
            let recovered=words[1..].iter().flat_map(|&v|(v as u32).to_le_bytes()).take(n).collect::<Vec<_>>();
            assert_eq!(recovered,bytes);
            lua.push_str(&format!("assert(b85dec({})=={})\n",crate::emit::lua_string(encoded.as_bytes()),crate::emit::lua_string(&bytes)));
        }
        let overflow=String::from_utf8(vec![a[84];5]).unwrap();
        for bad in ["[".into(),"".into(),"abc".into(),overflow] {lua.push_str(&format!("assert(b85dec({})==nil)\n",crate::emit::lua_string(bad.as_bytes())));}
        let mut pad=super::encode(&[0],&a).into_bytes();
        pad[5..].copy_from_slice(&super::encode(&[0,1,0,0],&a).as_bytes()[5..]);
        lua.push_str(&format!("assert(b85dec({})==nil)\nprint('BASE85_OK')",crate::emit::lua_string(&pad)));
        std::fs::create_dir_all("target/base85-fixtures").unwrap();
        std::fs::write("target/base85-fixtures/vectors.luau",lua).unwrap();
    }
}
