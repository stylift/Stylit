//! Canonical 13-bit ASCII transport; encryption is unchanged.
pub fn alphabet(seed:u64)->Vec<u8>{let mut a=(33u8..=126).filter(|b|!matches!(b,b'['|b']'|b'\\')).collect::<Vec<_>>();crate::emit::Rng::new(seed^0xb913_49e6).shuffle(&mut a);a}
pub fn encode(data:&[u8],a:&[u8])->String {
 let mut out=Vec::new();let n=data.len()as u64;
 for i in 0..3 {let v=((n>>(i*13))&8191)as usize;out.push(a[v%91]);out.push(a[v/91]);}
 let(mut v,mut bits)=(0u32,0u32);
 for &b in data {v|=u32::from(b)<<bits;bits+=8;while bits>=13 {let x=(v&8191)as usize;out.push(a[x%91]);out.push(a[x/91]);v>>=13;bits-=13;}}
 if bits>0 {out.push(a[(v%91)as usize]);out.push(a[(v/91)as usize]);}
 String::from_utf8(out).unwrap()
}
pub fn decoder(a:&[u8])->String {
 let chars=a.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
 format!(r#"local function b91dec(s,raw)
 local Byte,WriteWord,WriteByte=sbyte,writeu32,writeu8
 local Alpha=uchar({chars});local Map={{}};for I=1,91 do Map[Byte(Alpha,I)]=I-1 end
 if ty(s)~="string" or #s<6 or #s%2~=0 then return end
 local function Pair(P)local A,B=Map[Byte(s,P)],Map[Byte(s,P+1)];if A==nil or B==nil then return end;local V=A+B*91;if V>8191 then return end;return V end
 local N,Scale=0,1;for P=1,5,2 do local V=Pair(P);if V==nil then return end;N=N+V*Scale;Scale=Scale*8192 end
 if N>67108896 or #s~=6+2*((N*8+12)//13) then return end
 local Out=bcreate(N);local V,Bits,Off,P=0,0,0,7
 while Off+13<=N do
  local A,B,C,D,E,F,G,H=Pair(P),Pair(P+2),Pair(P+4),Pair(P+6),Pair(P+8),Pair(P+10),Pair(P+12),Pair(P+14)
  if A==nil or B==nil or C==nil or D==nil or E==nil or F==nil or G==nil or H==nil then bfill(Out,0,0);return end
  WriteWord(Out,Off,A+B*8192+(C%64)*67108864)
  WriteWord(Out,Off+4,C//64+D*128+(E%4096)*1048576)
  WriteWord(Out,Off+8,E//4096+F*2+G*16384+(H%32)*134217728)
  WriteByte(Out,Off+12,H//32);Off=Off+13;P=P+16
 end
 for Q=P,#s,2 do local X=Pair(Q);if X==nil then bfill(Out,0,0);return end;V=V+X*2^Bits;Bits=Bits+13;while Bits>=8 and Off<N do WriteByte(Out,Off,V%256);V=(V//256);Bits=Bits-8;Off=Off+1 end end
 if Off~=N or V~=0 then bfill(Out,0,0);return end;if raw then return Out end;local Result=btostring(Out);bfill(Out,0,0);return Result
end
"#)
}
#[cfg(test)]mod tests {#[test]fn vectors(){let a=super::alphabet(42);assert_eq!(a.len(),91);let mut s=String::from("local uchar,ty,sbyte,bcreate,writeu8,writeu32,bfill,btostring=utf8.char,type,string.byte,buffer.create,buffer.writeu8,buffer.writeu32,buffer.fill,buffer.tostring\n");s.push_str(&super::decoder(&a));for n in (0..=40).chain([255,4097]) {let d=(0..n).map(|i|(i*73+19)as u8).collect::<Vec<_>>();let e=super::encode(&d,&a);s.push_str(&format!("assert(b91dec({})=={})\n",crate::emit::lua_string(e.as_bytes()),crate::emit::lua_string(&d)));}let data=vec![19u8;40];let encoded=super::encode(&data,&a);
s.push_str(&format!("do local original=bcreate;local last;bcreate=function(n)last=original(n);return last end;local good={};local bad=string.sub(good,1,22)..'['..string.sub(good,24);assert(b91dec(bad,true)==nil);assert(last and buffer.tostring(last)==string.rep('\\0',buffer.len(last)));bcreate=original end\n",crate::emit::lua_string(encoded.as_bytes())));
let padding=super::encode(&[0],&a);let mut invalid_padding=padding.into_bytes();invalid_padding[6]=a[256%91];invalid_padding[7]=a[256/91];
s.push_str(&format!("assert(b91dec({},true)==nil)\n",crate::emit::lua_string(&invalid_padding)));
s.push_str("assert(b91dec('')==nil);print('BASE91_OK')\n");crate::parser::parse(&s).unwrap();std::fs::create_dir_all("target/infy-2mb").unwrap();std::fs::write("target/infy-2mb/base91.luau",s).unwrap();}}
