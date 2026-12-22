//! Scoped encrypted constant records; no runtime hashing or authentication.
use crate::{crypto::BuildKeys,emit::{self,Rng},ir::{Const,Insn,Proto}};
use std::fmt::Write;

pub fn slots(seed: u64) -> [usize;6] {
    let mut out=[1,2,3,4,5,6];Rng::new(seed^0x39e7_51ab_c82d_406f).shuffle(&mut out);out
}

/// Isolated decoder/metadata probes. Never compiled into the shipping binary.
#[cfg(test)]
pub fn test_fixtures() {
    let directory=std::path::Path::new("target/security-fixtures");
    let keys=BuildKeys::deterministic_test(42);
    let other=BuildKeys::deterministic_test(43);
    let mut values=vec![Const::Nil,Const::Bool(false),Const::Bool(true),Const::Num(-0.0),Const::Num(f64::INFINITY),Const::Num(f64::NEG_INFINITY),Const::Num(f64::NAN),Const::Num(f64::MIN_POSITIVE),Const::Num(f64::from_bits(1)),Const::Num(4503599627370495.0)];
    for bytes in [vec![],b"repeated".to_vec(),b"repeated".to_vec(),"Unicode \u{1f642} \u{4e2d}".as_bytes().to_vec(),vec![0,255,128,0,65],(0..4097).map(|i|(i*73+19) as u8).collect()] { values.push(Const::Str(bytes)); }
    let layout=slots(42);
    for roblox in [false,true] {
        let mut text=format!("require = nil\nlocal frz,sel,er,ty=table.freeze,select,error,type\nlocal bxor,lshift,rshift,band=bit32.bxor,bit32.lshift,bit32.rshift,bit32.band\nlocal rol,ror=bit32.lrotate,bit32.rrotate\nlocal sbyte,schar,concat,sunpack,spack=string.byte,string.char,table.concat,string.unpack,string.pack\nlocal bcreate,writeu8,readf64=buffer.create,buffer.writeu8,buffer.readf64\nlocal readstr={}\n{}\nlocal datasets={{}}\n",if roblox {"function(b,o,n)return string.sub(b,o+1,o+n)end"}else{"buffer.readstring"},format!("{}{}",emit::xtea_helpers(),crate::numeric::helpers(42)));
        text.push_str("local keySchedules=0;local originalxk=xk;xk=function(s) keySchedules=keySchedules+1;return originalxk(s) end\nlocal originalnk=nk;nk=function(s)keySchedules=keySchedules+1;return originalnk(s)end\n");
        for (batch,material,pid) in [(1,&keys,0),(2,&keys,1),(3,&other,0),(4,&keys,2),(5,&keys,3),(6,&keys,4),(7,&keys,5)] {
            let mut wire=Vec::new();let mut records=String::from("{");
            for (kid,c) in values.iter().enumerate() {
                let nonce=material.constant_nonce_mask^(((batch-1)*values.len()+kid) as u32);
                let start=wire.len();write(&mut wire,c,material,pid,kid as u32,nonce);
                let len=wire.len()-start-25;
                let fields=[u64::from(wire[start]),(start+25) as u64,len as u64,u64::from(nonce),(start+9) as u64,kid as u64];
                records.push('{');for (slot,value) in layout.iter().zip(fields) {let _=write!(records,"[{slot}]={value},");}records.push_str("},");
            }
            records.push('}');
            let input=if roblox {emit::lua_string(&wire)}else{format!("buffer.fromstring({})",emit::lua_string(&wire))};
            let _=writeln!(text,"datasets[{batch}]={{{records},{input}}}");
        }
        text.push_str(&format!("local slots={{{}}}\n",layout.iter().map(|v|v.to_string()).collect::<Vec<_>>().join(",")));
        text.push_str(&schedule_bank());
        text.push_str("local function make(PI,batch,wrong)\nlocal K=table.clone(datasets[batch][1]);local PAY=datasets[batch][2]\nlocal pc=2;local ActiveOp=777;local Guard={}\n");
        let frame=format!("local RootKey={}\nif wrong==1 then RootKey=string.rep('!',16) end\n{}",emit::lua_string(&keys.gate_key),frame_keys(&keys,2,42));
        text.push_str(&frame);
        let _=writeln!(text,"local VM2Tape={}",emit::lua_string(&vm2_tape(42)));
        text.push_str(&vm2(roblox,"\"<d\"",42));text.push_str(&decoder(roblox,"\"<d\"",&keys,&layout,"ActiveOp"));
        let [kind,off,len,nonce,keyoff,_]=layout;
        text.push_str(&format!("return {{decode=VM2,args=function(k,ticket)local d=K[k+1];return d[{kind}],d[{nonce}],readstr(PAY,d[{off}],d[{len}]),readstr(PAY,d[{keyoff}],16),RootKey,Ccache,ticket end,cache=function()return Ccache end,schedules=function()return keySchedules end,slots=slots,stopped=function() return Guard[1] end,reset=function() Guard[1]=nil end,arm=function(k,mode) KC={{1,777,k,KToken}};if mode==1 then KC[1]=2 elseif mode==2 then KC[2]=778 elseif mode==3 then KC[4]={{}} end;return KC end,get=getK,records=K,pay=PAY}}\nend\n"));
        std::fs::write(directory.join(if roblox{"constants-roblox.luau"}else{"constants-sandbox.luau"}),text).unwrap();
    }
}

pub fn used(p: &Proto) -> std::collections::HashSet<u32> {
    p.code.iter().filter_map(|i|match i {
        Insn::LoadK{k,..}|Insn::BinopK{k,..}|Insn::BinopKL{k,..}|Insn::GetIndexK{k,..}|Insn::GetUpvalIndexK{k,..}|Insn::CmpJmpK{k,..}|Insn::BinopUpvalK{k,..}=>Some(*k),
        Insn::DebugInfo{name,..}|Insn::GetField{name,..}|Insn::SetField{name,..}|Insn::SelfOp{name,..}=>Some(*name),
        Insn::GetGlobalField{field,..}|Insn::SelfCall0{field,..}|Insn::SelfCall1R{field,..}|Insn::AddField{field,..}=>Some(*field),
        _=>None,
    }).collect()
}

/// Format 13 string route selection (12 distinct reversible inner methods 0..=11)
/// based on string length, seed, prototype, and constant slot:
///   0: packed nibble-keyed XOR bytes (1x, all lengths including empty)
///   1: packed 32-bit LE word XOR + 32-bit rotate (1x, len >= 8)
///   2: byte bit-rotation (1..7) + position-affine stream (1x, len >= 1)
///   3: reversible riffle-reverse-shift permutation (1x, len >= 2)
///   4: inner masked lowercase hex (2x, tiny strings only: 1 <= len <= 12)
///   5: running CBC-feedback XOR stream (1x, len >= 1)
///   6: nibble-swap + XOR + position-affine stream (1x, len >= 1)
///   7: 4-byte chunk reversal + 4-lane XOR (1x, len >= 4)
///   8: 2-round byte-pair Feistel network (1x, len >= 2)
///   9: keyed mod-256 multiplicative affine + position XOR (1x, len >= 1)
///  10: Gray-code + 32-bit rolling key-stream (1x, len >= 1)
///  11: Fisher-Yates xorshift32 byte permutation + alternating add/XOR mask (1x, 2 <= len <= 256)
/// Every route sits underneath VM1-keyed CSBox + full 32-round domain-separated XTEA-CTR
/// (plus full 10-round FIPS-197 AES-128-CTR + extra 32-round XTEA-CTR for LF_ENCSTR).
pub fn select_string_route(s: &[u8], seed: u64, proto: u32, kid: u32) -> u8 {
    let len = s.len();
    if len == 0 {
        return 0;
    }
    let h = seed
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ (u64::from(proto).wrapping_mul(0xbf58_476d_1ce4_e5b9))
        ^ (u64::from(kid).wrapping_mul(0x94d0_49bb_1331_11eb))
        ^ ((len as u64).wrapping_mul(0x517c_c1b7_2722_0a95));
    let bucket = (h ^ (h >> 33)) % 120;
    if len > 256 {
        // Large strings: fast 1x routes only (no 2x hex expansion, no O(n) perm table)
        const LARGE: &[u8] = &[0, 1, 2, 5, 6, 7, 8, 9, 10];
        LARGE[(bucket as usize) % LARGE.len()]
    } else if len >= 8 {
        if len <= 12 {
            // All 12 routes eligible!
            (bucket % 12) as u8
        } else {
            const MED: &[u8] = &[0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11];
            MED[(bucket as usize) % MED.len()]
        }
    } else if len >= 4 {
        const SHORT4: &[u8] = &[0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
        SHORT4[(bucket as usize) % SHORT4.len()]
    } else if len >= 2 {
        const SHORT2: &[u8] = &[0, 2, 3, 4, 5, 6, 8, 9, 10, 11];
        SHORT2[(bucket as usize) % SHORT2.len()]
    } else {
        const ONE: &[u8] = &[0, 2, 4, 5, 6, 9, 10];
        ONE[(bucket as usize) % ONE.len()]
    }
}

/// Apply one of the 12 reversible inner string representations prior to CSBox + XTEA-CTR.
pub(crate) fn encode_string_route(s: &[u8], route: u8, key: &[u32; 4], nonce: u32) -> Vec<u8> {
    let len = s.len();
    match route {
        0 => {
            let mask = (((key[0] & 15) << 4) | ((key[0] >> 8) & 15)) as u8;
            s.iter().map(|&b| b ^ mask).collect()
        }
        1 => {
            let wmask = key[0] ^ nonce;
            let wrot = (key[2] & 255) % 31 + 1;
            let tmask = (wmask & 255) as u8;
            let full = len - (len % 4);
            let mut out = Vec::with_capacity(len);
            for chunk in s[..full].chunks_exact(4) {
                let w = u32::from_le_bytes(chunk.try_into().unwrap());
                out.extend_from_slice(&(w ^ wmask).rotate_left(wrot).to_le_bytes());
            }
            for (j, &b) in s[full..].iter().enumerate() {
                out.push(b ^ tmask.wrapping_add((j as u8).wrapping_mul(17)));
            }
            out
        }
        2 => {
            let rot = (key[1] & 255) % 7 + 1;
            let step = (((key[1] >> 8) & 255) | 1) as u8;
            let bias = ((key[1] >> 16) & 255) as u8;
            s.iter()
                .enumerate()
                .map(|(i, &b)| {
                    b.wrapping_add(bias.wrapping_add((i as u8).wrapping_mul(step)))
                        .rotate_left(rot)
                })
                .collect()
        }
        3 => {
            assert!(len >= 2, "riffle route requires len >= 2");
            let m0 = (key[2] & 255) as u8;
            let m1 = ((key[2] >> 8) & 255) as u8;
            let shift = ((key[2] >> 16) as usize) % len;
            let half = len.div_ceil(2);
            let odd = len - half;
            let mut tmp = vec![0u8; len];
            for j in 0..half {
                tmp[j] = s[j * 2] ^ m0;
            }
            for j in 0..odd {
                tmp[half + j] = s[(odd - 1 - j) * 2 + 1] ^ m1;
            }
            let mut out = vec![0u8; len];
            for k in 0..len {
                out[(k + shift) % len] = tmp[k];
            }
            out
        }
        4 => {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let hmask = ((key[3] & 63) + 1) as u8;
            let mut out = Vec::with_capacity(len * 2);
            for &b in s {
                out.push(HEX[(b >> 4) as usize] ^ hmask);
                out.push(HEX[(b & 15) as usize] ^ hmask);
            }
            out
        }
        5 => {
            let iv = ((key[0] ^ nonce) & 255) as u8;
            let step = (((key[1] >> 4) & 255) | 1) as u8;
            let mut prev = iv;
            let mut out = Vec::with_capacity(len);
            for (i, &b) in s.iter().enumerate() {
                let c = b ^ prev ^ iv.wrapping_add((i as u8).wrapping_mul(step));
                out.push(c);
                prev = c;
            }
            out
        }
        6 => {
            let m0 = ((key[2] >> 4) & 255) as u8;
            let step = (((key[3] >> 8) & 255) | 1) as u8;
            let bias = ((key[3] >> 16) & 255) as u8;
            s.iter()
                .enumerate()
                .map(|(i, &b)| {
                    let sw = (b >> 4) | ((b & 15) << 4);
                    (sw ^ m0).wrapping_add(bias.wrapping_add((i as u8).wrapping_mul(step)))
                })
                .collect()
        }
        7 => {
            let l0 = (key[0] & 255) as u8;
            let l1 = ((key[1] >> 8) & 255) as u8;
            let l2 = ((key[2] >> 16) & 255) as u8;
            let l3 = ((key[3] >> 24) & 255) as u8;
            let full = len - (len % 4);
            let mut out = Vec::with_capacity(len);
            for ch in s[..full].chunks_exact(4) {
                out.push(ch[3] ^ l0);
                out.push(ch[2] ^ l1);
                out.push(ch[1] ^ l2);
                out.push(ch[0] ^ l3);
            }
            for (j, &b) in s[full..].iter().enumerate() {
                out.push(b ^ l0.wrapping_add((j as u8).wrapping_mul(29)));
            }
            out
        }
        8 => {
            let o1 = ((key[0] & 255) | 1) as u8;
            let k1 = ((key[0] >> 8) & 255) as u8;
            let r1 = ((key[0] >> 16) % 7 + 1) as u32;
            let o2 = ((key[1] & 255) | 1) as u8;
            let k2 = ((key[1] >> 8) & 255) as u8;
            let r2 = ((key[1] >> 16) % 7 + 1) as u32;
            let mt = ((key[2] ^ nonce) & 255) as u8;
            let mut out = Vec::with_capacity(len);
            let pairs = len / 2;
            for p in 0..pairs {
                let (l, r) = (s[p * 2], s[p * 2 + 1]);
                let f1 = r.wrapping_mul(o1).wrapping_add(k1) ^ r.rotate_left(r1);
                let (l1, r1v) = (r, l ^ f1);
                let f2 = r1v.wrapping_mul(o2).wrapping_add(k2) ^ r1v.rotate_left(r2);
                let (l2, r2v) = (r1v, l1 ^ f2);
                out.push(l2);
                out.push(r2v);
            }
            if len % 2 == 1 {
                out.push(s[len - 1] ^ mt);
            }
            out
        }
        9 => {
            let mul = ((key[3] & 255) | 1) as u8;
            let add = ((key[3] >> 8) & 255) as u8;
            let ps = (((key[2] >> 4) & 255) | 1) as u8;
            let pv = ((key[2] >> 12) & 255) as u8;
            s.iter()
                .enumerate()
                .map(|(i, &b)| {
                    b.wrapping_mul(mul).wrapping_add(add)
                        ^ pv.wrapping_add((i as u8).wrapping_mul(ps))
                })
                .collect()
        }
        10 => {
            let k0 = (key[0] & 255) as u8;
            let k1 = (((key[1] >> 8) & 255) | 1) as u8;
            let kw = key[2] ^ nonce;
            s.iter()
                .enumerate()
                .map(|(i, &b)| {
                    let gray = b ^ (b >> 1);
                    let ks = k0.wrapping_add((i as u8).wrapping_mul(k1))
                        ^ ((kw >> ((i % 4) * 8)) & 255) as u8;
                    gray ^ ks
                })
                .collect()
        }
        11 => {
            assert!(len >= 2, "perm route requires len >= 2");
            let mut st = (key[0] ^ key[3] ^ nonce) | 1;
            let mut p: Vec<usize> = (0..len).collect();
            for i in (1..len).rev() {
                st ^= st << 13;
                st ^= st >> 17;
                st ^= st << 5;
                let j = (st as usize) % (i + 1);
                p.swap(i, j);
            }
            let m0 = ((key[1] >> 16) & 255) as u8;
            let m1 = ((key[2] >> 24) & 255) as u8;
            let mut out = vec![0u8; len];
            for (i, &b) in s.iter().enumerate() {
                out[p[i]] = if i % 2 == 0 { b.wrapping_add(m0) } else { b ^ m1 };
            }
            out
        }
        _ => unreachable!("invalid string route {route}"),
    }
}

/// Bit-exact multi-mode IEEE-754 number encoders (tags 31..=35) using bit32 + buffer-style
/// word/byte/bitfield transforms. Every mode is bit-for-bit reversible for all Luau f64 values
/// (-0.0, +0.0, fractions, subnormals, 2^53-1, ±inf, NaN).
pub(crate) fn encode_rotated_number(n: f64, key: &[u32; 4]) -> [u8; 8] {
    let raw = n.to_le_bytes();
    let lo0 = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let hi0 = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    let r0 = (key[0] & 31) | 1;
    let r1 = ((key[1] >> 8) & 31) | 1;
    let lo = (lo0 ^ key[2]).rotate_left(r0);
    let hi = (hi0 ^ key[3] ^ lo).rotate_left(r1);
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&lo.to_le_bytes());
    out[4..8].copy_from_slice(&hi.to_le_bytes());
    out
}

/// Tag 32: word-swap + bit32.byteswap + bit32.bnot + XOR with key/nonce.
pub(crate) fn encode_byteswap_number(n: f64, key: &[u32; 4], nonce: u32) -> [u8; 8] {
    let raw = n.to_le_bytes();
    let lo0 = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let hi0 = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    let w0 = (!(hi0.swap_bytes())) ^ key[0] ^ nonce;
    let w1 = (lo0 ^ key[1] ^ w0).swap_bytes();
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&w0.to_le_bytes());
    out[4..8].copy_from_slice(&w1.to_le_bytes());
    out
}

/// Tag 33: 2-round 32-bit ARX Feistel network over IEEE-754 (lo, hi).
pub(crate) fn encode_arx_number(n: f64, key: &[u32; 4], nonce: u32) -> [u8; 8] {
    let raw = n.to_le_bytes();
    let mut l = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let mut r = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    let r1 = ((key[0] >> 3) & 31) | 1;
    let r2 = ((key[1] >> 5) & 31) | 1;
    let f1 = r.rotate_left(r1).wrapping_add(key[2] ^ nonce) ^ key[0];
    let nl = r;
    let nr = l.wrapping_add(f1);
    let f2 = nr.rotate_left(r2).wrapping_add(key[3]) ^ (key[1] ^ nonce);
    l = nr;
    r = nl ^ f2;
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&l.to_le_bytes());
    out[4..8].copy_from_slice(&r.to_le_bytes());
    out
}

/// Tag 34: reversed 8-byte lane affine + XOR scramble over IEEE-754 bytes.
pub(crate) fn encode_lane_number(n: f64, key: &[u32; 4], nonce: u32) -> [u8; 8] {
    let raw = n.to_le_bytes();
    let k0 = key[0] ^ nonce;
    let k1 = key[1] ^ key[3];
    let step = ((key[2] & 255) | 1) as u8;
    let bias = ((key[2] >> 8) & 255) as u8;
    let mut out = [0u8; 8];
    for i in 0..8 {
        let src = raw[7 - i];
        let km = (((if i < 4 { k0 } else { k1 }) >> ((i % 4) * 8)) & 255) as u8;
        out[i] = (src ^ km).wrapping_add(bias.wrapping_add((i as u8).wrapping_mul(step)));
    }
    out
}

/// Tag 35: IEEE-754 16-bit half-word bitfield swap + byteswap + XOR.
pub(crate) fn encode_bitfield_number(n: f64, key: &[u32; 4], nonce: u32) -> [u8; 8] {
    let raw = n.to_le_bytes();
    let lo0 = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let hi0 = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    // Swap upper 16 bits of lo0 with lower 16 bits of hi0, then byteswap + XOR.
    let lo_sw = (lo0 & 0xFFFF) | ((hi0 & 0xFFFF) << 16);
    let hi_sw = (hi0 & 0xFFFF_0000) | (lo0 >> 16);
    let w0 = lo_sw.swap_bytes() ^ (key[0] ^ key[2]);
    let w1 = hi_sw.swap_bytes() ^ (key[1] ^ key[3] ^ nonce);
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&w0.to_le_bytes());
    out[4..8].copy_from_slice(&w1.to_le_bytes());
    out
}

pub fn write_mode(out: &mut Vec<u8>,c: &Const,keys: &BuildKeys,proto: u32,kid: u32,nonce: u32,bootstrap:bool) {
    write_record(out,c,keys,proto,kid,nonce,bootstrap,false,0)
}
fn write_record(out:&mut Vec<u8>,c:&Const,keys:&BuildKeys,proto:u32,kid:u32,nonce:u32,bootstrap:bool,context:bool,seed:u64) {
    write_record_policy(out,c,keys,proto,kid,nonce,bootstrap,context,seed,false);
}
fn write_record_policy(out:&mut Vec<u8>,c:&Const,keys:&BuildKeys,proto:u32,kid:u32,nonce:u32,bootstrap:bool,context:bool,seed:u64,fast_large:bool) {
    let cipher=if bootstrap {
        keys.vm1_prototype_key(proto)
    } else if matches!(c,Const::Bool(_)) && context {
        keys.boolean_key(proto,kid)
    } else if matches!(c,Const::Num(_)|Const::EncNum(_)) {
        keys.numeric_key(proto,kid)
    } else {
        keys.constant_key(proto,kid)
    };
    let key=std::array::from_fn(|i|u32::from_le_bytes(cipher[i*4..i*4+4].try_into().unwrap()));
    // In VM1 (bootstrap == true), derive a per-constant key from prototype key + (nonce, kid)
    // so VM1 constants do not all share a single raw key stream!
    let eff_key = if bootstrap {
        let (e0, e1) = emit::xtea_encrypt_block(nonce ^ 0x5631_4b31, kid, &key);
        let (e2, e3) = emit::xtea_encrypt_block(nonce ^ 0x5631_4b32, kid, &key);
        [e0, e1, e2, e3]
    } else if context {
        let secondary=keys.proto_data_key(proto);
        std::array::from_fn(|i|key[i]^secondary[i])
    } else {
        key
    };
    if context && fast_large {if let Const::Str(bytes)=c {if bytes.len()>500 {
        out.push(36);out.extend(nonce.to_le_bytes());out.extend((bytes.len() as u32).to_le_bytes());
        out.extend(crate::codec::encrypt_capsule(&cipher,&keys.proto_capsule_key(proto),kid^0xc5000000));
        let pad=crate::crypto::BuildKeys::words_to_bytes(eff_key);
        let nc=nonce.to_le_bytes();out.extend(bytes.iter().enumerate().map(|(i,b)|b^pad[i%16]^nc[i%4]));return;
    }}}
    let (mut tag,mut plain)=match c {
        Const::Nil=>(0u8,Vec::new()),
        Const::Bool(b)=>{
            if context {
                let mut block=keys.boolean_pad(proto,kid);
                block[0]=(block[0]&!1)|u8::from(*b);
                (1,block.to_vec())
            } else {
                (1,vec![u8::from(*b)])
            }
        }
        Const::Num(n)|Const::EncNum(n)=>{
            if context {
                if matches!(c, Const::Num(_)) {
                    let h = (kid.wrapping_mul(0x9e37_79b9) ^ nonce ^ (seed as u32) ^ proto.wrapping_mul(0x85eb_ca6b)) % 7;
                    match h {
                        0 => (31, encode_rotated_number(*n, &eff_key).to_vec()),
                        1 => (32, encode_byteswap_number(*n, &eff_key, nonce).to_vec()),
                        2 => (33, encode_arx_number(*n, &eff_key, nonce).to_vec()),
                        3 => (34, encode_lane_number(*n, &eff_key, nonce).to_vec()),
                        4 => (35, encode_bitfield_number(*n, &eff_key, nonce).to_vec()),
                        5 => {
                            if let Some(masked) = crate::numeric::guest_number_mask(*n, &eff_key, nonce) {
                                (3, masked.to_le_bytes().to_vec())
                            } else {
                                (2, n.to_le_bytes().to_vec())
                            }
                        }
                        _ => (2, n.to_le_bytes().to_vec()),
                    }
                } else if let Some(masked) = crate::numeric::guest_number_mask(*n, &eff_key, nonce) {
                    (3, masked.to_le_bytes().to_vec())
                } else {
                    (2, n.to_le_bytes().to_vec())
                }
            } else {
                (2, n.to_le_bytes().to_vec())
            }
        }
        Const::Str(s)|Const::EncStr(s)=>{
            if context {
                let route = select_string_route(s, seed, proto, kid);
                let encoded = encode_string_route(s, route, &eff_key, nonce);
                (7 + route, encoded)
            } else if bootstrap {
                // VM1 uses 6 distinct per-string routes (0, 2, 5, 6, 9, 10 — all 1x, work for any len >= 1, 0 for empty).
                // Tags 5..=10 (ordinary Str) and 11..=16 (LF_ENCSTR) keep tag 4 reserved as the unused-slot sentinel.
                let v1_route = if s.is_empty() {
                    0u8
                } else {
                    const V1_ROUTES: &[u8] = &[0, 2, 5, 6, 9, 10];
                    let idx = ((kid.wrapping_mul(0x9e37_79b9) ^ nonce) as usize) % V1_ROUTES.len();
                    V1_ROUTES[idx]
                };
                let encoded = encode_string_route(s, v1_route, &eff_key, nonce);
                let r_idx = match v1_route { 0 => 0, 2 => 1, 5 => 2, 6 => 3, 9 => 4, _ => 5 };
                (5 + r_idx, encoded)
            } else {
                (3, s.clone())
            }
        }
    };
    if context && !plain.is_empty() {
        let (csbox, _) = keys.const_sbox();
        for b in &mut plain {
            *b = csbox[*b as usize];
        }
    } else if bootstrap && tag >= 2 && !plain.is_empty() {
        let (v1sbox, _) = keys.vm1_sbox(0x5631_4353);
        for b in &mut plain {
            *b = v1sbox[*b as usize];
        }
    }
    if (context || bootstrap) && matches!(c,Const::EncNum(_)|Const::EncStr(_)) {
        if matches!(c, Const::EncStr(_)) && !plain.is_empty() {
            // Hardcore FIPS-197 10-round AES-128-CTR layer underneath XTEA-CTR for LF_ENCSTR!
            let (ak0, ak1) = emit::xtea_encrypt_block(0x4145_5331, nonce, &eff_key);
            let (ak2, ak3) = emit::xtea_encrypt_block(0x4145_5332, nonce, &eff_key);
            let mut aes_key = [0u8; 16];
            aes_key[0..4].copy_from_slice(&ak0.to_le_bytes());
            aes_key[4..8].copy_from_slice(&ak1.to_le_bytes());
            aes_key[8..12].copy_from_slice(&ak2.to_le_bytes());
            aes_key[12..16].copy_from_slice(&ak3.to_le_bytes());
            plain = crate::crypto::aes128_ctr(&plain, &aes_key, nonce ^ 0x4145_534e);
        }
        let (a,b)=emit::xtea_encrypt_block(0x4d414331,nonce,&eff_key);
        let (e,f)=emit::xtea_encrypt_block(0x4d414332,nonce,&eff_key);
        plain=emit::xtea_ctr(&plain,&[a,b,e,f],nonce^0x4d41434e);
        tag=match (context, c, tag) {
            (true, Const::EncNum(_), 3) => 6,
            (true, Const::EncNum(_), _) => 5,
            (true, Const::EncStr(_), t) => t + 12,
            (false, Const::EncNum(_), _) => 17,
            (false, Const::EncStr(_), t) => t + 6,
            _ => unreachable!(),
        };
    }
    let is_numeric_speck = !bootstrap && (
        (context && matches!(tag, 1 | 2 | 3 | 5 | 6 | 31..=35))
        || (!context && matches!(tag, 2 | 5))
    );
    let ct=if is_numeric_speck {
        crate::numeric::encrypt(&plain,&eff_key,nonce)
    } else if tag>=2 {
        emit::xtea_ctr(&plain,&eff_key,nonce)
    } else {
        plain
    };
    out.push(tag);out.extend(nonce.to_le_bytes());out.extend((ct.len() as u32).to_le_bytes());
    if context {out.extend(crate::codec::encrypt_capsule(&cipher,&keys.proto_capsule_key(proto),kid^0xc5000000));} else if bootstrap || tag<2 {out.extend([0;16]);} else {
        let gate=std::array::from_fn(|i|u32::from_le_bytes(keys.gate_key[i*4..i*4+4].try_into().unwrap()));
        out.extend(emit::xtea_ctr(&cipher,&gate,nonce));
    }
    out.extend(ct);
}

#[cfg(test)]
mod macro_layer_tests {
    #[test]
    fn explicit_macros_add_a_full_domain_separated_cipher_layer() {
        let keys=crate::crypto::BuildKeys::deterministic_test(42);
        for bootstrap in [false,true] {
            let context=!bootstrap;
            let str_bytes = vec![0,255,128,65,66];
            let str_route = super::select_string_route(&str_bytes, 42, 3, 7);
            let cases: Vec<(crate::ir::Const, crate::ir::Const, u8)> = if context {
                vec![
                    (crate::ir::Const::Num(-42.5), crate::ir::Const::EncNum(-42.5), 5),
                    (crate::ir::Const::Num(42.0), crate::ir::Const::EncNum(42.0), 6),
                    (crate::ir::Const::Str(str_bytes.clone()), crate::ir::Const::EncStr(str_bytes), 19 + str_route),
                ]
            } else {
                let v1_routes: &[u8] = &[0, 2, 5, 6, 9, 10];
                let r_idx = (((7u32.wrapping_mul(0x9e37_79b9) ^ 19) as usize) % v1_routes.len()) as u8;
                vec![
                    (crate::ir::Const::Num(-42.5), crate::ir::Const::EncNum(-42.5), 17),
                    (crate::ir::Const::Str(str_bytes.clone()), crate::ir::Const::EncStr(str_bytes), 11 + r_idx),
                ]
            };
            for (plain,protected,tag) in cases {
                let mut normal=vec![];let mut strong=vec![];
                super::write_record(&mut normal,&plain,&keys,3,7,19,bootstrap,context,42);
                super::write_record(&mut strong,&protected,&keys,3,7,19,bootstrap,context,42);
                assert_eq!(strong[0],tag);assert_eq!(normal.len(),strong.len());assert_ne!(&normal[25..],&strong[25..]);
                let cipher=if bootstrap{keys.vm1_prototype_key(3)}else if matches!(plain,crate::ir::Const::Num(_)){keys.numeric_key(3,7)}else{keys.constant_key(3,7)};
                let raw_k=crate::crypto::BuildKeys::bytes_to_words(&cipher);
                let k = if bootstrap {
                    let (e0,e1)=crate::emit::xtea_encrypt_block(19^0x5631_4b31,7,&raw_k);
                    let (e2,e3)=crate::emit::xtea_encrypt_block(19^0x5631_4b32,7,&raw_k);
                    [e0,e1,e2,e3]
                } else {let data=keys.proto_data_key(3);std::array::from_fn(|i|raw_k[i]^data[i])};
                let (a,b)=crate::emit::xtea_encrypt_block(0x4d414331,19,&k);
                let (c,d)=crate::emit::xtea_encrypt_block(0x4d414332,19,&k);
                let mut unwrapped = crate::emit::xtea_ctr(&strong[25..],&[a,b,c,d],19^0x4d41434e);
                if matches!(plain, crate::ir::Const::Str(_)) {
                    // EncStr also has a full FIPS-197 AES-128-CTR layer underneath!
                    let (ak0, ak1) = crate::emit::xtea_encrypt_block(0x4145_5331, 19, &k);
                    let (ak2, ak3) = crate::emit::xtea_encrypt_block(0x4145_5332, 19, &k);
                    let mut aes_key = [0u8; 16];
                    aes_key[0..4].copy_from_slice(&ak0.to_le_bytes());
                    aes_key[4..8].copy_from_slice(&ak1.to_le_bytes());
                    aes_key[8..12].copy_from_slice(&ak2.to_le_bytes());
                    aes_key[12..16].copy_from_slice(&ak3.to_le_bytes());
                    assert_ne!(unwrapped, normal[25..], "AES-128 layer must differ from XTEA-only");
                    unwrapped = crate::crypto::aes128_ctr(&unwrapped, &aes_key, 19 ^ 0x4145_534e);
                }
                if !context || !matches!(plain, crate::ir::Const::Num(_)) || normal[0] < 31 {
                    assert_eq!(unwrapped, normal[25..]);
                }
            }
        }
    }

    #[test]
    fn all_twelve_string_routes_are_selected_and_invertible() {
        let key = [0x1a2b_3c4d, 0x5e6f_7081, 0x92a3_b4c5, 0xd6e7_f809];
        let nonce = 0x1357_9bdf;
        let samples: Vec<Vec<u8>> = vec![
            vec![],
            vec![0],
            vec![255],
            vec![0, 255],
            b"abc".to_vec(),
            b"abcd".to_vec(),
            b"hello\0world!".to_vec(),
            "Unicode \u{1f642} \u{4e2d} \u{00e9}".as_bytes().to_vec(),
            (0..=255u8).collect(),
            (0..4097).map(|i| ((i * 73 + 19) & 255) as u8).collect(),
        ];
        for sample in &samples {
            for route in 0..=11u8 {
                if matches!(route, 3 | 11) && sample.len() < 2 { continue; }
                let enc = super::encode_string_route(sample, route, &key, nonce);
                if route != 4 {
                    assert_eq!(enc.len(), sample.len(), "route {route} must not expand length");
                } else {
                    assert_eq!(enc.len(), sample.len() * 2);
                }
                let dec: Vec<u8> = match route {
                    0 => {
                        let mask = (((key[0] & 15) << 4) | ((key[0] >> 8) & 15)) as u8;
                        enc.iter().map(|&b| b ^ mask).collect()
                    }
                    1 => {
                        let wmask = key[0] ^ nonce;
                        let wrot = (key[2] & 255) % 31 + 1;
                        let tmask = (wmask & 255) as u8;
                        let full = enc.len() - (enc.len() % 4);
                        let mut out = Vec::with_capacity(enc.len());
                        for ch in enc[..full].chunks_exact(4) {
                            let w = u32::from_le_bytes(ch.try_into().unwrap());
                            out.extend_from_slice(&(w.rotate_right(wrot) ^ wmask).to_le_bytes());
                        }
                        for (j, &b) in enc[full..].iter().enumerate() {
                            out.push(b ^ tmask.wrapping_add((j as u8).wrapping_mul(17)));
                        }
                        out
                    }
                    2 => {
                        let rot = (key[1] & 255) % 7 + 1;
                        let step = (((key[1] >> 8) & 255) | 1) as u8;
                        let bias = ((key[1] >> 16) & 255) as u8;
                        enc.iter().enumerate().map(|(i, &x)| {
                            x.rotate_right(rot).wrapping_sub(bias.wrapping_add((i as u8).wrapping_mul(step)))
                        }).collect()
                    }
                    3 => {
                        let m0 = (key[2] & 255) as u8;
                        let m1 = ((key[2] >> 8) & 255) as u8;
                        let len = enc.len();
                        let shift = ((key[2] >> 16) as usize) % len;
                        let half = len.div_ceil(2);
                        let odd = len - half;
                        let mut out = vec![0u8; len];
                        for j in 0..half { out[j * 2] = enc[(j + shift) % len] ^ m0; }
                        for j in 0..odd { out[(odd - 1 - j) * 2 + 1] = enc[(half + j + shift) % len] ^ m1; }
                        out
                    }
                    4 => {
                        let hmask = ((key[3] & 63) + 1) as u8;
                        let hex: Vec<u8> = enc.iter().map(|&b| b ^ hmask).collect();
                        hex.chunks_exact(2).map(|pair| {
                            let nib = |c: u8| if c <= b'9' { c - b'0' } else { c - b'a' + 10 };
                            (nib(pair[0]) << 4) | nib(pair[1])
                        }).collect()
                    }
                    5 => {
                        let iv = ((key[0] ^ nonce) & 255) as u8;
                        let step = (((key[1] >> 4) & 255) | 1) as u8;
                        let mut prev = iv;
                        enc.iter().enumerate().map(|(i, &c)| {
                            let b = c ^ prev ^ iv.wrapping_add((i as u8).wrapping_mul(step));
                            prev = c;
                            b
                        }).collect()
                    }
                    6 => {
                        let m0 = ((key[2] >> 4) & 255) as u8;
                        let step = (((key[3] >> 8) & 255) | 1) as u8;
                        let bias = ((key[3] >> 16) & 255) as u8;
                        enc.iter().enumerate().map(|(i, &c)| {
                            let x = c.wrapping_sub(bias.wrapping_add((i as u8).wrapping_mul(step))) ^ m0;
                            (x >> 4) | ((x & 15) << 4)
                        }).collect()
                    }
                    7 => {
                        let l0 = (key[0] & 255) as u8;
                        let l1 = ((key[1] >> 8) & 255) as u8;
                        let l2 = ((key[2] >> 16) & 255) as u8;
                        let l3 = ((key[3] >> 24) & 255) as u8;
                        let full = enc.len() - (enc.len() % 4);
                        let mut out = Vec::with_capacity(enc.len());
                        for ch in enc[..full].chunks_exact(4) {
                            out.push(ch[3] ^ l3);
                            out.push(ch[2] ^ l2);
                            out.push(ch[1] ^ l1);
                            out.push(ch[0] ^ l0);
                        }
                        for (j, &b) in enc[full..].iter().enumerate() {
                            out.push(b ^ l0.wrapping_add((j as u8).wrapping_mul(29)));
                        }
                        out
                    }
                    8 => {
                        let o1 = ((key[0] & 255) | 1) as u8;
                        let k1 = ((key[0] >> 8) & 255) as u8;
                        let r1 = ((key[0] >> 16) % 7 + 1) as u32;
                        let o2 = ((key[1] & 255) | 1) as u8;
                        let k2 = ((key[1] >> 8) & 255) as u8;
                        let r2 = ((key[1] >> 16) % 7 + 1) as u32;
                        let mt = ((key[2] ^ nonce) & 255) as u8;
                        let mut out = Vec::with_capacity(enc.len());
                        for p in 0..(enc.len() / 2) {
                            let (l2, r2v) = (enc[p * 2], enc[p * 2 + 1]);
                            let r1v = l2;
                            let f2 = r1v.wrapping_mul(o2).wrapping_add(k2) ^ r1v.rotate_left(r2);
                            let l1 = r2v ^ f2;
                            let f1 = l1.wrapping_mul(o1).wrapping_add(k1) ^ l1.rotate_left(r1);
                            let l = r1v ^ f1;
                            out.push(l);
                            out.push(l1);
                        }
                        if enc.len() % 2 == 1 { out.push(enc[enc.len() - 1] ^ mt); }
                        out
                    }
                    9 => {
                        let mul = ((key[3] & 255) | 1) as u8;
                        let add = ((key[3] >> 8) & 255) as u8;
                        let ps = (((key[2] >> 4) & 255) | 1) as u8;
                        let pv = ((key[2] >> 12) & 255) as u8;
                        let mut mi = 1u8;
                        for _ in 0..4 { mi = mi.wrapping_mul(2u8.wrapping_sub(mul.wrapping_mul(mi))); }
                        enc.iter().enumerate().map(|(i, &c)| {
                            let x = c ^ pv.wrapping_add((i as u8).wrapping_mul(ps));
                            x.wrapping_sub(add).wrapping_mul(mi)
                        }).collect()
                    }
                    10 => {
                        let k0 = (key[0] & 255) as u8;
                        let k1 = (((key[1] >> 8) & 255) | 1) as u8;
                        let kw = key[2] ^ nonce;
                        enc.iter().enumerate().map(|(i, &c)| {
                            let ks = k0.wrapping_add((i as u8).wrapping_mul(k1))
                                ^ ((kw >> ((i % 4) * 8)) & 255) as u8;
                            let mut x = c ^ ks;
                            x ^= x >> 1; x ^= x >> 2; x ^= x >> 4;
                            x
                        }).collect()
                    }
                    11 => {
                        let len = enc.len();
                        let mut st = (key[0] ^ key[3] ^ nonce) | 1;
                        let mut p: Vec<usize> = (0..len).collect();
                        for i in (1..len).rev() {
                            st ^= st << 13; st ^= st >> 17; st ^= st << 5;
                            let j = (st as usize) % (i + 1);
                            p.swap(i, j);
                        }
                        let m0 = ((key[1] >> 16) & 255) as u8;
                        let m1 = ((key[2] >> 24) & 255) as u8;
                        (0..len).map(|i| {
                            let x = enc[p[i]];
                            if i % 2 == 0 { x.wrapping_sub(m0) } else { x ^ m1 }
                        }).collect()
                    }
                    _ => unreachable!(),
                };
                assert_eq!(&dec, sample, "route {route} failed for len {}", sample.len());
            }
        }
        let mut seen = std::collections::HashSet::new();
        for kid in 0..128u32 {
            seen.insert(super::select_string_route(b"short_str!", 9023744658744808297, 0, kid));
            let long_route = super::select_string_route(&vec![b'x'; 300], 9023744658744808297, 0, kid);
            assert_ne!(long_route, 4, "long strings must never use 2x hex route");
        }
        assert_eq!(seen.len(), 12, "all 12 routes should be reachable for 10-byte strings: {seen:?}");
    }
}
pub fn write_context(out:&mut Vec<u8>,c:&Const,keys:&BuildKeys,proto:u32,kid:u32,nonce:u32) {
    write_record(out,c,keys,proto,kid,nonce,false,true,0);
}
pub fn write_context_seeded(out:&mut Vec<u8>,c:&Const,keys:&BuildKeys,proto:u32,kid:u32,nonce:u32,seed:u64) {
    write_record_policy(out,c,keys,proto,kid,nonce,false,true,seed,true);
}

pub fn write_context_protected(out:&mut Vec<u8>,c:&Const,keys:&BuildKeys,proto:u32,kid:u32,nonce:u32,seed:u64) {
    write_record_policy(out,c,keys,proto,kid,nonce,false,true,seed,false);
}

/// Format 13 per-build randomized 10-instruction VM2 bytecode tape (no fixed opcodes!).
/// 8 operational phases + 2 integrity/mix steps, drawn uniformly from 1..=254.
pub fn vm2_tape_v7(seed: u64) -> [u8; 10] {
    let mut pool: Vec<u8> = (1..=254).collect();
    Rng::new(seed ^ 0xa83e_4f19_7c25_d0b6).shuffle(&mut pool);
    std::array::from_fn(|i| pool[i])
}

pub fn vm2_payload_v7(keys: &BuildKeys, seed: u64, alphabet: &[u8; 64]) -> String {
    let tape = vm2_tape_v7(seed);
    let k1 = BuildKeys::bytes_to_words(&keys.gate_key);
    let mut mac_rng = Rng::new(seed ^ 0x4f71_c92a_b308_e6d5);
    let iv0 = mac_rng.next() as u32;
    let iv1 = mac_rng.next() as u32;
    let mut plain = Vec::with_capacity(34);
    plain.extend_from_slice(&tape);
    plain.extend_from_slice(&keys.vm2_key);
    let tag = emit::xtea_cbc_mac(&plain, &k1, iv0, iv1);
    plain.extend_from_slice(&tag);
    let cipher = emit::xtea_ctr(&plain, &k1, keys.constant_nonce_mask ^ u32::MAX);
    emit::encode_b64(&cipher, alphabet)
}

pub fn vm2_payload_numeric(keys:&BuildKeys,seed:u64,alphabet:&[u8;64])->String {
    let k=keys.vm3_cipher_key();
    let mut r=Rng::new(seed^0x4f71_c92a_b308_e6d5);
    let (iv0,iv1)=(r.next() as u32,r.next() as u32);
    let mut plain=vm2_tape_v7(seed).to_vec();
    plain.extend_from_slice(&emit::xtea_cbc_mac(&plain,&k,iv0,iv1));
    emit::encode_b64(&emit::xtea_ctr(&plain,&k,keys.constant_nonce_mask^u32::MAX),alphabet)
}

pub fn unlock_vm2_numeric(source:&str,keys:&BuildKeys,seed:u64,silent_reject:bool)->String {
    let mut r=Rng::new(seed^0x4f71_c92a_b308_e6d5);
    let (iv0,iv1)=(r.next() as u32,r.next() as u32);
    let nonce=keys.constant_nonce_mask^u32::MAX;
    if silent_reject {
        let mut out=format!("local Vm2Ct=b64dec({source});if not Vm2Ct or #Vm2Ct~=18 then return function(...) end end\nlocal Vm2Raw=dxd(Vm2Ct,{nonce},Root0,Root1,Root2,Root3);local VM2Tape=ssub(Vm2Raw,1,10)\nlocal Vm2M0,Vm2M1=xmac(VM2Tape,Root0,Root1,Root2,Root3,{iv0},{iv1});local Vm2T0,Vm2T1=Bsun(Fmt2,Vm2Raw,11)\nif Vm2M0~=Vm2T0 or Vm2M1~=Vm2T1 then return function(...) end end\nVm2Ct,Vm2Raw=nil,nil\n");
        for (i,opcode) in vm2_tape_v7(seed).iter().enumerate() {let _=writeln!(out,"if sbyte(VM2Tape,{})~={opcode} then return function(...) end end",i+1);}
        out
    } else {
        // Keep running on a corrupted VM1 decrypt key: MAC/tape mismatch corrupts
        // VM2Tape rather than printing an obvious flag or returning a silent no-op.
        let mut out=format!("local Vm2Ct=b64dec({source});local Vm2Raw=dxd(Vm2Ct,{nonce},Root0,Root1,Root2,Root3);local VM2Tape=ssub(Vm2Raw,1,10)\nlocal Vm2M0,Vm2M1=xmac(VM2Tape,Root0,Root1,Root2,Root3,{iv0},{iv1});local Vm2T0,Vm2T1=Bsun(Fmt2,Vm2Raw,11)\nif Vm2M0~=Vm2T0 or Vm2M1~=Vm2T1 then VM2Tape=nil end\nVm2Ct,Vm2Raw=nil,nil\n");
        for (i,opcode) in vm2_tape_v7(seed).iter().enumerate() {let _=writeln!(out,"if not VM2Tape or sbyte(VM2Tape,{})~={opcode} then VM2Tape=nil end",i+1);}
        out
    }
}

/// Unlock VM2 using K1 (returned by VM1), verify 64-bit XTEA-CBC-MAC integrity tag,
/// run VM2's bootstrap step to release K2, and combine (K1, K2) into:
///   - K3 (k3a, k3b, k3c, k3d) to decrypt VM3's outer payload
///   - K12 (16-byte string) bound into every per-prototype constant capsule key
pub fn unlock_vm2_v7(source: &str, keys: &BuildKeys, seed: u64, failure: &str) -> String {
    let tape = vm2_tape_v7(seed);
    let mut mac_rng = Rng::new(seed ^ 0x4f71_c92a_b308_e6d5);
    let iv0 = mac_rng.next() as u32;
    let iv1 = mac_rng.next() as u32;
    let nonce = keys.constant_nonce_mask ^ u32::MAX;
    let mut out = format!(
        "local Vm2Ct=b64dec({source});if not Vm2Ct or #Vm2Ct~=32 then {failure} end\n\
         local k1a,k1b,k1c,k1d=sunpack(Fmt4,RootKey)\n\
         local Vm2Raw=dxd(Vm2Ct,{nonce},k1a,k1b,k1c,k1d)\n\
         if not Vm2Raw or #Vm2Raw~=32 then {failure} end\n\
         local Vm2Head=ssub(Vm2Raw,1,24)\n\
         local Vm2M0,Vm2M1=xmac(Vm2Head,k1a,k1b,k1c,k1d,{iv0},{iv1})\n\
         local Vm2T0,Vm2T1=sunpack(Fmt2,Vm2Raw,25)\n\
         if Vm2M0~=Vm2T0 or Vm2M1~=Vm2T1 then {failure} end\n\
         local VM2Tape=ssub(Vm2Head,1,8)\n"
    );
    // Verify decrypted VM2 tape opcodes match this build's VM2 ISA before executing.
    for (i, opcode) in tape.iter().enumerate() {
        let _ = writeln!(out, "if sbyte(VM2Tape,{})~={opcode} then {failure} end", i + 1);
    }
    out.push_str(
        "local Vm2K2=ssub(Vm2Head,9,24)\n\
         local k3a,k3b,k3c,k3d=xcomb(RootKey,Vm2K2)\n\
         local km0,km1,km2,km3=xcomb(Vm2K2,RootKey)\n\
         local VmSmcKey=Bxor(km0,km1,km2,km3)\n\
         local VmK12=spack(Fmt4,km0,km1,km2,km3)\n\
         k1a,k1b,k1c,k1d,km0,km1,km2,km3,Vm2Ct,Vm2Raw,Vm2Head,Vm2K2=nil,nil,nil,nil,nil,nil,nil,nil,nil,nil,nil,nil\n\
         RootKey=nil\n",
    );
    out
}

/// VM2 validates its permit and four numeric key words before each read.
/// Repeated scalar reads use a bounded, prototype-private decoded-value cache.
/// Entries bind ciphertext, all capsule/wrapping words, nonce, PC and type.
/// Decoded string values are never retained here. Short ordinary strings may
/// reuse masked numeric CTR words bound to the exact capsule/ciphertext context;
/// protected strings still recompute the full cipher on every read.
pub fn context_vm2_v7(roblox: bool, seed: u64) -> String {
    context_vm2_mode(roblox,seed,true)
}

/// Build the 6 interleaved VM2 streaming string states (`init` fragment + `fetch`, `piece`,
/// `app0`, `app1`, `app2`, `done` state bodies) so VM2 NEVER allocates a full plaintext buffer
/// and appends ONE hex-encoded character piece at a time across 3 scattered, predicate-guarded
/// states inside VM2's main `Cstate` range-dispatch loop with periodic `V2Pool` bucket hopping.
fn streaming_vm2_string_states(
    seed: u64,
    macro_layer: bool,
    ids: [i64; 6],
) -> (String, Vec<(i64, String)>) {
    let [s_fetch, s_piece, s_app0, s_app1, s_app2, s_done] = ids;
    let mut s_rng = Rng::new(seed ^ 0x71bc_9e24_33a0_f18d);
    let pool_salt = (s_rng.next() % 50000 + 1000) as u32;
    let init_sk_salt = (s_rng.next() as u32) | 1;
    let mid_salt = (s_rng.next() as u32) | 1;
    let rel_salt = (s_rng.next() as u32) | 1;
    let gate_salt = (s_rng.next() as u32) | 1;
    let hop_salt = (s_rng.next() as u32) | 1;
    let g1_salt = (s_rng.next() as u32) | 1;

    let route_expr = if macro_layer {
        "Ctag>=19 and Ctag-19 or Ctag-7"
    } else {
        "Ctag-7"
    };
    let dec_macro = if macro_layer {
        "if Ctag>=19 then local El,Er=xbd(Bxor(Cnonce,1296122702),B8,Ce0,Ce1,Ce2,Ce3);Cx0,Cx1=Bxor(Cx0,El),Bxor(Cx1,Er) end;"
    } else {
        ""
    };
    let aes_init = if macro_layer {
        "if Ctag>=19 then local Ak0,Ak1=xbd(1095062321,Cnonce,Ck0,Ck1,Ck2,Ck3);local Ak2,Ak3=xbd(1095062322,Cnonce,Ck0,Ck1,Ck2,Ck3);CaRk=V3AesCtr(nil,nil,Ak0,Ak1,Ak2,Ak3);Can=Bxor(Cnonce,1095062350);CaOut={} end;\n"
    } else {
        ""
    };
    let aes_byte = if macro_layer {
        "if CaRk then local B16=Bp//16;if B16~=CaBlk then V3AesCtr(Can,B16,nil,nil,nil,nil,CaRk,CaOut);CaBlk=B16 end;B=Bxor(B,CaOut[Bp%16+1]) end;"
    } else {
        ""
    };
    let aes_wipe = if macro_layer {
        "if CaRk then for J=1,176 do CaRk[J]=nil end;for J=1,16 do CaOut[J]=nil end;CaRk,CaOut=nil,nil end;\n"
    } else {
        ""
    };

    // Route parameter setup (scalar integers + integer permutation table Pp for route 11 only).
    let route_init_cases: Vec<(i64, String)> = vec![
        (0, "Rp[1]=Bband(Ck0,15)*16+Bband(Brsh(Ck0,8),15)".into()),
        (
            1,
            "local Wm=Bxor(Ck0,Cnonce);Rp[1]=Wm;Rp[2]=Bband(Ck2,255)%31+1;Rp[3]=Bband(Wm,255);Rp[4]=Clen-Clen%4".into(),
        ),
        (
            2,
            "Rp[1]=Bband(Ck1,255)%7+1;local Rs=Bband(Brsh(Ck1,8),255);if Rs%2==0 then Rs=Rs+1 end;Rp[2]=Rs;Rp[3]=Bband(Brsh(Ck1,16),255)".into(),
        ),
        (
            3,
            "if Clen<2 then return end;Rp[1]=Bband(Ck2,255);Rp[2]=Bband(Brsh(Ck2,8),255);Rp[3]=Brsh(Ck2,16)%Clen;local Half=(Clen+1)//2;Rp[4]=Half;Rp[5]=Clen-Half".into(),
        ),
        (
            4,
            "if Clen%2~=0 then return end;Rp[1]=Bband(Ck3,63)+1;IsRawHex=true".into(),
        ),
        (
            5,
            "local Iv=Bband(Bxor(Ck0,Cnonce),255);local Rs=Bband(Brsh(Ck1,4),255);if Rs%2==0 then Rs=Rs+1 end;Rp[1]=Iv;Rp[2]=Rs;Rp[3]=Iv".into(),
        ),
        (
            6,
            "Rp[1]=Bband(Brsh(Ck2,4),255);local Rs=Bband(Brsh(Ck3,8),255);if Rs%2==0 then Rs=Rs+1 end;Rp[2]=Rs;Rp[3]=Bband(Brsh(Ck3,16),255)".into(),
        ),
        (
            7,
            "Rp[1]=Bband(Ck0,255);Rp[2]=Bband(Brsh(Ck1,8),255);Rp[3]=Bband(Brsh(Ck2,16),255);Rp[4]=Bband(Brsh(Ck3,24),255);Rp[5]=Clen-Clen%4".into(),
        ),
        (
            8,
            "local O1=Bband(Ck0,255);if O1%2==0 then O1=O1+1 end;local O2=Bband(Ck1,255);if O2%2==0 then O2=O2+1 end;Rp[1]=O1;Rp[2]=Bband(Brsh(Ck0,8),255);Rp[3]=Brsh(Ck0,16)%7+1;Rp[4]=O2;Rp[5]=Bband(Brsh(Ck1,8),255);Rp[6]=Brsh(Ck1,16)%7+1;Rp[7]=Bband(Bxor(Ck2,Cnonce),255)".into(),
        ),
        (
            9,
            "local Mul=Bband(Ck3,255);if Mul%2==0 then Mul=Mul+1 end;local Ps=Bband(Brsh(Ck2,4),255);if Ps%2==0 then Ps=Ps+1 end;local Mi=1;for _=1,4 do Mi=(Mi*(2-Mul*Mi))%256 end;Rp[1]=Mi;Rp[2]=Bband(Brsh(Ck3,8),255);Rp[3]=Ps;Rp[4]=Bband(Brsh(Ck2,12),255)".into(),
        ),
        (
            10,
            "Rp[1]=Bband(Ck0,255);local K1=Bband(Brsh(Ck1,8),255);if K1%2==0 then K1=K1+1 end;Rp[2]=K1;Rp[3]=Bxor(Ck2,Cnonce)".into(),
        ),
        (
            11,
            "if Clen<2 then return end;local St=Bxor(Ck0,Ck3,Cnonce);if St%2==0 then St=St+1 end;if St<1 then St=1 end;Pp={};for I=0,Clen-1 do Pp[I]=I end;for I=Clen-1,1,-1 do St=Bxor(St,Blsh(St,13));St=Bxor(St,Brsh(St,17));St=Bxor(St,Blsh(St,5));local J=St%(I+1);Pp[I],Pp[J]=Pp[J],Pp[I] end;Rp[1]=Bband(Brsh(Ck1,16),255);Rp[2]=Bband(Brsh(Ck2,24),255)".into(),
        ),
    ];
    let mut route_init_dispatch = String::new();
    crate::core2::build_range_dispatch(
        &mut route_init_dispatch,
        "Croute",
        &route_init_cases,
        "return",
        2,
        &mut Rng::new(seed ^ 0x4e7a_19d2_8b63_f051),
    );

    // Choose the byte transform once per string, instead of traversing a
    // twelve-way route tree for every byte. All streaming states still run;
    // the adapter returns only one byte and retains no decoded string.
    let route_step_cases: Vec<(i64, String)> = vec![
        (0, "Pb=Bxor(DecB(Ci),Rp[1])".into()),
        (
            1,
            "if Ci<Rp[4] then if Ci%4==0 then local W=DecB(Ci)+DecB(Ci+1)*256+DecB(Ci+2)*65536+DecB(Ci+3)*16777216;W=Bxor(Bror(W,Rp[2]),Rp[1]);Cw[0],Cw[1],Cw[2],Cw[3]=Bband(W,255),Bband(Brsh(W,8),255),Bband(Brsh(W,16),255),Bband(Brsh(W,24),255) end;Pb=Cw[Ci%4] else Pb=Bxor(DecB(Ci),(Rp[3]+(Ci-Rp[4])*17)%256) end".into(),
        ),
        (
            2,
            "local X=DecB(Ci);local R8=Bband(Brsh(X,Rp[1])+Blsh(X,8-Rp[1]),255);Pb=(R8-Rp[3]-Ci*Rp[2])%256".into(),
        ),
        (
            3,
            "if Ci%2==0 then Pb=Bxor(DecB((Ci//2+Rp[3])%Clen),Rp[1]) else Pb=Bxor(DecB((Rp[4]+(Rp[5]-1-Ci//2)+Rp[3])%Clen),Rp[2]) end".into(),
        ),
        (4, "Pb=Bxor(DecB(Ci),Rp[1])".into()),
        (5, "local C=DecB(Ci);Pb=Bxor(C,Rp[3],(Rp[1]+Ci*Rp[2])%256);Rp[3]=C".into()),
        (
            6,
            "local X=Bxor((DecB(Ci)-Rp[3]-Ci*Rp[2])%256,Rp[1]);Pb=(X%16)*16+X//16".into(),
        ),
        (
            7,
            "if Ci<Rp[5] then local M4=Ci%4;local B=DecB(Ci-M4+(3-M4));Pb=Bxor(B,M4==0 and Rp[4] or M4==1 and Rp[3] or M4==2 and Rp[2] or Rp[1]) else Pb=Bxor(DecB(Ci),(Rp[1]+(Ci-Rp[5])*29)%256) end".into(),
        ),
        (
            8,
            "if Ci%2==0 then if Ci+1<Clen then local L2,R2v=DecB(Ci),DecB(Ci+1);local F2=Bxor((L2*Rp[4]+Rp[5])%256,Bband(Blsh(L2,Rp[6])+Brsh(L2,8-Rp[6]),255));local L1=Bxor(R2v,F2);local F1=Bxor((L1*Rp[1]+Rp[2])%256,Bband(Blsh(L1,Rp[3])+Brsh(L1,8-Rp[3]),255));Pb=Bxor(L2,F1);Cw[1]=L1 else Pb=Bxor(DecB(Ci),Rp[7]) end else Pb=Cw[1];Cw[1]=nil end".into(),
        ),
        (
            9,
            "local X=Bxor(DecB(Ci),(Rp[4]+Ci*Rp[3])%256);Pb=((X-Rp[2])*Rp[1])%256".into(),
        ),
        (
            10,
            "local X=Bxor(DecB(Ci),Bxor((Rp[1]+Ci*Rp[2])%256,Bband(Brsh(Rp[3],(Ci%4)*8),255)));X=Bxor(X,Brsh(X,1));X=Bxor(X,Brsh(X,2));X=Bxor(X,Brsh(X,4));Pb=X".into(),
        ),
        (
            11,
            "local X=DecB(Pp[Ci]);Pb=Ci%2==0 and (X-Rp[1])%256 or Bxor(X,Rp[2])".into(),
        ),
    ];
    let mut route_step_dispatch = String::new();
    let route_adapters=route_step_cases.into_iter().map(|(id,body)|
        (id,format!("RouteB=function(Ci) local Pb;{body};return Pb end"))
    ).collect::<Vec<_>>();
    crate::core2::build_range_dispatch(
        &mut route_step_dispatch,
        "Croute",
        &route_adapters,
        "return",
        2,
        &mut Rng::new(seed ^ 0xa3d1_50f8_27ce_649b),
    );

    let blk_init = if macro_layer {
        "CxBlk,CaBlk=-1,-1"
    } else {
        "CxBlk=-1"
    };
    // Negative slots cannot collide with the live u32 assembly key. Only
    // public record metadata feeds these two overwritten, bounded decoys.
    let str_init = format!(
        "Clen=Cd1\n\
if Bty(Cd0)~=TyNu or Bty(Clen)~=TyNu or Cd0<0 or Cd0%1~=0 or Clen<0 or Clen%1~=0 or Clen>33554432 or Cd0>Bln(Cdata)-Clen then return end\n\
if Clen==0 then Cvalue=\"\" else\n\
 if not V2Pool then V2Pool={{{{}},{{}},{{}},{{}}}};V2Rp,V2Cw,V2Rel={{}},{{}},{{}} end\n\
 IsRawHex=false;Croute={route_expr};Rp=V2Rp;Cw=V2Cw;Crel=V2Rel\n\
{route_init_dispatch}\
{route_step_dispatch}\
 {aes_init}\
 {blk_init}\n\
 Cstream,CstreamNew=nil,false\n\
 if Ctag>=7 and Ctag<=18 and CodeMeta[25]~=1 and Clen<=128 and CodeMeta[30] then\n\
  local Budget=CodeMeta[30];local Cache=CodeMeta[29];if not Cache then Cache={{}};CodeMeta[29]=Cache end\n\
  local Slot=Cpc%64+1;local Entry=Cache[Slot]\n\
  if Entry and isfrz(Entry) and Entry[1]==Cpc and Entry[2]==Cnonce and Entry[3]==Ctag and Entry[4]==Ccap and Entry[5]==Cwk and Entry[6]==Cdata and Entry[7]==Cd0 and Entry[8]==Clen and Entry[9]==Root0 and Entry[10]==Root1 and Entry[11]==Root2 and Entry[12]==Root3 and isfrz(Entry[13]) then Cstream=Entry[13]\n\
  elseif Entry or Budget[1]>0 then if not Entry then Budget[1]=Budget[1]-1 end;Cstream,CstreamNew={{}},true end\n\
 end\n\
 DecB=function(Bp) local B8=Bp//8;if B8~=CxBlk then local J=B8*2+1;local Pad=Cstream and Cstream[J];if Pad then Cx0,Cx1=Bxor(Pad,Root0,Cpc),Bxor(Cstream[J+1],Root2,Cnonce) else Cx0,Cx1=xbd(Cnonce,B8,Ck0,Ck1,Ck2,Ck3);{dec_macro}if CstreamNew then Cstream[J],Cstream[J+1]=Bxor(Cx0,Root0,Cpc),Bxor(Cx1,Root2,Cnonce) end end;CxBlk=B8 end;local M8=Bp%8;local Xk=Bband(Brsh(M8<4 and Cx0 or Cx1,(M8%4)*8),255);local B=Bxor(Bru8(Cdata,Cd0+Bp),Xk);{aes_byte}return InvCSBox[B] end\n\
 Vb=(Cnonce+Cpc)%4+1;Vk=Bxor(Cnonce,Cpc,{pool_salt});V2Pool[Vb][Vk]=\"\"\n\
 V2Pool[1][-1]=__LF_INTERNAL_STRING_JOIN(HexChr[Bband(Cnonce,255)],HexChr[Bband(Cpc,255)]);V2Pool[3][-2]=__LF_INTERNAL_STRING_JOIN(HexChr[Bband(Ctag,255)],HexChr[Bband(Clen,255)])\n\
 Ci=0;CstepKey=Bxor(Cnonce,Cpc,{init_sk_salt});CstrMode=true;Cnext=Bxor({s_fetch},CstepKey)\n\
end"
    );

    let fetch_body = format!(
        "if Ci>=Clen then Cnext=Bxor({s_done},CstepKey) else\n\
Ccount=1;local Pb=RouteB(Ci);if Ctag<=18 and CodeMeta[25]~=1 and Ci+3<Clen then local B1=RouteB(Ci+1);local B2=RouteB(Ci+2);local B3=RouteB(Ci+3);Pb=Pb+B1*256+B2*65536+B3*16777216;Ccount=4 end\n\
Cmid=Bxor(Pb,CstepKey,{mid_salt});Cnext=Bxor({s_piece},CstepKey) end"
    );

    let piece_body = format!(
        "local Pb=Bxor(Cmid,CstepKey,{mid_salt});Cmid=nil\n\
local Rk=Bxor(Ci,CstepKey,{rel_salt});local Q;if Ccount==4 then local B0,B1,B2,B3=Bband(Pb,255),Bband(Brsh(Pb,8),255),Bband(Brsh(Pb,16),255),Brsh(Pb,24);if IsRawHex then Q=schar(B0,B1,B2,B3) else Q=__LF_INTERNAL_STRING_JOIN(HexChr[B0],HexChr[B1],HexChr[B2],HexChr[B3]) end else Q=IsRawHex and schar(Pb) or HexChr[Pb] end;Crel[Rk]=Q\n\
Cgate=Bxor(Ci,CstepKey,{gate_salt})\n\
local W=(Ci+Cnonce)%3;Cnext=Bxor(W==0 and {s_app0} or W==1 and {s_app1} or {s_app2},CstepKey)"
    );

    let make_append = |guard_pred: &str| -> String {
        format!(
            "local Rk=Bxor(Ci,CstepKey,{rel_salt});local Q=Crel[Rk];Crel[Rk]=nil\n\
if Cgate==Bxor(Ci,CstepKey,{gate_salt}) and {guard_pred} then local Vp=V2Pool[Vb];Vp[Vk]=__LF_INTERNAL_STRING_JOIN(Vp[Vk],Q) end\n\
Cgate=nil\n\
if Ci%7==6 then local Op=V2Pool[Vb];local Tmp=Op[Vk];Op[Vk]=nil;Vb=Vb%4+1;Vk=Bxor(Vk,Ci+1,{hop_salt});V2Pool[Vb][Vk]=Tmp end\n\
Ci=Ci+Ccount;Ccount=nil;CstepKey=Bxor(Brol(CstepKey,5),Ci,Cnonce);Cnext=Bxor({s_fetch},CstepKey)"
        )
    };
    let app0_body = make_append("(Ci*(Ci+1))%2==0");
    let app1_body = make_append(&format!("(Bxor(CstepKey,{g1_salt})*2+1)%2~=0"));
    let app2_body = make_append("((Ci+1)*(Ci+2))%2<1");

    let done_body = format!(
        "Cvalue=V2Pool[Vb][Vk];V2Pool[Vb][Vk]=nil\n\
if CstreamNew then CodeMeta[29][Cpc%64+1]=frz({{Cpc,Cnonce,Ctag,Ccap,Cwk,Cdata,Cd0,Clen,Root0,Root1,Root2,Root3,frz(Cstream)}}) end;Cstream,CstreamNew=nil,nil\n\
{aes_wipe}\
for J=1,7 do Rp[J]=nil end;for J=0,3 do Cw[J]=nil end\n\
Pp,Rp,Cw,DecB,Crel,Cmid,Cgate,RouteB=nil,nil,nil,nil,nil,nil,nil,nil\n\
CstrMode=false"
    );

    (
        str_init,
        vec![
            (s_fetch, fetch_body),
            (s_piece, piece_body),
            (s_app0, app0_body),
            (s_app1, app1_body),
            (s_app2, app2_body),
            (s_done, done_body),
        ],
    )
}
pub fn context_vm2_mode(_roblox:bool,seed:u64,macro_layer:bool)->String {
    let tape = vm2_tape_v7(seed);
    let mut rng = Rng::new(seed ^ 0x62f1_8e4a_9c03_b57d);
    // Sparse 20-bit position-dependent VM2 opcode encoding so tape bytes never
    // match dispatch case constants directly.
    let vm2_smult = ((rng.next() % 1999) as u32) * 2 + 1001;
    let vm2_sstep = ((rng.next() % 997) as u32) * 2 + 313;
    let vm2_sbias = ((rng.next() % 200_000) as u32) + 19;
    let vm2_sxor = ((rng.next() % 900_000) as u32) + 4097;
    let tape_ids: Vec<i64> = tape
        .iter()
        .enumerate()
        .map(|(idx, &op)| {
            let lin = (u32::from(op) * vm2_smult + (idx as u32 + 1) * vm2_sstep + vm2_sbias) % 1_048_576;
            i64::from(lin ^ vm2_sxor)
        })
        .collect();
    let mut used_ids: std::collections::HashSet<i64> = tape_ids.iter().copied().collect();
    let mut extra_ids: Vec<i64> = Vec::with_capacity(15);
    while extra_ids.len() < 15 {
        let cand = i64::from((rng.next() as u32 % 1_048_500) + 32);
        if used_ids.insert(cand) {
            extra_ids.push(cand);
        }
    }
    let decoys = &extra_ids[0..9];
    let stream_ids: [i64; 6] = std::array::from_fn(|i| extra_ids[9 + i]);
    let (string_decrypt, stream_cases) = streaming_vm2_string_states(seed, macro_layer, stream_ids);
    let num_macro = if macro_layer {
        "if Ctag==5 or Ctag==6 then local El,Er=xbd(Bxor(Cnonce,1296122702),0,Ce0,Ce1,Ce2,Ce3);Cleft,Cright=Bxor(Cleft,El),Bxor(Cright,Er) end;"
    } else {
        ""
    };
    let num_unmask_cond = if macro_layer { "Tag==3 or Tag==6" } else { "Tag==3" };
    let num_helper = format!(
        "local function DecodeNum(Tag,D0,D1,L,R,K0,K1,K2,K3,Nc)\n\
  Bwu32(Fbuf,0,Bxor(D0,L));Bwu32(Fbuf,4,Bxor(D1,R))\n\
  for Ci=0,7 do Bwu8(Fbuf,Ci,InvCSBox[Bru8(Fbuf,Ci)]) end\n\
  if Tag>=31 then\n\
    if Tag==31 then\n\
      local Lo,Hi=Bru32(Fbuf,0),Bru32(Fbuf,4)\n\
      local R0=Bband(K0,31);if R0%2==0 then R0=R0+1 end\n\
      local R1=Bband(Brsh(K1,8),31);if R1%2==0 then R1=R1+1 end\n\
      local Dhi=Bxor(Bror(Hi,R1),K3,Lo);local Dlo=Bxor(Bror(Lo,R0),K2)\n\
      Bwu32(Fbuf,0,Dlo);Bwu32(Fbuf,4,Dhi)\n\
    elseif Tag==32 then\n\
      local W0,W1=Bru32(Fbuf,0),Bru32(Fbuf,4)\n\
      local Dlo=Bxor(Bbswap(W1),K1,W0);local Dhi=Bbswap(Bbnot(Bxor(W0,K0,Nc)))\n\
      Bwu32(Fbuf,0,Dlo);Bwu32(Fbuf,4,Dhi)\n\
    elseif Tag==33 then\n\
      local L2,R2=Bru32(Fbuf,0),Bru32(Fbuf,4)\n\
      local R1=Bband(Brsh(K0,3),31);if R1%2==0 then R1=R1+1 end\n\
      local R2s=Bband(Brsh(K1,5),31);if R2s%2==0 then R2s=R2s+1 end\n\
      local F2=Bxor((Brol(L2,R2s)+K3)%4294967296,Bxor(K1,Nc))\n\
      local Nl=Bxor(R2,F2)\n\
      local F1=Bxor((Brol(Nl,R1)+Bxor(K2,Nc))%4294967296,K0)\n\
      local Dlo=(L2-F1)%4294967296\n\
      Bwu32(Fbuf,0,Dlo);Bwu32(Fbuf,4,Nl)\n\
    elseif Tag==34 then\n\
      local M0,M1=Bxor(K0,Nc),Bxor(K1,K3)\n\
      local St=Bband(K2,255);if St%2==0 then St=St+1 end\n\
      local Bi=Bband(Brsh(K2,8),255)\n\
      local B0,B1,B2,B3,B4,B5,B6,B7=Bru8(Fbuf,0),Bru8(Fbuf,1),Bru8(Fbuf,2),Bru8(Fbuf,3),Bru8(Fbuf,4),Bru8(Fbuf,5),Bru8(Fbuf,6),Bru8(Fbuf,7)\n\
      local Raw={{B0,B1,B2,B3,B4,B5,B6,B7}}\n\
      for I=0,7 do\n\
        local Km=Bband(Brsh(I<4 and M0 or M1,(I%4)*8),255)\n\
        Bwu8(Fbuf,7-I,Bxor((Raw[I+1]-Bi-I*St)%256,Km))\n\
      end\n\
    elseif Tag==35 then\n\
      local LoSw=Bbswap(Bxor(Bru32(Fbuf,0),K0,K2))\n\
      local HiSw=Bbswap(Bxor(Bru32(Fbuf,4),K1,K3,Nc))\n\
      local Dlo=Brep(Bext(LoSw,0,16),Bext(HiSw,0,16),16,16)\n\
      local Dhi=Brep(Bext(LoSw,16,16),Bext(HiSw,16,16),16,16)\n\
      Bwu32(Fbuf,0,Dlo);Bwu32(Fbuf,4,Dhi)\n\
    end\n\
  end\n\
  local V=Brf64(Fbuf,0);Bwu32(Fbuf,0,0);Bwu32(Fbuf,4,0)\n\
  if {num_unmask_cond} then local Cm=Bband(Bxor(K0,Nc),65535)+1;if Bband(K1,1)==1 then V=V-Cm else V=V+Cm end end\n\
  return V\n\
end\n"
    );
    let num_decode = format!(
        "local Cleft,Cright=nbd(Cnonce,0,Ck0,Ck1,Ck2,Ck3);{num_macro}Cvalue=DecodeNum(Ctag,Cd0,Cd1,Cleft,Cright,Ck0,Ck1,Ck2,Ck3,Cnonce)"
    );
    let fast_num_ret = "if Ctag>=2 then local Cnum=DecodeNum(Ctag,Cd0,Cd1,Cleft,Cright,Fk0,Fk1,Fk2,Fk3,Cnonce);Chit[14]=function()return Cnum end;return Cnum,true end";
    let bool_decode = "local Cleft=nbd(Cnonce,0,Ck0,Ck1,Ck2,Ck3);Cvalue=Bband(InvCSBox[Bband(Bxor(Cd0,Cleft),255)],1)==1";
    let tag_guard = if macro_layer {
        "Bty(Ccap)~=TyTb or Ctag<1 or Ctag==4 or Ctag>36"
    } else {
        "Bty(Ccap)~=TyTb or Ctag<1 or (Ctag>3 and Ctag<7) or (Ctag>18 and (Ctag<31 or Ctag>36))"
    };
    let phase4 = if macro_layer {
        "if Ctag==5 or Ctag==6 or (Ctag>=19 and Ctag<=30) then Ce0,Ce1=xbd(1296122673,Cnonce,Ck0,Ck1,Ck2,Ck3);Ce2,Ce3=xbd(1296122674,Cnonce,Ck0,Ck1,Ck2,Ck3) elseif Ctag<1 or Ctag==4 or Ctag>36 then return end".to_string()
    } else {
        "if Ctag<1 or (Ctag>3 and Ctag<7) or (Ctag>18 and (Ctag<31 or Ctag>36)) then return end".to_string()
    };
    let num_branch = if macro_layer {
        "if (Ctag>=2 and Ctag<=6) or (Ctag>=31 and Ctag<=35) then "
    } else {
        "if Ctag==2 or Ctag==3 or (Ctag>=31 and Ctag<=35) then "
    };
    let clear_locals = if macro_layer {
        "Ck0,Ck1,Ck2,Ck3,Cc0,Cc1,Cc2,Cc3,Cwk,Cdata,Ccap,Ce0,Ce1,Ce2,Ce3=nil,nil,nil,nil,nil,nil,nil,nil,nil,nil,nil,nil,nil,nil,nil"
    } else {
        "Ck0,Ck1,Ck2,Ck3,Cc0,Cc1,Cc2,Cc3,Cwk,Cdata,Ccap=nil,nil,nil,nil,nil,nil,nil,nil,nil,nil,nil"
    };
    let decl_locals = if macro_layer {
        "local Cc0,Cc1,Cc2,Cc3,Ck0,Ck1,Ck2,Ck3,Cvalue,Ce0,Ce1,Ce2,Ce3\n  local CstrMode,Cnext,CstepKey,Clen,Croute,IsRawHex,Rp,Cw,CxBlk,Cx0,Cx1,CaBlk,CaRk,Can,CaOut,Pp,DecB,Vb,Vk,Ci,Cmid,Crel,Cgate=false"
    } else {
        "local Cc0,Cc1,Cc2,Cc3,Ck0,Ck1,Ck2,Ck3,Cvalue\n  local CstrMode,Cnext,CstepKey,Clen,Croute,IsRawHex,Rp,Cw,CxBlk,Cx0,Cx1,Pp,DecB,Vb,Vk,Ci,Cmid,Crel,Cgate=false"
    };
    let decl_locals=format!("{decl_locals}\n  local Cstream,CstreamNew,RouteB,Ccount");
    let phases: [String; 10] = [
        "if not CodeMeta[8] then local a0,a1,a2,a3=Bsun(Fmt4,CodeMeta[6]);local w0,w1,w2,w3=xcombw(a0,a1,a2,a3,Dk0,Dk1,Dk2,Dk3);CodeMeta[8]=frz({w0,w1,w2,w3});CodeMeta[6]=nil end;Cwk=CodeMeta[8]".into(),
        "if Bty(Cwk)~=TyTb then return end;Cc0,Cc1,Cc2,Cc3=Ccap[1],Ccap[2],Ccap[3],Ccap[4]".into(),
        "local Cu0,Cu1,Cu2,Cu3=nbd2(Cpc,Cwk[1],Cwk[2],Cwk[3],Cwk[4]);Ck0,Ck1,Ck2,Ck3=Bxor(Cc0,Cu0,DataKey0),Bxor(Cc1,Cu1,DataKey1),Bxor(Cc2,Cu2,DataKey2),Bxor(Cc3,Cu3,DataKey3)".into(),
        "if Bty(Ck0)~=TyNu or Bty(Ck3)~=TyNu then return end".into(),
        phase4,
        format!("if Ctag==36 then\nlocal N=Cd1\nif Bty(Cd0)~=TyNu or Bty(N)~=TyNu or Cd0<0 or Cd0%1~=0 or N<=500 or N%1~=0 or N>33554432 or Cd0>Bln(Cdata)-N then Guard[1]=true;return end\nlocal Out=bcreate(N);local Stop=N-N%4\nfor I=0,Stop-1,4 do local Lane=(I%16)//4;local K=if Lane==0 then Ck0 elseif Lane==1 then Ck1 elseif Lane==2 then Ck2 else Ck3;Bwu32(Out,I,Bxor(Bru32(Cdata,Cd0+I),K,Cnonce)) end\nfor I=Stop,N-1 do local Lane=(I%16)//4;local K=if Lane==0 then Ck0 elseif Lane==1 then Ck1 elseif Lane==2 then Ck2 else Ck3;writeu8(Out,I,Bxor(Bru8(Cdata,Cd0+I),Bband(Brsh(Bxor(K,Cnonce),(I%4)*8),255))) end\nCvalue=btostring(Out);bfill(Out,0,0)\nelse {num_branch}{num_decode} elseif Ctag==1 then {bool_decode} else {string_decrypt} end end"),
        "if (Ctag>=7 and Ctag<=30 or Ctag==36) and Bty(Cvalue)~=TySt then Guard[1]=true;return end".into(),
        clear_locals.into(),
        "Cpc=nil".into(),
        "if CodeMeta[25]==1 then V2Pool,V2Rp,V2Cw,V2Rel=nil,nil,nil,nil end;return Cvalue,true".into(),
    ];
    let mut cases: Vec<(i64, String)> = tape_ids
        .into_iter()
        .zip(phases)
        .collect();
    cases.extend(stream_cases);
    for (idx, &d) in decoys.iter().enumerate() {
        let decoy_body = match idx % 5 {
            0 => "Ck0=Bxor(Ck0 or 0,Cnonce);return".to_string(),
            1 => "local P={};local J=Bxor(Cnonce,Cpc);P[J]=schar(Bband(Cnonce,255));P[J]=P[J]..schar(Bband(Ctag,255));P[J]=nil;Cvalue=nil;Cpc=Cpc+1;return".to_string(),
            2 => "Cwk=nil;return".to_string(),
            3 => "Cc0=Bxor(Cc1 or 0,Ctag);Guard[1]=true;return".to_string(),
            _ => "local P={};local J=Bxor(Cpc,Ctag);P[J]=schar(Bband(Cpc,255));P[J]=P[J]..schar(Bband(Cnonce,255));P[J]=nil;Cvalue=nil;return".to_string(),
        };
        cases.push((d, decoy_body));
    }
    // Evict the cached-value closure and copied key words before passing the
    // mutable record to a native whole-table clear. Frozen/live cache entries
    // keep their existing unlinking rules; this is not secure memory erasure.
    let scalar_cache_cleanup="if Chit then Chit[14],Chit[10],Chit[11],Chit[12],Chit[13]=nil,nil,nil,nil,nil;tclear(Chit) end";
    let mut out = format!(
        "local DataKey0,DataKey1,DataKey2,DataKey3=VmDataKey[1],VmDataKey[2],VmDataKey[3],VmDataKey[4]\n\
local CpadCache=CodeMeta[12]\n\
local V2Pool,V2Rp,V2Cw,V2Rel\n\
local CacheRoot0,CacheRoot1,CacheRoot2,CacheRoot3=Root0,Root1,Root2,Root3\n\
{num_helper}\
local function VM2(Ctag,Cnonce,Cdata,Cd0,Cd1,Ccap,Cpc,Cticket,Dk0,Dk1,Dk2,Dk3)\n\
  if Cticket==nil or Cticket~=NextDecode then return end\n\
  NextDecode=nil\n\
  if Dk0~=Root0 or Dk1~=Root1 or Dk2~=Root2 or Dk3~=Root3 then Guard[1]=true;return end\n\
  if {tag_guard} then return end\n\
  local Cwk=CodeMeta[8]\n\
  if CodeMeta[25]~=1 and Cwk and (Ctag<4 or (Ctag>=31 and Ctag<=35)) then\n\
    local Cslot=Cpc%64+1\n\
    local Chit=CpadCache and CpadCache[Cslot]\n\
    if Chit and Chit[1]==Cpc and Chit[2]==Cnonce and Chit[3]==Ctag and Chit[4]==Ccap[1] and Chit[5]==Ccap[2] and Chit[6]==Ccap[3] and Chit[7]==Ccap[4] and Chit[8]==Cd0 and Chit[9]==Cd1 and Chit[10]==Cwk[1] and Chit[11]==Cwk[2] and Chit[12]==Cwk[3] and Chit[13]==Cwk[4] then\n\
      if Bty(Chit[14])~=TyFn then Guard[1]=true;return end;return Chit[14](),true\n\
    end\n\
    local Cu0,Cu1,Cu2,Cu3=nbd2(Cpc,Cwk[1],Cwk[2],Cwk[3],Cwk[4])\n\
    local Fk0,Fk1,Fk2,Fk3=Bxor(Ccap[1],Cu0,DataKey0),Bxor(Ccap[2],Cu1,DataKey1),Bxor(Ccap[3],Cu2,DataKey2),Bxor(Ccap[4],Cu3,DataKey3)\n\
    local Cleft,Cright=nbd(Cnonce,0,Fk0,Fk1,Fk2,Fk3)\n\
    if not CpadCache then CpadCache=CodeMeta[12];if not CpadCache then CpadCache={{}};CodeMeta[12]=CpadCache end end\n\
    {scalar_cache_cleanup}\n\
    Chit={{Cpc,Cnonce,Ctag,Ccap[1],Ccap[2],Ccap[3],Ccap[4],Cd0,Cd1,Cwk[1],Cwk[2],Cwk[3],Cwk[4]}};CpadCache[Cslot]=Chit\n\
    {fast_num_ret}\n\
    local Cbool=Bband(InvCSBox[Bband(Bxor(Cd0,Cleft),255)],1)==1;Chit[14]=function()return Cbool end;return Cbool,true\n\
  end\n\
  local Cidx=1\n\
  {decl_locals}\n\
  while true do\n\
    local Cstate\n\
    if CstrMode then Cstate=Bxor(Cnext,CstepKey) else Cstate=Bxor((sbyte(VM2Tape,Cidx)*{vm2_smult}+Cidx*{vm2_sstep}+{vm2_sbias})%1048576,{vm2_sxor});Cidx=Cidx+1 end\n",
    );
    let weighted=cases.into_iter().map(|(id,body)| {
        let weight=if id==stream_ids[0] || id==stream_ids[1] {64}
            else if stream_ids[2..5].contains(&id) {21} else {1};
        (id,weight,body)
    }).collect::<Vec<_>>();
    crate::core2::build_weighted_dispatch(&mut out,"Cstate",&weighted,"return",4,&mut Rng::new(seed^0xc9f0_3b1d));
    out.push_str("  end\nend\n");
    out
}

#[cfg(test)]
mod scalar_cache_tests {
    #[test]
    fn numeric_cache_contract_fixtures() {
        if std::env::var_os("LUAFUR_COMPACT_FIXTURES").is_none() {return;}
        let dir=std::path::Path::new("target/compact-fixtures");std::fs::create_dir_all(dir).unwrap();
        for roblox in [false,true] {
            let mut code=String::from("local Bxor,Bror,Brol,Bband,Brsh,Blsh,Bbswap,Bbnot,Bext,Brep=bit32.bxor,bit32.rrotate,bit32.lrotate,bit32.band,bit32.rshift,bit32.lshift,bit32.byteswap,bit32.bnot,bit32.extract,bit32.replace\nlocal Bty,TyTb,TyNu,TySt,TyFn,frz=type,'table','number','string','function',table.freeze\nlocal Bsun,Bspk,schar=string.unpack,string.pack,string.char\nlocal Fmt2,Fmt4,FmtD='<I4I4','<I4I4I4I4','<d'\nlocal Bru32,Bwu32,Brf64,Bru8,Bwu8,Bwu16,Bcr,Bfl,Bts,Bln=buffer.readu32,buffer.writeu32,buffer.readf64,buffer.readu8,buffer.writeu8,buffer.writeu16,buffer.create,buffer.fill,buffer.tostring,buffer.len\nlocal HexChr,InvCSBox={},{};for I=0,255 do local H,L=I//16,I%16;HexChr[I]=schar(H<10 and H+48 or H+87)..schar(L<10 and L+48 or L+87);InvCSBox[I]=I end\nlocal Fbuf=buffer.create(8)\nlocal Root0,Root1,Root2,Root3=11,22,33,44\nlocal VmDataKey={101,202,303,404};local Guard={false};local NextDecode;local CodeMeta={[8]={1,2,3,4}}\n");
            code.push_str("local ClearCalls=0\nlocal function tclear(T)assert(T[14]==nil and T[10]==nil and T[11]==nil and T[12]==nil and T[13]==nil);ClearCalls+=1;table.clear(T);assert(next(T)==nil)end\n");
            code.push_str(&crate::numeric::direct_helper(42));
            code.push_str("local Cold=nbd;local Calls=0;nbd=function(...) Calls+=1;return Cold(...) end\n");
            code.push_str(&super::context_vm2_v7(roblox,42));
            code.push_str(r#"
local Ticket={};local Cap={53,71,97,123};local Pc,Nonce,Tag=7,9,2
local Data0,Data1=123,456
local function oracle()
 local a,b,c,d=nbd2(Pc,table.unpack(CodeMeta[8]))
 local k0,k1=Bxor(Cap[1],a,VmDataKey[1]),Bxor(Cap[2],b,VmDataKey[2])
 local l,r=Cold(Nonce,0,k0,k1,Bxor(Cap[3],c,VmDataKey[3]),Bxor(Cap[4],d,VmDataKey[4]))
 if Tag==1 then return Bband(Bxor(Data0,l),1)==1 end
 local v=(Bsun(FmtD,Bspk(Fmt2,Bxor(Data0,l),Bxor(Data1,r))))
 if Tag==3 then local m=Bband(Bxor(k0,Nonce),65535)+1;if Bband(k1,1)==1 then v=v-m else v=v+m end end
 return v
end
local function read(key,permit)
 NextDecode=Ticket
 return VM2(Tag,Nonce,nil,Data0,Data1,Cap,Pc,permit or Ticket,key or Root0,Root1,Root2,Root3)
end
local function check()
 local wanted=oracle();local actual,ok=read()
 assert(ok and (actual==wanted or (actual~=actual and wanted~=wanted)))
end
check();assert(Calls==1);check();assert(Calls==1)
assert(read(nil,{})==nil and Calls==1)
Nonce+=1;check();assert(Calls==2)
Tag=1;check();assert(Calls==3)
Cap[1]+=1;check();assert(Calls==4)
local Old=CpadCache[Pc%64+1]
Pc+=64;check();assert(Calls==5 and next(Old)==nil)
Pc-=64;check();assert(Calls==6)
for i=1,4 do Cap[i]+=1;check() end
assert(Calls==10)
for i=1,150 do Pc=i;check() end
local Count=0;for _,entry in pairs(CpadCache) do Count+=1;assert(#entry==14) end
assert(Count==64)
local BeforeData=Calls;Data0+=1;check();Data1+=1;check();assert(Calls==BeforeData+2)
"#);
            code.push_str(&super::context_vm2_v7(roblox,42).replace("function VM2(","function OtherVM2("));
            code.push_str("local Before=Calls;NextDecode=Ticket;local v,ok=OtherVM2(Tag,Nonce,nil,Data0,Data1,Cap,Pc,Ticket,Root0,Root1,Root2,Root3);assert(ok and Calls==Before)\nfor i=1,4 do CodeMeta[8][i]+=1;check() end;assert(Calls==Before+4)\n");
            code.push_str(r#"
local a,b,c,d=nbd2(Pc,table.unpack(CodeMeta[8]));local k0,k1=Bxor(Cap[1],a,VmDataKey[1]),Bxor(Cap[2],b,VmDataKey[2]);local left,right=Cold(Nonce,0,k0,k1,Bxor(Cap[3],c,VmDataKey[3]),Bxor(Cap[4],d,VmDataKey[4]))
Tag=1;Data0,Data1=left,right
local value,ok=read();assert(ok and value==false);local BeforeBool=Calls
value,ok=read();assert(ok and value==false and Calls==BeforeBool)
Data0=Bxor(left,1);value,ok=read();assert(ok and value==true and Calls==BeforeBool+1)
Tag=2;Data0,Data1=left,Bxor(right,2147483648)
value,ok=read();assert(ok and value==0 and 1/value==-math.huge)
Bwu32(Fbuf,0,123);Bwu32(Fbuf,4,456);local BeforeZero=Calls
value,ok=read();assert(ok and value==0 and 1/value==-math.huge and Calls==BeforeZero)
Tag=3;local m=Bband(Bxor(k0,Nonce),65535)+1;local stored=Bband(k1,1)==1 and (42+m) or (42-m)
local s0,s1=Bsun(Fmt2,Bspk(FmtD,stored));Data0,Data1=Bxor(s0,left),Bxor(s1,right)
value,ok=read();assert(ok and value==42)
assert(read(99)==nil and Guard[1] and ClearCalls>0);print('SCALAR_CACHE_OK')
"#);
            std::fs::write(dir.join(if roblox {"roblox.luau"} else {"sandbox.luau"}),code).unwrap();
        }
    }
}

/// Format 11 constant getter in VM3: unmasks encrypted K metadata with per-proto `KMask`,
/// verifies the single-use permit `(CurPc, ph, kid, KToken)` before scalar hits.
/// String results (tags 7..=16 across 5 decoding routes) always go through VM2 and HexDecode.
pub fn context_decoder_v7(_roblox: bool, layout: &[usize; 6], op: &str, _seed: u64) -> String {
    let [kind, off, len, nonce, _keyoff, kid] = *layout;
    let read_words = "local Cd0,Cd1=Bru32(PAY,Koff),Bru32(PAY,Koff+4)";
    let string_call = format!(
        "VM2(tag,Knc,PAY,Koff,Bxor(d[{len}],KMask),ccap,RawPc-1,KToken,Root0,Root1,Root2,Root3)"
    );
    format!(
        "  local CacheIndexBase=KMask+1\n\
  local function getK(...)\n\
    if Guard[1] then return end\n\
    if Bsel(SelN,...)>0 then Guard[1]=true;return end\n\
    local Kp,Ko,ki,Kt=KcPc,KcOp,KcId,KcTk\n\
    KcPc,KcOp,KcId,KcTk=nil,nil,nil,nil\n\
    if Kt~=KToken or Kp~=RawPc or Ko~={op} then Guard[1]=true;return end\n\
    if Bty(ki)~=TyNu then Guard[1]=true;return end;local d=K[ki+1]\n\
    local ccap=Caps[RawPc]\n\
    if not d or Bxor(d[{kid}],KMask)~=ki then Guard[1]=true;return end\n\
    local tag=Bxor(d[{kind}],KMask)\n\
    if tag<1 then return nil end\n\
    if Bty(ccap)~=TyTb or ccap[5]~=ki then Guard[1]=true;return end\n\
    local Koff,Knc=Bxor(d[{off}],KMask),Bxor(d[{nonce}],KMask)\n\
    NextDecode=KToken\n\
    local Cvalue,Cok\n\
    if not VM2 then InitVM2() end\n\
    if tag<7 or (tag>=31 and tag<=35) then\n\
      {read_words}\n\
      local Cpc=RawPc-1;local Chit=CpadCache and CpadCache[Cpc%64+1];local Cwk=CodeMeta[8]\n\
      if CodeMeta[25]~=1 and (tag<4 or (tag>=31 and tag<=35)) and Chit and Cwk and Chit[1]==Cpc and Chit[2]==Knc and Chit[3]==tag and Chit[4]==ccap[1] and Chit[5]==ccap[2] and Chit[6]==ccap[3] and Chit[7]==ccap[4] and Chit[8]==Cd0 and Chit[9]==Cd1 and Chit[10]==Cwk[1] and Chit[11]==Cwk[2] and Chit[12]==Cwk[3] and Chit[13]==Cwk[4] then\n\
        NextDecode=nil;if Root0~=CacheRoot0 or Root1~=CacheRoot1 or Root2~=CacheRoot2 or Root3~=CacheRoot3 then Guard[1]=true;return end;if Bty(Chit[14])~=TyFn then Guard[1]=true;return end;return Chit[14]()\n\
      end\n\
      Cvalue,Cok=VM2(tag,Knc,nil,Cd0,Cd1,ccap,Cpc,KToken,Root0,Root1,Root2,Root3)\n\
      if CodeMeta[25]~=1 and Cok and (tag<4 or (tag>=31 and tag<=35)) and ki<4096 and isfrz(d) and isfrz(ccap) and isfrz(CodeMeta[8]) then\n\
        if not ScalarSites then ScalarSites=CodeMeta[14];if not ScalarSites then ScalarSites={{}};CodeMeta[14]=ScalarSites end end\n\
        local Slot=ki+CacheIndexBase\n\
        local ScalarValue=Cvalue;ScalarSites[Slot]=frz({{ki,function()return ScalarValue end}})\n\
        if Bty(ScalarValue)==TyNu and ScalarValue==ScalarValue and (ScalarValue==0 or (ScalarValue>-1e200 and ScalarValue<1e200 and (ScalarValue>1e-200 or ScalarValue<-1e-200))) then\n\
          if not NumSites then NumSites=NumBank[CodeMeta];if not NumSites then NumSites={{}};NumBank[CodeMeta]=NumSites end end\n\
          NumSites[Slot]=ScalarValue*__LF_NUM_SCALE\n\
        end\n\
      end\n\
    else\n\
      Cvalue,Cok={string_call}\n\
    end\n\
    NextDecode=nil\n\
    if not Cok then Guard[1]=true;return end\n\
    if tag>=7 and tag<=30 then Cvalue=HexDecode(Cvalue,tag<=18 and CodeMeta[25]~=1);if Guard[1] then return end end\n\
    return Cvalue\n\
  end\n"
    )
}

/// Randomized per-build ticket table field slots (removes fixed `{pc, PH, ki, KToken}` shape).
pub fn ticket_slots(seed: u64) -> [usize; 5] {
    let mut out = [1, 2, 3, 4, 5];
    Rng::new(seed ^ 0x71d4_9e2b_08a3_5fc1).shuffle(&mut out);
    out
}

pub fn context_decoder(keys:&BuildKeys,layout:&[usize;6],op:&str)->String {
    let mut out=decoder(false,"",keys,layout,op);
    out=out.replace("RootKey,Ccache,cap","K,Ccache,cap");
    out=out.replace("if not CipherBank", "cap[5]=proto[16][cap[1]];if ty(cap[5])~=\"string\" or #cap[5]~=16 then Guard[1]=true;return end\n    if not CipherBank");out
}
pub fn context_vm2(roblox:bool,float_format:&str,seed:u64)->String {
    vm2(roblox,float_format,seed)
        .replace("ty(RootKey)~=\"string\" or #RootKey~=16","RootKey~=K")
        .replace("if GateOwner~=RootKey then GateSchedule=xk(RootKey);GateOwner=RootKey end;Craw=dx(Cmask,Cnonce,GateSchedule)","if not proto[14][6] then proto[14][6]=CodeKeyFor(PI) end;Craw=dx(Cticket[5],Cticket[1]-1,proto[14][6])")
}

pub fn bootstrap_frame_keys(keys: &BuildKeys,count: usize,seed: u64) -> String {
    let mut branches=Vec::new();
    let mut rng=Rng::new(seed^0x4961_10c2_6a37_d8ef);
    let pads:[u32;4]=std::array::from_fn(|_|rng.next() as u32);
    for i in 0..count {
        let cipher=keys.prototype_key(i as u32);
        let words=BuildKeys::bytes_to_words(&cipher);
        branches.push((i as i64,format!("Qk[1],Qk[2],Qk[3],Qk[4]={}",words.iter().zip(pads).map(|(word,pad)|(word^pad).to_string()).collect::<Vec<_>>().join(","))));
    }
    // Allocate only on a schedule miss. Each branch fills the same four-slot
    // scratch table; it remains invocation-local and is wiped below.
    let mut out=String::from("  local Ck=V1KeyBank[proto]\n  if not Ck then\n  local Qk=tnew(4)\n");
    crate::core2::build_range_dispatch(&mut out,"PI",&branches,"Guard[1]=true;return",2,&mut Rng::new(seed^0x943b_e7a2));
    out.push_str("  local KeyBytes=bcreate(16)\n");
    for (i,pad) in pads.iter().enumerate() {
        let _=writeln!(out,"  writeu32(KeyBytes,{},bxor(Qk[{}],{pad}))",i*4,i+1);
    }
    out.push_str("  local A,B,C,D=readu32(KeyBytes,0),readu32(KeyBytes,4),readu32(KeyBytes,8),readu32(KeyBytes,12)\n  local BaseSchedule=xk(A,B,C,D)\n  local E,F=xb(bxor(A,V1Inner0),bxor(B,V1Inner1),V1InnerSchedule)\n  local G,H=xb(bxor(C,V1Inner2),bxor(D,V1Inner3),BaseSchedule)\n  for I=1,64 do BaseSchedule[I]=nil end;BaseSchedule=nil\n  Ck=frz(xk(E,F,G,H));A,B,C,D,E,F,G,H=nil,nil,nil,nil,nil,nil,nil,nil\n  bfill(KeyBytes,0,0,16);KeyBytes=nil\n  for i=1,4 do Qk[i]=nil end;Qk=nil;V1KeyBank[proto]=Ck\n  end\n  local KC;local KToken={}\n");out
}

/// Format-13 hardened VM1 constant decoder: per-constant derived keys (`0x5631_4b31/32`),
/// dynamic `V1InvCSBox`, 6 randomized string routes (`0, 2, 5, 6, 9, 10`), on-demand
/// single-block FIPS-197 AES-128-CTR for `LF_ENCSTR` (`tags 11..=16`), and a unified
/// rolling-key state machine that decrypts and appends ONE character at a time across
/// 3 scattered, predicate-guarded append states with periodic bucket hopping in `V1StrPool`
/// (zero full-string plaintext buffer, zero `table.concat`).
pub fn bootstrap_decoder_v1(
    layout: &[usize; 6],
    op: &str,
    seed: u64,
    has_encstr: bool,
) -> String {
    let [kind, off, len, nonce, _keyoff, kid] = *layout;
    let mut s_rng = Rng::new(seed ^ 0x51a7_39e4_c20b_8d1f);
    let pool_salt = (s_rng.next() % 50000 + 1000) as u32;
    let init_sk_salt = (s_rng.next() as u32) | 1;
    let mid_salt = (s_rng.next() as u32) | 1;
    let rel_salt = (s_rng.next() as u32) | 1;
    let gate_salt = (s_rng.next() as u32) | 1;
    let hop_salt = (s_rng.next() as u32) | 1;
    let g1_salt = (s_rng.next() as u32) | 1;

    // Route parameter setup (scalar integers only, runs once per string in m_s_init).
    let mut rinit_rng = Rng::new(seed ^ 0x83c1_7f40_29ab_5d6e);
    let route_init_cases: Vec<(i64, String)> = vec![
        (0, "Rp0=band(ek0,15)*16+band(rshift(ek0,8),15)".into()),
        (
            1,
            "Rp0=band(ek1,255)%7+1;Rp1=band(rshift(ek1,8),255);if Rp1%2==0 then Rp1=Rp1+1 end;Rp2=band(rshift(ek1,16),255)".into(),
        ),
        (
            2,
            "Rp0=band(bxor(ek0,nonce),255);Rp1=band(rshift(ek1,4),255);if Rp1%2==0 then Rp1=Rp1+1 end;Rp2=Rp0".into(),
        ),
        (
            3,
            "Rp0=band(rshift(ek2,4),255);Rp1=band(rshift(ek3,8),255);if Rp1%2==0 then Rp1=Rp1+1 end;Rp2=band(rshift(ek3,16),255)".into(),
        ),
        (
            4,
            "local Mul=band(ek3,255);if Mul%2==0 then Mul=Mul+1 end;Rp1=band(rshift(ek3,8),255);Rp2=band(rshift(ek2,4),255);if Rp2%2==0 then Rp2=Rp2+1 end;Rp3=band(rshift(ek2,12),255);local Mi=1;for _=1,4 do Mi=(Mi*(2-Mul*Mi))%256 end;Rp0=Mi".into(),
        ),
        (
            5,
            "Rp0=band(ek0,255);Rp1=band(rshift(ek1,8),255);if Rp1%2==0 then Rp1=Rp1+1 end;Rp2=bxor(ek2,nonce)".into(),
        ),
    ];
    let mut route_init_dispatch = String::new();
    crate::core2::build_range_dispatch(
        &mut route_init_dispatch,
        "V1Route",
        &route_init_cases,
        "Guard[1]=true;return",
        6,
        &mut rinit_rng,
    );

    // Single-byte route inverse transform (runs on ONE byte `C` at `V1Pos` in m_s_route).
    let mut rstep_rng = Rng::new(seed ^ 0x2f9b_41d8_e603_a7c5);
    let route_step_cases: Vec<(i64, String)> = vec![
        (0, "Pb=bxor(C,Rp0)".into()),
        (1, "local R8=band(rshift(C,Rp0)+lshift(C,8-Rp0),255);Pb=(R8-Rp2-V1Pos*Rp1)%256".into()),
        (2, "Pb=bxor(C,Rp2,(Rp0+V1Pos*Rp1)%256);Rp2=C".into()),
        (3, "local X=bxor((C-Rp2-V1Pos*Rp1)%256,Rp0);Pb=(X%16)*16+X//16".into()),
        (4, "local X=bxor(C,(Rp3+V1Pos*Rp2)%256);Pb=((X-Rp1)*Rp0)%256".into()),
        (
            5,
            "local X=bxor(C,bxor((Rp0+V1Pos*Rp1)%256,band(rshift(Rp2,(V1Pos%4)*8),255)));X=bxor(X,rshift(X,1));X=bxor(X,rshift(X,2));X=bxor(X,rshift(X,4));Pb=X".into(),
        ),
    ];
    let mut route_step_dispatch = String::new();
    crate::core2::build_range_dispatch(
        &mut route_step_dispatch,
        "V1Route",
        &route_step_cases,
        "Guard[1]=true;return",
        6,
        &mut rstep_rng,
    );

    let aes_init = if has_encstr {
        "if tag>=11 and tag<=16 then local ak0,ak1=xb(1095062321,nonce,V1Key);local ak2,ak3=xb(1095062322,nonce,V1Key);V1Rk=V1AesCtr(nil,nil,ak0,ak1,ak2,ak3);V1An=bxor(nonce,1095062350);V1AOut={} end\n"
    } else {
        ""
    };
    let aes_byte = if has_encstr {
        "if V1Rk then local b16=V1Pos//16;if b16~=V1ABlk then V1AesCtr(V1An,b16,nil,nil,nil,nil,V1Rk,V1AOut);V1ABlk=b16 end;b=bxor(b,V1AOut[V1Pos%16+1]) end\n"
    } else {
        ""
    };
    let aes_wipe = if has_encstr {
        "if V1Rk then for i=1,176 do V1Rk[i]=nil end;for i=1,16 do V1AOut[i]=nil end;V1Rk,V1AOut=nil,nil end\n"
    } else {
        ""
    };

    let num_branch = "\
local V1Buf=bcreate(8)\n\
local k0,k1=xb(nonce,0,V1Key)\n\
for q=0,7 do local ks=q<4 and band(rshift(k0,q*8),255) or band(rshift(k1,(q-4)*8),255);writeu8(V1Buf,q,bxor(readu8(PAY,off+q),ks)) end\n\
if tag==17 then local ma,mb=xb(1296122673,nonce,V1Key);local mc,md=xb(1296122674,nonce,V1Key);local mk=xk(ma,mb,mc,md);local e0,e1=xb(bxor(nonce,1296122702),0,mk);for i=1,4 do mk[i]=nil end;for q=0,7 do local ks=q<4 and band(rshift(e0,q*8),255) or band(rshift(e1,(q-4)*8),255);writeu8(V1Buf,q,bxor(readu8(V1Buf,q),ks)) end end\n\
for q=0,7 do writeu8(V1Buf,q,V1InvCSBox[readu8(V1Buf,q)]) end\n\
local v=readf64(V1Buf,0);bfill(V1Buf,0,0);for i=1,4 do V1Key[i]=nil end;return v"
        .to_string();

    // Unified rolling-key state machine covering tag dispatch + streaming char-by-char string decode
    // + 3 scattered, predicate-guarded append states + 5 decoy states.
    let mut mode_rng = Rng::new(seed ^ 0x4a2e_b7c9_10f5_83d2);
    let mut mode_ids: Vec<i64> = (11..=239).collect();
    mode_rng.shuffle(&mut mode_ids);
    let (m_nil, m_bool, m_num, m_s_init, m_s_fetch, m_s_route, m_s_app0, m_s_app1, m_s_app2, m_s_done) = (
        mode_ids[0], mode_ids[1], mode_ids[2], mode_ids[3], mode_ids[4],
        mode_ids[5], mode_ids[6], mode_ids[7], mode_ids[8], mode_ids[9],
    );

    // Mirror VM2's bounded bait without copying keys, pads or plaintext into it.
    let s_init = format!(
        "if len==0 then for i=1,4 do V1Key[i]=nil end;return \"\" end\n\
V1Route=tag>=11 and tag-11 or tag-5\n\
{route_init_dispatch}\
if tag>=11 then local ma,mb=xb(1296122673,nonce,V1Key);local mc,md=xb(1296122674,nonce,V1Key);V1Mk=xk(ma,mb,mc,md);V1Mn=bxor(nonce,1296122702) end\n\
{aes_init}\
V1Bkt=(nonce+ki)%4+1;V1Slot=bxor(nonce,ki,{pool_salt});V1StrPool[V1Bkt][V1Slot]=\"\"\n\
V1StrPool[1][-1]=schar(band(nonce,255))..schar(band(ki,255));V1StrPool[3][-2]=schar(band(tag,255))..schar(band(len,255))\n\
V1Pos,V1XBlk,V1ABlk,V1Relay=0,-1,-1,{{}}\n\
V1State=bxor({m_s_fetch},V1Sk)"
    );
    let s_fetch = format!(
        "if V1Pos>=len then V1State=bxor({m_s_done},V1Sk) else\n\
local b8=V1Pos//8\n\
if b8~=V1XBlk then V1X0,V1X1=xb(nonce,b8,V1Key);if V1Mk then local e0,e1=xb(V1Mn,b8,V1Mk);V1X0,V1X1=bxor(V1X0,e0),bxor(V1X1,e1) end;V1XBlk=b8 end\n\
local m8=V1Pos%8;local ks=band(rshift(m8<4 and V1X0 or V1X1,(m8%4)*8),255)\n\
local b=bxor(readu8(PAY,off+V1Pos),ks)\n\
{aes_byte}\
V1Mid=bxor(b,V1Sk,{mid_salt});V1State=bxor({m_s_route},V1Sk) end"
    );
    let s_route = format!(
        "local C=V1InvCSBox[bxor(V1Mid,V1Sk,{mid_salt})];V1Mid=nil;local Pb\n\
{route_step_dispatch}\
local rk=bxor(V1Pos,V1Sk,{rel_salt});V1Relay[rk]=schar(Pb);V1Gate=bxor(V1Pos,V1Sk,{gate_salt})\n\
local w=(V1Pos+nonce+ki)%3;V1State=bxor(w==0 and {m_s_app0} or w==1 and {m_s_app1} or {m_s_app2},V1Sk)"
    );
    let make_append = |guard_pred: &str| -> String {
        format!(
            "local rk=bxor(V1Pos,V1Sk,{rel_salt});local Q=V1Relay[rk];V1Relay[rk]=nil\n\
if V1Gate==bxor(V1Pos,V1Sk,{gate_salt}) and {guard_pred} then local P=V1StrPool[V1Bkt];P[V1Slot]=__LF_INTERNAL_STRING_JOIN(P[V1Slot],Q) end\n\
V1Gate=nil\n\
if V1Pos%7==6 then local oP=V1StrPool[V1Bkt];local t=oP[V1Slot];oP[V1Slot]=nil;V1Bkt=V1Bkt%4+1;V1Slot=bxor(V1Slot,V1Pos+1,{hop_salt});V1StrPool[V1Bkt][V1Slot]=t end\n\
V1Pos=V1Pos+1;V1Sk=bxor(rol(V1Sk,5),V1Pos,nonce);V1State=bxor({m_s_fetch},V1Sk)"
        )
    };
    let s_app0 = make_append("(V1Pos*(V1Pos+1))%2==0");
    let s_app1 = make_append(&format!("(bxor(V1Sk,{g1_salt})*2+1)%2~=0"));
    let s_app2 = make_append("((V1Pos+1)*(V1Pos+2))%2<1");
    let s_done = format!(
        "local v=V1StrPool[V1Bkt][V1Slot];V1StrPool[V1Bkt][V1Slot]=nil\n\
for i=1,4 do V1Key[i]=nil end\n\
if V1Mk then for i=1,4 do V1Mk[i]=nil end;V1Mk=nil end\n\
{aes_wipe}\
V1Relay=nil;return v"
    );

    let mut mode_cases: Vec<(i64, String)> = vec![
        (m_nil, "return nil".into()),
        (m_bool, "return readu8(PAY,off)==1".into()),
        (m_num, num_branch),
        (m_s_init, s_init),
        (m_s_fetch, s_fetch),
        (m_s_route, s_route),
        (m_s_app0, s_app0),
        (m_s_app1, s_app1),
        (m_s_app2, s_app2),
        (m_s_done, s_done),
        (mode_ids[10], "V1Key=nil;Guard[1]=true;return".into()),
        (mode_ids[11], "local P={};local J=bxor(nonce,ki);P[J]=schar(band(nonce,255));P[J]=P[J]..schar(band(tag,255));P[J]=nil;nonce=bxor(nonce,ki);return nil".into()),
        (mode_ids[12], "V1Pos=(V1Pos or 0)+3;Guard[1]=true;return \"\"".into()),
        (mode_ids[13], "for i=1,4 do if V1Key then V1Key[i]=nil end end;Guard[1]=true;return".into()),
        (mode_ids[14], "local P={};local J=bxor(nonce,len);P[J]=schar(band(ki,255));P[J]=P[J]..schar(band(len,255));P[J]=nil;V1Mid=bxor(V1Sk,ki);Guard[1]=true;return".into()),
    ];
    mode_rng.shuffle(&mut mode_cases);
    let mut mode_dispatch = String::new();
    crate::core2::build_range_dispatch(
        &mut mode_dispatch,
        "V1Cur",
        &mode_cases,
        "Guard[1]=true;return",
        6,
        &mut mode_rng,
    );
    format!(
        "  local V1StrPool={{{{}},{{}},{{}},{{}}}}\n\
  local function getK(...)\n\
    if Guard[1] then return end\n\
    if sel(\"#\",...)>0 then Guard[1]=true;return end\n\
    local cap=KC;KC=nil\n\
    if ty(cap)~=\"table\" or cap[4]~=KToken or cap[1]~=pc-1 or cap[2]~={op} then Guard[1]=true;return end\n\
    local ki=cap[3];if ty(ki)~=\"number\" or ki<0 or ki%1~=0 then Guard[1]=true;return end;local d=K[ki+1]\n\
    if not d then Guard[1]=true;return end\n\
    local tag,off,len,nonce=d[{kind}],d[{off}],d[{len}],d[{nonce}]\n\
    if d[{kid}]~=ki then Guard[1]=true;return end\n\
    local V1Sk=bxor(nonce,ki,{init_sk_salt})\n\
    local V1State\n\
    if tag<1 then V1State=bxor({m_nil},V1Sk) elseif tag<2 then V1State=bxor({m_bool},V1Sk) elseif tag==2 or tag==17 then V1State=bxor({m_num},V1Sk) elseif tag>=5 and tag<=16 then V1State=bxor({m_s_init},V1Sk) else Guard[1]=true;return end\n\
    local ek0,ek1,ek2,ek3,V1Key\n\
    if tag>=2 then ek0,ek1=xb(bxor(nonce,1446071089),ki,Ck);ek2,ek3=xb(bxor(nonce,1446071090),ki,Ck);V1Key=xk(ek0,ek1,ek2,ek3) end\n\
    local V1Route,Rp0,Rp1,Rp2,Rp3,V1Mk,V1Mn,V1Rk,V1An,V1AOut,V1Bkt,V1Slot,V1Pos,V1XBlk,V1ABlk,V1X0,V1X1,V1Mid,V1Relay,V1Gate\n\
    while true do\n\
      local V1Cur=bxor(V1State,V1Sk)\n\
{mode_dispatch}\
    end\n\
  end\n"
    )
}

pub fn bootstrap_decoder(roblox: bool,float_format: &str,_keys: &BuildKeys,layout: &[usize;6],op: &str) -> String {
    let mut out=String::from("  local function getK(...)\n    if Guard[1] then return end\n    if sel(\"#\",...)>0 then Guard[1]=true;return end\n    local cap=KC;KC=nil\n");
    let _=writeln!(out,"    if ty(cap)~=\"table\" or cap[4]~=KToken or cap[1]~=pc-1 or cap[2]~={op} then Guard[1]=true;return end");
    out.push_str("    local ki=cap[3];if ty(ki)~=\"number\" or ki<0 or ki%1~=0 then Guard[1]=true;return end;local d=K[ki+1]\n    if not d then Guard[1]=true;return end\n");
    let [kind,off,len,nonce,_keyoff,kid]=*layout;
    let _=writeln!(out,"    local tag,off,len,nonce=d[{kind}],d[{off}],d[{len}],d[{nonce}]\n    if d[{kid}]~=ki then Guard[1]=true;return end\n    local ct=readstr(PAY,off,len)");
    out.push_str("    if tag==5 or tag==6 then local a,b=xb(1296122673,nonce,Ck);local c,d=xb(1296122674,nonce,Ck);local key=xk(a,b,c,d);ct=dx(ct,bxor(nonce,1296122702),key);for i=1,#key do key[i]=nil end;if not ct then Guard[1]=true;return end;tag=tag==5 and 2 or 3 end\n");
    out.push_str("    if tag<1 then return nil end\n    if tag<2 then return sbyte(ct,1)==1 end\n    if tag<3 then\n      local k0,k1=xb(nonce,0,Ck)\n      local v\n");
    out.push_str(if roblox {"      local parts={}\n"} else {"      local tmp=bcreate(8)\n"});
    out.push_str("      for q=0,7 do\n        local ks\n        if q<4 then ks=band(rshift(k0,q*8),255) else ks=band(rshift(k1,(q-4)*8),255) end\n");
    if roblox {
        out.push_str("        parts[q+1]=schar(bxor(sbyte(ct,q+1),ks))\n      end\n");
        let _=writeln!(out,"      v=sunpack({float_format},concat(parts))");
        out.push_str("      for q=1,8 do parts[q]=nil end\n");
    } else {out.push_str("        writeu8(tmp,q,bxor(sbyte(ct,q+1),ks))\n      end\n      v=readf64(tmp,0)\n      for q=0,7 do writeu8(tmp,q,0) end\n");}
    out.push_str("      return v\n    end\n    local parts={}\n    for bstart=0,len-1,8 do\n      local k0,k1=xb(nonce,bstart//8,Ck)\n      for q=0,7 do\n        local pos=bstart+q;if pos>=len then break end\n        local ks\n        if q<4 then ks=band(rshift(k0,q*8),255) else ks=band(rshift(k1,(q-4)*8),255) end\n        parts[pos+1]=schar(bxor(sbyte(ct,pos+1),ks))\n      end\n    end\n    local v=concat(parts);for q=1,len do parts[q]=nil end\n    return v\n  end\n");out
}

/// VM3 owns the context. Only this wrapper calls the independent VM2 interpreter.
/// This lazy bank belongs to one unlocked chunk, outside individual calls. Only
/// key schedules are retained, with a hard limit of 64 and wiping on eviction.
pub fn schedule_bank()->String {"local CipherBank;local GateSchedule;local GateOwner\n".into()}
pub fn frame_keys(_keys:&BuildKeys,_count:usize,_seed:u64)->String {"  local KC;local KToken={};local Ccache;local NextDecode\n".into()}
#[cfg(test)]
pub fn write(out:&mut Vec<u8>,c:&Const,keys:&BuildKeys,proto:u32,kid:u32,nonce:u32) {write_mode(out,c,keys,proto,kid,nonce,false)}
pub fn decoder(_roblox:bool,_float_format:&str,_keys:&BuildKeys,layout:&[usize;6],op:&str)->String {
    let [kind,off,len,nonce,keyoff,kid]=*layout;
    format!("  local function getK(...)\n    if Guard[1] then return end\n    if sel(\"#\",...)>0 then Guard[1]=true;return end\n    local cap=KC;KC=nil\n    if ty(cap)~=\"table\" or cap[4]~=KToken or cap[1]~=pc-1 or cap[2]~={op} then Guard[1]=true;return end\n    local ki=cap[3];if ty(ki)~=\"number\" or ki<0 or ki%1~=0 then Guard[1]=true;return end;local d=K[ki+1]\n    if not d or d[{kid}]~=ki then Guard[1]=true;return end\n    local tag=d[{kind}];local ct=readstr(PAY,d[{off}],d[{len}])\n    if tag<1 then return nil end\n    if tag<2 then return sbyte(ct,1)==1 end\n    if not CipherBank then CipherBank={{{{}},{{}},0}} end;Ccache=CipherBank;NextDecode=cap;local Cvalue,Cok=VM2(tag,d[{nonce}],ct,readstr(PAY,d[{keyoff}],16),RootKey,Ccache,cap);NextDecode=nil;if not Cok then Guard[1]=true;return end;return Cvalue\n  end\n")
}

/// Small independent bytecode VM. Opcodes select key recovery, scheduling,
/// decryption, typed conversion, reference clearing and return, in that order.
pub fn vm2_tape(seed:u64)->[u8;6] {
    let mut ids=[47,71,103,139,181,223];Rng::new(seed^0xb720_6f13).shuffle(&mut ids);ids
}

pub fn vm2_payload(keys:&BuildKeys,seed:u64,alphabet:&[u8;64])->String {
    let gate=std::array::from_fn(|i|u32::from_le_bytes(keys.gate_key[i*4..i*4+4].try_into().unwrap()));
    // Constant ordinals are bounded below 1,000,000. Reserve ordinal MAX for
    // the VM2 tape, so this gate-key CTR nonce never overlaps a key envelope.
    let cipher=emit::xtea_ctr(&vm2_tape(seed),&gate,keys.constant_nonce_mask^u32::MAX);
    emit::encode_b64(&cipher,alphabet)
}

pub fn unlock_vm2(source:&str,keys:&BuildKeys,seed:u64,failure:&str)->String {
    let mut out=format!("local VM2Tape=b64dec({source});if not VM2Tape then {failure} end\nlocal VM2Unlock=xk(RootKey)\nVM2Tape=dx(VM2Tape,{},VM2Unlock)\nfor i=1,#VM2Unlock do VM2Unlock[i]=nil end\nVM2Unlock=nil\nif not VM2Tape or #VM2Tape~=6 then {failure} end\n",keys.constant_nonce_mask^u32::MAX);
    for (i,opcode) in vm2_tape(seed).iter().enumerate() {
        let _=writeln!(out,"if sbyte(VM2Tape,{})~={opcode} then {failure} end",i+1);
    }
    out
}

pub fn vm2(roblox:bool,float_format:&str,seed:u64)->String {
    let ids=vm2_tape(seed);
    let decrypt="Cparts={};for Cstart=0,#Cdata-1,8 do local Cleft,Cright;if Ctag==2 then Cleft,Cright=nb(Cnonce,Cstart//8,Cschedule) else Cleft,Cright=xb(Cnonce,Cstart//8,Cschedule) end;for Cindex=0,7 do local Coffset=Cstart+Cindex;if Coffset>=#Cdata then break end;local Cword;if Cindex<4 then Cword=band(rshift(Cleft,Cindex*8),255) else Cword=band(rshift(Cright,(Cindex-4)*8),255) end;Cparts[Coffset+1]=schar(bxor(sbyte(Cdata,Coffset+1),Cword)) end end";
    let conversion=if roblox {format!("if Ctag<3 then Cvalue=sunpack({float_format},concat(Cparts)) else Cvalue=concat(Cparts) end")}else{"if Ctag<3 then local Ctemp=bcreate(8);for Cindex=0,7 do writeu8(Ctemp,Cindex,sbyte(Cparts[Cindex+1])) end;Cvalue=readf64(Ctemp,0);for Cindex=0,7 do writeu8(Ctemp,Cindex,0) end else Cvalue=concat(Cparts) end".into()};
    let phases=["Centry=Ccache and Ccache[1][Cmask];if Centry and Centry[1]==Cmask and Centry[2]==RootKey and Centry[4]==Cnonce and Centry[5]==Ctag then Cschedule=Centry[3] else if GateOwner~=RootKey then GateSchedule=xk(RootKey);GateOwner=RootKey end;Craw=dx(Cmask,Cnonce,GateSchedule) end".to_string(),"if not Cschedule then if Ctag==2 then Cschedule=nk(Craw) else Cschedule=xk(Craw) end;Craw=nil;if Ccache then Cslot=Ccache[3]%64+1;Ccache[3]=Cslot;local Cold=Ccache[2][Cslot];if Cold then if Ccache[1][Cold[1]]==Cold then Ccache[1][Cold[1]]=nil end;for Cindex=1,#Cold[3] do Cold[3][Cindex]=nil end end;Centry={Cmask,RootKey,Cschedule,Cnonce,Ctag};Ccache[2][Cslot]=Centry;Ccache[1][Cmask]=Centry end end".into(),decrypt.into(),conversion,"if not Ccache then for Cindex=1,#Cschedule do Cschedule[Cindex]=nil end end;for Cindex=1,#Cparts do Cparts[Cindex]=nil end;Cschedule=nil;Cparts=nil;Cdata=nil;Cmask=nil;RootKey=nil".into(),"return Cvalue,true".into()];
    let number_format=if roblox {float_format} else {"\"<d\""};
    let mut out=String::from("local function VM2(Ctag,Cnonce,Cdata,Cmask,RootKey,Ccache,Cticket)\n  if Cticket==nil or Cticket~=NextDecode then return end\n  NextDecode=nil\n  if ty(RootKey)~=\"string\" or #RootKey~=16 or #Cmask~=16 or (Ctag~=2 and Ctag~=3) or (Ctag==2 and #Cdata~=8) then return end\n");
    // Hot numbers still execute the full cipher for this read. Two word XORs
    // replace eight one-byte strings, their table and a scratch buffer; only
    // the key schedule is reused. The one-use permit was consumed above.
    let _=writeln!(out,"  if Ctag==2 then\n    local Centry=Ccache and Ccache[1][Cmask]\n    if Centry and Centry[1]==Cmask and Centry[2]==RootKey and Centry[4]==Cnonce and Centry[5]==Ctag then\n      local Cleft,Cright=nb(Cnonce,0,Centry[3])\n      local Cword,Coffset=sunpack(\"<I4I4\",Cdata)\n      return (sunpack({number_format},spack(\"<I4I4\",bxor(Cword,Cleft),bxor(Coffset,Cright)))),true\n    end\n  end");
    out.push_str("  local Cpc=1\n  local Craw,Cschedule,Cparts,Cvalue,Cslot,Centry\n  while true do\n    local Cstate=sbyte(VM2Tape,Cpc);Cpc=Cpc+1\n");
    let cases=ids.into_iter().map(i64::from).zip(phases).collect::<Vec<_>>();
    crate::core2::build_range_dispatch(&mut out,"Cstate",&cases,"return",4,&mut Rng::new(seed^0xc9f0_3b1d));
    out.push_str("  end\nend\n");out
}

#[cfg(test)]
mod large_string_policy_tests {
 #[test]
 fn threshold_is_strict_and_explicit_protection_is_not_downgraded() {
  let keys=crate::crypto::BuildKeys::deterministic_test(42);
  for n in [499usize,500,501,502,503,504,505,1031] {
   let bytes=(0..n).map(|i|(i*73+19)as u8).collect::<Vec<_>>();let mut wire=Vec::new();
   super::write_context_seeded(&mut wire,&crate::ir::Const::Str(bytes.clone()),&keys,2,3,17,42);
   assert_eq!(wire[0]==36,n>500);
   if n>500 {let key=crate::crypto::BuildKeys::bytes_to_words(&keys.constant_key(2,3));let data=keys.proto_data_key(2);let pad=crate::crypto::BuildKeys::words_to_bytes(std::array::from_fn(|i|key[i]^data[i]));let nc=17u32.to_le_bytes();let decoded=wire[25..].iter().enumerate().map(|(i,b)|b^pad[i%16]^nc[i%4]).collect::<Vec<_>>();assert_eq!(decoded,bytes);}
   wire.clear();super::write_context_seeded(&mut wire,&crate::ir::Const::EncStr(bytes.clone()),&keys,2,3,17,42);assert!((19..=30).contains(&wire[0]));
   wire.clear();super::write_context_protected(&mut wire,&crate::ir::Const::Str(bytes),&keys,2,3,17,42);assert!((7..=18).contains(&wire[0]));
  }
 }
}
