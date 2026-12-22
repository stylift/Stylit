//! Full-round SPECK64/128 for eight-byte numeric records. Word order and
//! vectors: https://nsacyber.github.io/simon-speck/implementations/ImplementationGuide1.1.pdf
//! This is a cipher implementation, not authentication or a decompilation gate.
use crate::emit::Rng;
use std::fmt::Write;

fn schedule(key: &[u32;4])->[u32;27] {
    let mut words=[0;27];words[0]=key[0];
    let mut lanes=[key[1],key[2],key[3]];
    for i in 0..26 {
        let slot=i%3;
        lanes[slot]=lanes[slot].rotate_right(8).wrapping_add(words[i])^(i as u32);
        words[i+1]=words[i].rotate_left(3)^lanes[slot];
    }
    words
}
pub(crate) fn block(mut low:u32,mut high:u32,key:&[u32;4])->(u32,u32) {
    for word in schedule(key) {
        high=high.rotate_right(8).wrapping_add(low)^word;
        low=low.rotate_left(3)^high;
    }
    (low,high)
}
pub(crate) fn encrypt(bytes:&[u8],key:&[u32;4],nonce:u32)->Vec<u8> {
    assert_eq!(bytes.len(),8,"numeric records contain exactly one block");
    let (low,high)=block(nonce,0,key);
    bytes.iter().zip(low.to_le_bytes().into_iter().chain(high.to_le_bytes())).map(|(a,b)|a^b).collect()
}

pub(crate) fn helpers(seed:u64)->String {
    let mut slots:[usize;27]=std::array::from_fn(|i|i+1);
    let mut rng=Rng::new(seed^0xd16c_37a8_9e04_b25f);rng.shuffle(&mut slots);
    let mut out=format!("local function nk(s)\n  local Nslots={{{}}}\n  local Na,Nb,Nc,Nd=sunpack(\"<I4I4I4I4\",s)\n  local Nlanes={{Nb,Nc,Nd}}\n  local Nkeys={{}};Nkeys[Nslots[1]]=Na\n  for Ni=0,25 do\n    local Nj=Ni%3+1\n    local Nv=bxor((ror(Nlanes[Nj],8)+Na)%4294967296,Ni)\n    Na=bxor(rol(Na,3),Nv);Nlanes[Nj]=Nv;Nkeys[Nslots[Ni+2]]=Na\n  end\n  for Ni=1,3 do Nlanes[Ni]=nil end\n  return Nkeys\nend\nlocal function nb(Nlo,Nhi,Nkeys)\n  local Nx,Nl,Nr=bxor,rol,ror\n",slots.iter().map(usize::to_string).collect::<Vec<_>>().join(","));
    for slot in slots {
        let mix=if rng.next()%2==0 {"Nr(Nhi,8)+Nlo"} else {"Nlo+Nr(Nhi,8)"};
        let _=writeln!(out,"  Nhi=Nx(({mix})%4294967296,Nkeys[{slot}]);Nlo=Nx(Nl(Nlo,3),Nhi)");
    }
    out.push_str("  return Nlo,Nhi\nend\n");out
}

/// 8-round 128-bit ARX keystream for unwrapping per-site constant key capsules.
/// Full 128-bit avalanche over `(pc, combine(proto_wrap_key, VmK12))` with zero allocations.
pub(crate) fn capsule_keystream(pc: u32, key: &[u32; 4]) -> [u32; 4] {
    let mut a = key[0] ^ pc.wrapping_mul(40503).wrapping_add(0x9e37_79b9);
    let mut b = key[1] ^ pc.rotate_left(13);
    let mut c = key[2] ^ pc.wrapping_add(0x85eb_ca6b);
    let mut d = key[3] ^ pc.rotate_right(7);
    for r in 0..8u32 {
        a = a.wrapping_add(b) ^ d.rotate_left(7);
        b = b.wrapping_add(c) ^ a.rotate_right(9);
        c = c.wrapping_add(d) ^ b.rotate_left(13);
        d = d.wrapping_add(a) ^ c.rotate_right(11) ^ r.wrapping_mul(0x27d4_eb2d);
    }
    [a, b, c, d]
}

/// Maximum exact integer magnitude eligible for +/- obfuscation masking.
/// Kept below 2^52 so adding/subtracting a 16-bit mask (<= 65536) never
/// exceeds IEEE-754 f64's exact integer range (2^53) or loses precision.
pub(crate) const MAX_MASKABLE_INT: f64 = 4_503_599_627_370_495.0; // 2^52 - 1

/// Compact randomized addition/subtraction masking for runtime/pooled numeric
/// literals. Strictly an obfuscation layer (never replaces cryptography).
/// Excludes +/-0.0, fractions, subnormals, infinity, NaN, and values >= 2^52,
/// and verifies bit-for-bit IEEE-754 round-trip identity.
pub(crate) fn add_sub_mask(x: f64, rng: &mut Rng) -> Option<(f64, bool, f64)> {
    if !x.is_finite() || x == 0.0 || x.fract() != 0.0 || x.abs() > MAX_MASKABLE_INT {
        return None;
    }
    let delta = ((rng.next() % 9973) + 19) as f64;
    let is_add = (rng.next() & 1) == 0;
    let base = if is_add { x - delta } else { x + delta };
    let recovered = if is_add { base + delta } else { base - delta };
    if base.is_finite()
        && base.fract() == 0.0
        && base.abs() < 9_007_199_254_740_992.0
        && recovered.to_bits() == x.to_bits()
    {
        Some((base, is_add, delta))
    } else {
        None
    }
}

/// Key/nonce-derived +/- obfuscation masking applied inside SPECK64/128-encrypted
/// guest integer constants. Strictly layered beneath SPECK64/128; preserves exact
/// IEEE-754 bit identity and leaves -0.0, +0.0, fractions, large values, inf,
/// and NaN untouched as raw IEEE-754 records.
pub(crate) fn guest_number_mask(x: f64, key: &[u32; 4], nonce: u32) -> Option<f64> {
    if !x.is_finite() || x == 0.0 || x.fract() != 0.0 || x.abs() > MAX_MASKABLE_INT {
        return None;
    }
    let delta = f64::from(((key[0] ^ nonce) & 0xFFFF) + 1);
    let sub_at_decode = (key[1] & 1) == 1;
    let stored = if sub_at_decode { x + delta } else { x - delta };
    let recovered = if sub_at_decode { stored - delta } else { stored + delta };
    if stored.is_finite() && recovered.to_bits() == x.to_bits() {
        Some(stored)
    } else {
        None
    }
}

/// Zero-cache, zero-allocation unrolled on-the-fly 27-round SPECK64/128 block cipher
/// (`nbd`) and 4-round 128-bit ARX capsule unwrapper (`nbd2`).
/// Omits redundant `% 4294967296` immediately inside `Bxor` (inputs stay `< 2^33 << 2^53`,
/// so Luau `bit32.bxor` performs exact 32-bit reduction in C).
pub(crate) fn direct_helper(seed: u64) -> String {
    let mut rng = Rng::new(seed ^ 0x5c3a_91e7_4d20_8b63);
    let mut out = String::from("local function nbd(Nlo,Nhi,Na,Nb,Nc,Nd)\n  local X,L,R=Bxor,Brol,Bror\n");
    let emit_round = |out: &mut String, rng: &mut Rng, lo: &str, hi: &str| {
        let mix = if rng.next() % 2 == 0 {
            format!("R({hi},8)+{lo}")
        } else {
            format!("{lo}+R({hi},8)")
        };
        let x1 = if rng.next() % 2 == 0 {
            format!("X({mix},Na)")
        } else {
            format!("X(Na,{mix})")
        };
        let x2 = if rng.next() % 2 == 0 {
            format!("X(L({lo},3),{hi})")
        } else {
            format!("X({hi},L({lo},3))")
        };
        let _ = writeln!(out, "  {hi}={x1};{lo}={x2}");
    };
    emit_round(&mut out, &mut rng, "Nlo", "Nhi");
    let lanes = ["Nb", "Nc", "Nd"];
    for i in 0..26 {
        let lane = lanes[i % 3];
        let lmix = if rng.next() % 2 == 0 {
            format!("R({lane},8)+Na")
        } else {
            format!("Na+R({lane},8)")
        };
        let lx = if rng.next() % 2 == 0 {
            format!("X({lmix},{i})")
        } else {
            format!("X({i},{lmix})")
        };
        let kx = if rng.next() % 2 == 0 {
            format!("X(L(Na,3),{lane})")
        } else {
            format!("X({lane},L(Na,3))")
        };
        let _ = writeln!(out, "  {lane}={lx};Na={kx}");
        emit_round(&mut out, &mut rng, "Nlo", "Nhi");
    }
    out.push_str("  return Nlo,Nhi\nend\n");

    // 4-round 128-bit ARX capsule keystream matching `capsule_keystream` bit-for-bit,
    // with seeded commutative operand variation (zero extra runtime operations).
    fn comm_add(rng: &mut Rng, x: &str, y: &str) -> String {
        if rng.next() & 1 == 0 { format!("{x}+{y}") } else { format!("{y}+{x}") }
    }
    fn comm_xor(rng: &mut Rng, x: &str, y: &str) -> String {
        if rng.next() & 1 == 0 { format!("X({x},{y})") } else { format!("X({y},{x})") }
    }
    let init_a_sum = comm_add(&mut rng, "Nlo*40503", "2654435769");
    let init_a = comm_xor(&mut rng, "Na", &init_a_sum);
    let init_b = comm_xor(&mut rng, "Nb", "L(Nlo,13)");
    let init_c_sum = comm_add(&mut rng, "Nlo", "2246822507");
    let init_c = comm_xor(&mut rng, "Nc", &init_c_sum);
    let init_d = comm_xor(&mut rng, "Nd", "R(Nlo,7)");
    let _ = writeln!(
        out,
        "local function nbd2(Nlo,Na,Nb,Nc,Nd)\n  local X,L,R=Bxor,Brol,Bror\n  Na={init_a}\n  Nb={init_b}\n  Nc={init_c}\n  Nd={init_d}"
    );
    for r in 0..8u32 {
        let rc = r.wrapping_mul(0x27d4_eb2d);
        let a_sum = comm_add(&mut rng, "Na", "Nb");
        let sa = comm_xor(&mut rng, &a_sum, "L(Nd,7)");
        let b_sum = comm_add(&mut rng, "Nb", "Nc");
        let sb = comm_xor(&mut rng, &b_sum, "R(Na,9)");
        let c_sum = comm_add(&mut rng, "Nc", "Nd");
        let sc = comm_xor(&mut rng, &c_sum, "L(Nb,13)");
        let sd_add = comm_add(&mut rng, "Nd", "Na");
        let sd = if rng.next() & 1 == 0 {
            format!("X({sd_add},R(Nc,11),{rc})")
        } else {
            format!("X(R(Nc,11),{sd_add},{rc})")
        };
        let _ = writeln!(out, "  Na={sa};Nb={sb};Nc={sc};Nd={sd}");
    }
    out.push_str("  return Na,Nb,Nc,Nd\nend\n");
    out
}

#[cfg(test)]
pub(crate) fn check_vectors() {
    let key=[0x03020100,0x0b0a0908,0x13121110,0x1b1a1918];
    assert_eq!(block(0x7475432d,0x3b726574,&key),(0x454e028b,0x8c6fa548));
    assert_eq!(schedule(&key)[26],0xfe6b523a);
    assert_eq!(schedule(&key)[13],0xa934b928);
}

#[cfg(test)]
mod mask_tests {
    use super::*;

    #[test]
    fn direct_numeric_cipher_matches_full_round_oracle_at_u32_boundaries() {
        let mut fixture=String::from("local Bxor,Brol,Bror=bit32.bxor,bit32.lrotate,bit32.rrotate\n");
        let mut count=0;
        for seed in [1,7,42,9023744658744808297] {
            let helper=direct_helper(seed);
            fixture.push_str("do\n");fixture.push_str(&helper);
            let mut rng=Rng::new(seed);
            let mut words=vec![0,1,7,0x1fff_ffff,0x2000_0000,0x7fff_ffff,0x8000_0000,0xffff_fff8,u32::MAX];
            words.extend((0..48).map(|_|rng.next() as u32));
            let keys=[[0;4],[u32::MAX;4],std::array::from_fn(|_|rng.next() as u32)];
            for key in keys {
                for &low in &words {
                    let high=low.rotate_right(13)^0x8123_4567;
                    let (a,b)=block(low,high,&key);
                    let _=writeln!(fixture,"do local A,B=nbd({low},{high},{},{},{},{});assert(A=={a} and B=={b},'direct numeric cipher mismatch') end",key[0],key[1],key[2],key[3]);
                    count+=1;
                }
            }
            fixture.push_str("end\n");
        }
        let _=writeln!(fixture,"print('DIRECT_NUMERIC_OK:{count}')");
        crate::parser::parse(&fixture).unwrap();
        std::fs::create_dir_all("target/review111").unwrap();
        std::fs::write("target/review111/numeric-vectors.luau",fixture).unwrap();
    }

    #[test]
    fn add_sub_mask_preserves_exact_integers_and_skips_special_ieee_values() {
        let mut rng = Rng::new(9023744658744808297);
        for &exact in &[
            1.0,
            -1.0,
            42.0,
            -1024.0,
            65536.0,
            4294967296.0,
            MAX_MASKABLE_INT,
            -MAX_MASKABLE_INT,
        ] {
            let (base, is_add, delta) = add_sub_mask(exact, &mut rng).expect("eligible integer");
            let recovered = if is_add { base + delta } else { base - delta };
            assert_eq!(recovered.to_bits(), exact.to_bits());
            assert_ne!(base.to_bits(), exact.to_bits());
        }
        for &ineligible in &[
            0.0,
            -0.0,
            0.1,
            0.5,
            -42.5,
            std::f64::consts::PI,
            f64::MIN_POSITIVE,
            f64::from_bits(1),
            1e300,
            -1e300,
            9_007_199_254_740_992.0,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
        ] {
            assert!(
                add_sub_mask(ineligible, &mut rng).is_none(),
                "must not +/- mask {ineligible:?}"
            );
        }
    }

    #[test]
    fn guest_number_mask_round_trips_bit_identically() {
        let keys = [
            [0x1234_5678, 0x9abc_def0, 0x1111_2222, 0x3333_4444],
            [0xffff_ffff, 0x0000_0001, 0xdead_beef, 0xcafe_babe],
        ];
        for key in keys {
            for nonce in [0u32, 1, 0x8000_0000, u32::MAX] {
                for &v in &[1.0, -1.0, 17.0, -999999.0, 2147483647.0, MAX_MASKABLE_INT, -MAX_MASKABLE_INT] {
                    let stored = guest_number_mask(v, &key, nonce).expect("maskable");
                    assert_ne!(stored.to_bits(), v.to_bits());
                    let delta = f64::from(((key[0] ^ nonce) & 0xFFFF) + 1);
                    let recovered = if (key[1] & 1) == 1 { stored - delta } else { stored + delta };
                    assert_eq!(recovered.to_bits(), v.to_bits());
                }
                for &v in &[0.0, -0.0, 0.1, 0.25, -3.5, 1e-300, 1e300, 9_007_199_254_740_992.0, f64::INFINITY, f64::NEG_INFINITY, f64::NAN] {
                    assert!(guest_number_mask(v, &key, nonce).is_none());
                }
            }
        }
    }
}
