//! Build-time keys. Layout seeds are public and never supply production entropy.
use hkdf::Hkdf;
use sha2::Sha256;

pub(crate) struct BuildKeys {
    pub outer: [u32; 4],
    pub gate_key: [u8;16],
    pub vm2_key: [u8;16],
    pub constants: [u32; 4],
    constant_root: [u8;32],
    structure_key: [u8;16],
    structure_pad: [u32;4],
    inner_key: [u8;16],
    inner_pad: [u32;4],
    pub outer_nonce: u32,
    pub constant_nonce_mask: u32,
    pub build_id: [u8; 16],
    pub magic: [u8; 4],
    pub deterministic_test: bool,
}

impl BuildKeys {
    pub fn generate() -> Result<Self, String> {
        let mut root = [0u8; 32];
        getrandom::fill(&mut root).map_err(|e| format!("OS cryptographic randomness unavailable: {e}"))?;
        let keys = Self::derive(&root, false);
        root.fill(0);
        Ok(keys)
    }

    /// Only selected by the explicit CLI test option or unit-test fixtures.
    pub fn deterministic_test(seed: u64) -> Self {
        let mut root = [0u8; 32];
        root[..8].copy_from_slice(&seed.to_le_bytes());
        Self::derive(&root, true)
    }

    fn derive(root: &[u8; 32], deterministic_test: bool) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(b"LuinFuscator/build-keys/v1"), root);
        let expand = |label: &[u8], n: usize| {
            let mut out = vec![0u8; n];
            hk.expand(label, &mut out).expect("fixed HKDF output fits SHA-256 limits");
            out
        };
        let words = |label: &[u8]| {
            let mut bytes = expand(label, 16);
            let value = std::array::from_fn(|i| u32::from_le_bytes(bytes[i*4..i*4+4].try_into().unwrap()));
            bytes.fill(0);
            value
        };
        Self {
            outer: words(b"outer-payload/xtea-128"),
            gate_key: expand(b"three-vm/v1/unlock",16).try_into().unwrap(),
            vm2_key: expand(b"three-vm/v2/vm2-share",16).try_into().unwrap(),
            constants: words(b"constant-records/xtea-128"),
            constant_root: expand(b"constant-records/v2/prototype-root",32).try_into().unwrap(),
            structure_key: expand(b"vm-structure/secondary-key/v1",16).try_into().unwrap(),
            structure_pad: words(b"vm-structure/source-shares/v1"),
            inner_key: expand(b"vm-structure/inner-key/v2",16).try_into().unwrap(),
            inner_pad: words(b"vm-structure/inner-shares/v2"),
            outer_nonce: u32::from_le_bytes(expand(b"outer-payload/nonce",4).try_into().unwrap()),
            constant_nonce_mask: u32::from_le_bytes(expand(b"constant-records/nonce-bijection",4).try_into().unwrap()),
            build_id: expand(b"package/build-id",16).try_into().unwrap(),
            magic: expand(b"package/magic/v7",4).try_into().unwrap(),
            deterministic_test,
        }
    }

    pub fn bytes_to_words(bytes: &[u8; 16]) -> [u32; 4] {
        std::array::from_fn(|i| u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap()))
    }

    /// Combine two 16-byte keys (e.g. VM1 K1 and VM2 K2) via full 32-round XTEA mixing.
    /// Neither input alone reveals the combined 128-bit key.
    pub fn combine_keys(k1: &[u8; 16], k2: &[u8; 16]) -> [u32; 4] {
        let a = Self::bytes_to_words(k1);
        let b = Self::bytes_to_words(k2);
        let (w0, w1) = crate::emit::xtea_encrypt_block(a[0] ^ b[0], a[1] ^ b[1], &b);
        let (w2, w3) = crate::emit::xtea_encrypt_block(a[2] ^ b[2], a[3] ^ b[3], &a);
        [w0, w1, w2, w3]
    }

    /// Primary handoff words returned by VM1; VM3 combines these with its
    /// source-held secondary key before opening encrypted application data.
    pub fn vm3_outer_key(&self) -> [u32; 4] {
        Self::bytes_to_words(&self.gate_key)
    }

    pub fn structure_words(&self)->[u32;4] {Self::bytes_to_words(&self.structure_key)}
    pub fn structure_pad(&self)->[u32;4] {self.structure_pad}
    pub fn inner_words(&self)->[u32;4] {Self::bytes_to_words(&self.inner_key)}
    pub fn inner_pad(&self)->[u32;4] {self.inner_pad}
    pub fn inner_stage_key(&self)->[u32;4] {
        Self::combine_keys(&Self::words_to_bytes(self.vm3_cipher_key()),&self.inner_key)
    }
    /// Effective keys require both the normal primary material and VM source
    /// material. The source key is not a field in the serialized program.
    pub fn vm3_cipher_key(&self)->[u32;4] {Self::combine_keys(&self.gate_key,&self.structure_key)}
    pub fn vm1_cipher_key(&self)->[u32;4] {
        let primary=Self::words_to_bytes(self.outer);
        Self::combine_keys(&primary,&self.structure_key)
    }
    pub fn vm1_prototype_key(&self,proto:u32)->[u8;16] {
        Self::words_to_bytes(Self::combine_keys(&self.prototype_key(proto),&self.inner_key))
    }
    pub fn words_to_bytes(words:[u32;4])->[u8;16] {
        let mut bytes=[0;16];for (i,w) in words.iter().enumerate(){bytes[i*4..i*4+4].copy_from_slice(&w.to_le_bytes());}bytes
    }
    pub fn proto_data_key(&self,proto:u32)->[u32;4] {
        let key=self.proto_capsule_key(proto);
        let(a,b)=crate::emit::xtea_encrypt_block(0x5344_4331,0,&key);
        let(c,d)=crate::emit::xtea_encrypt_block(0x5344_4332,0,&key);
        [a,b,c,d]
    }

    /// Separate XTEA key domain for application environment names. Runtime
    /// derives the same words only after VM1 returns its numeric key.
    pub fn environment_key(&self, id: u32) -> [u32; 4] {
        let root = self.inner_stage_key();
        let (a,b) = crate::emit::xtea_encrypt_block(0x454e5631, id, &root);
        let (c,d) = crate::emit::xtea_encrypt_block(0x454e5632, id, &root);
        [a,b,c,d]
    }

    /// Build-time bytes for the numeric VM1 key bound to constant capsules.
    pub fn k12_mix(&self) -> [u8; 16] {
        Self::words_to_bytes(self.inner_stage_key())
    }

    pub fn bootstrap_import_key(&self,id:u32)->[u32;4] {
        let root=self.inner_words();
        let(a,b)=crate::emit::xtea_encrypt_block(0x4931_4d31,id,&root);
        let(c,d)=crate::emit::xtea_encrypt_block(0x4931_4d32,id,&root);
        [a,b,c,d]
    }

    /// Runtime block mask derived from the numeric VM1 key words.
    pub fn smc_key(&self) -> u32 {
        let w = self.vm3_cipher_key();
        w[0] ^ w[1] ^ w[2] ^ w[3]
    }

    /// Separate artwork domain; mirrored by the private post-VM1 decoder.
    pub fn artwork_key(&self)->[u32;4] {
        let root=self.vm3_cipher_key();
        let (a,b)=crate::emit::xtea_encrypt_block(0x41525431,self.outer_nonce,&root);
        let (c,d)=crate::emit::xtea_encrypt_block(0x41525432,self.outer_nonce,&root);
        [a,b,c,d]
    }

    /// Derive a 256-byte bijective S-Box and its inverse from VM1's numeric keys
    /// via full 32-round XTEA Fisher-Yates. Mirrored identically in BOOT.
    pub fn derive_sbox(root_words: &[u32; 4], domain: u32, nonce: u32) -> ([u8; 256], [u8; 256]) {
        let mut sbox: [u8; 256] = std::array::from_fn(|i| i as u8);
        let (k0, k1) = crate::emit::xtea_encrypt_block(domain, nonce, root_words);
        let (k2, k3) = crate::emit::xtea_encrypt_block(domain ^ 0x55aa_33cc, nonce, root_words);
        let dk = [k0, k1, k2, k3];
        let mut hi = 0u32;
        let mut blk = 0u32;
        for i in (1..=255usize).rev() {
            let r = if (255 - i) % 2 == 0 {
                let (lo, h) = crate::emit::xtea_encrypt_block(nonce ^ domain, blk, &dk);
                blk += 1;
                hi = h;
                lo
            } else {
                hi
            };
            let j = (r as usize) % (i + 1);
            sbox.swap(i, j);
        }
        let mut inv = [0u8; 256];
        for (i, &v) in sbox.iter().enumerate() {
            inv[v as usize] = i as u8;
        }
        (sbox, inv)
    }

    /// Dynamic 256-byte constant-byte S-Box (forward, inverse) derived from VM1 keys.
    pub fn const_sbox(&self) -> ([u8; 256], [u8; 256]) {
        Self::derive_sbox(&self.vm3_cipher_key(), 0x4353_4258, self.outer_nonce)
    }

    /// Dynamic 256-byte opcode S-Box (forward, inverse) derived from VM1 keys.
    pub fn opcode_sbox(&self) -> ([u8; 256], [u8; 256]) {
        Self::derive_sbox(&self.vm3_cipher_key(), 0x4f50_5342, self.outer_nonce)
    }

    /// Per-constant 128-bit key for booleans (SPECK64/128-CTR).
    pub fn boolean_key(&self, proto: u32, kid: u32) -> [u8; 16] {
        let hk = Hkdf::<Sha256>::new(Some(b"LuinFuscator/constant-bool/speck64-128/v1"), &self.constant_root);
        let mut info = self.build_id.to_vec();
        info.extend(proto.to_le_bytes());
        info.extend(kid.to_le_bytes());
        let mut out = [0u8; 16];
        hk.expand(&info, &mut out).unwrap();
        out
    }

    /// Per-constant 8-byte padding for encrypted booleans (indistinguishable in size from numbers).
    pub fn boolean_pad(&self, proto: u32, kid: u32) -> [u8; 8] {
        let hk = Hkdf::<Sha256>::new(Some(b"LuinFuscator/constant-bool-pad/v1"), &self.constant_root);
        let mut info = self.build_id.to_vec();
        info.extend(proto.to_le_bytes());
        info.extend(kid.to_le_bytes());
        let mut out = [0u8; 8];
        hk.expand(&info, &mut out).unwrap();
        out
    }

    /// Per-prototype wrapping key for use-site constant capsules, bound to (K1, K2).
    pub fn proto_capsule_wrap_raw(&self, proto: u32) -> [u8; 16] {
        self.code_domain(proto, b"use-site-key/v7-raw")
    }

    /// Effective capsule encryption key = combine(proto_wrap_raw, k12_mix).
    pub fn proto_capsule_key(&self, proto: u32) -> [u32; 4] {
        Self::combine_keys(&self.proto_capsule_wrap_raw(proto), &self.k12_mix())
    }

    pub fn prototype_key(&self,proto: u32) -> [u8;16] {
        let hk=Hkdf::<Sha256>::new(Some(b"LuinFuscator/prototype-constants/v2"),&self.constant_root);
        let mut context=self.build_id.to_vec();context.extend(proto.to_le_bytes());
        let mut cipher=[0u8;16];
        let mut label=b"cipher/xtea-128/".to_vec();label.extend(&context);hk.expand(&label,&mut cipher).unwrap();
        cipher
    }
    pub fn constant_key(&self,proto:u32,kid:u32)->[u8;16] {
        let hk=Hkdf::<Sha256>::new(Some(b"LuinFuscator/constant-site/v1"),&self.constant_root);
        let mut info=self.build_id.to_vec();info.extend(proto.to_le_bytes());info.extend(kid.to_le_bytes());
        let mut out=[0;16];hk.expand(&info,&mut out).unwrap();out
    }
    pub fn numeric_key(&self,proto:u32,kid:u32)->[u8;16] {
        let hk=Hkdf::<Sha256>::new(Some(b"LuinFuscator/constant-number/speck64-128/v1"),&self.constant_root);
        let mut info=self.build_id.to_vec();info.extend(proto.to_le_bytes());info.extend(kid.to_le_bytes());
        let mut out=[0;16];hk.expand(&info,&mut out).unwrap();out
    }
    pub fn code_domain(&self,proto:u32,label:&[u8])->[u8;16] {
        let hk=Hkdf::<Sha256>::new(Some(b"Luafur/context-code/v6"),&self.constant_root);
        let mut info=self.build_id.to_vec();info.extend(proto.to_le_bytes());info.extend(label);
        let mut out=[0;16];hk.expand(&info,&mut out).unwrap();out
    }
    pub fn constant_context(&self,proto:u32,kid:u32)->[u8;16] {
        let mut label=b"public-slot-identity/".to_vec();label.extend(kid.to_le_bytes());self.code_domain(proto,&label)
    }
    /// Separate from public layout randomness and all encryption-key domains.
    pub fn instruction_stream_seed(&self)->u32 {
        let hk=Hkdf::<Sha256>::new(Some(b"LuinFuscator/instruction-stream/v1"),&self.constant_root);
        let mut out=[0;4];hk.expand(&self.build_id,&mut out).unwrap();
        u32::from_le_bytes(out)|1
    }
    pub fn bootstrap_keys(&self)->Self {
        let hk=Hkdf::<Sha256>::new(Some(b"LuinFuscator/vm1/v1"),&self.constant_root);
        let mut root=[0;32];hk.expand(&self.build_id,&mut root).unwrap();let out=Self::derive(&root,self.deterministic_test);root.fill(0);out
    }
    pub fn masked(&self,key:&[u8;16])->[u8;16] {std::array::from_fn(|i|key[i]^self.gate_key[i])}
    pub fn outer_share(&self)->[u8;16] {
        let mut raw=[0;16];for i in 0..4 {raw[i*4..i*4+4].copy_from_slice(&self.outer[i].to_le_bytes());}self.masked(&raw)
    }

    /// Derive a VM1-specific bijective 256-byte S-Box directly from VM1's `outer` key
    /// and `outer_nonce` (mirrors VM1's runtime `BuildV1SBox` helper).
    pub fn vm1_sbox(&self, domain: u32) -> ([u8; 256], [u8; 256]) {
        Self::derive_sbox(&self.vm1_cipher_key(), domain, self.outer_nonce)
    }
}

/// GF(2^8) multiplication by x (AES polynomial 0x11b).
#[inline]
fn gf_xtime(a: u8) -> u8 {
    (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 }
}

/// Build the exact FIPS-197 AES S-Box dynamically (no static table signature).
pub fn aes_sbox() -> [u8; 256] {
    let mut s = [0u8; 256];
    s[0] = 0x63;
    let mut p: u8 = 1;
    let mut q: u8 = 1;
    loop {
        p ^= (p << 1) ^ if p & 0x80 != 0 { 0x1b } else { 0 };
        q ^= q << 1;
        q ^= q << 2;
        q ^= q << 4;
        if q & 0x80 != 0 {
            q ^= 0x09;
        }
        let x = q ^ q.rotate_left(1) ^ q.rotate_left(2) ^ q.rotate_left(3) ^ q.rotate_left(4) ^ 0x63;
        s[p as usize] = x;
        if p == 1 {
            break;
        }
    }
    s
}

/// Full 10-round FIPS-197 AES-128 block encryption (16-byte state, 16-byte key).
pub fn aes128_encrypt_block(input: &[u8; 16], key: &[u8; 16]) -> [u8; 16] {
    let sbox = aes_sbox();
    let mut rk = [0u8; 176];
    rk[..16].copy_from_slice(key);
    let mut rcon: u8 = 1;
    let mut i = 16;
    while i < 176 {
        let mut t = [rk[i - 4], rk[i - 3], rk[i - 2], rk[i - 1]];
        if i % 16 == 0 {
            t = [
                sbox[t[1] as usize] ^ rcon,
                sbox[t[2] as usize],
                sbox[t[3] as usize],
                sbox[t[0] as usize],
            ];
            rcon = gf_xtime(rcon);
        }
        for j in 0..4 {
            rk[i + j] = rk[i - 16 + j] ^ t[j];
        }
        i += 4;
    }

    let mut st = *input;
    for j in 0..16 {
        st[j] ^= rk[j];
    }
    for round in 1..=10 {
        for b in &mut st {
            *b = sbox[*b as usize];
        }
        // ShiftRows (column-major layout: st[col*4 + row])
        let tmp = st[1];
        st[1] = st[5];
        st[5] = st[9];
        st[9] = st[13];
        st[13] = tmp;

        st.swap(2, 10);
        st.swap(6, 14);

        let tmp = st[15];
        st[15] = st[11];
        st[11] = st[7];
        st[7] = st[3];
        st[3] = tmp;

        if round < 10 {
            for col in 0..4 {
                let c = col * 4;
                let (a0, a1, a2, a3) = (st[c], st[c + 1], st[c + 2], st[c + 3]);
                let t = a0 ^ a1 ^ a2 ^ a3;
                st[c] = a0 ^ t ^ gf_xtime(a0 ^ a1);
                st[c + 1] = a1 ^ t ^ gf_xtime(a1 ^ a2);
                st[c + 2] = a2 ^ t ^ gf_xtime(a2 ^ a3);
                st[c + 3] = a3 ^ t ^ gf_xtime(a3 ^ a0);
            }
        }
        let off = round * 16;
        for j in 0..16 {
            st[j] ^= rk[off + j];
        }
    }
    st
}

/// FIPS-197 AES-128-CTR stream cipher with domain-separated 128-bit counter block.
pub fn aes128_ctr(data: &[u8], key: &[u8; 16], nonce: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (blk, chunk) in data.chunks(16).enumerate() {
        let mut ctr = [0u8; 16];
        ctr[0..4].copy_from_slice(&nonce.to_le_bytes());
        ctr[4..8].copy_from_slice(&(blk as u32).to_le_bytes());
        ctr[8..12].copy_from_slice(&(nonce ^ 0x4145_5343).to_le_bytes());
        ctr[12..16].copy_from_slice(&((blk as u32) ^ 0x9e37_79b9).to_le_bytes());
        let ks = aes128_encrypt_block(&ctr, key);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    out
}

/// Emit pure-Luau lazy FIPS-197 AES-128-CTR single-block keystream helper:
/// - `fn_name(nil, nil, Ak0, Ak1, Ak2, Ak3)` returns the 176-byte expanded key schedule `Rk`.
/// - `fn_name(An, Blk, nil, nil, nil, nil, Rk, Out)` fills `Out[1..16]` for ONLY counter block `Blk`.
/// Never decrypts a whole string buffer at once; computes GF(2^8) AES S-Box lazily on first call.
pub fn aes128_ctr_luau(
    fn_name: &str,
    bxor_fn: &str,
    lsh_fn: &str,
    rsh_fn: &str,
    band_fn: &str,
    _ru8: &str,
    _wu8: &str,
) -> String {
    format!(
        "local AesS\n\
local function {fn_name}(An,Blk,Ak0,Ak1,Ak2,Ak3,Rk,Out)\n\
  if not AesS then\n\
    AesS={{[0]=99}}\n\
    local Ap,Aq=1,1\n\
    repeat\n\
      Ap={bxor_fn}(Ap,{lsh_fn}(Ap,1),Ap>=128 and 27 or 0)%256\n\
      Aq={bxor_fn}(Aq,{lsh_fn}(Aq,1))%256\n\
      Aq={bxor_fn}(Aq,{lsh_fn}(Aq,2))%256\n\
      Aq={bxor_fn}(Aq,{lsh_fn}(Aq,4))%256\n\
      if Aq>=128 then Aq={bxor_fn}(Aq,9) end\n\
      AesS[Ap]={bxor_fn}(Aq,(Aq*2+Aq//128)%256,(Aq*4+Aq//64)%256,(Aq*8+Aq//32)%256,(Aq*16+Aq//16)%256,99)\n\
    until Ap==1\n\
  end\n\
  if not Rk then\n\
    Rk={{}}\n\
    local Kw={{Ak0,Ak1,Ak2,Ak3}}\n\
    for I=0,3 do local W=Kw[I+1];Rk[I*4+1]={band_fn}(W,255);Rk[I*4+2]={band_fn}({rsh_fn}(W,8),255);Rk[I*4+3]={band_fn}({rsh_fn}(W,16),255);Rk[I*4+4]={band_fn}({rsh_fn}(W,24),255) end\n\
    local Rc=1\n\
    for I=16,172,4 do\n\
      local T0,T1,T2,T3=Rk[I-3],Rk[I-2],Rk[I-1],Rk[I]\n\
      if I%16==0 then\n\
        T0,T1,T2,T3={bxor_fn}(AesS[T1],Rc),AesS[T2],AesS[T3],AesS[T0]\n\
        Rc=Rc>=128 and {bxor_fn}((Rc*2)%256,27) or Rc*2\n\
      end\n\
      Rk[I+1]={bxor_fn}(Rk[I-15],T0);Rk[I+2]={bxor_fn}(Rk[I-14],T1);Rk[I+3]={bxor_fn}(Rk[I-13],T2);Rk[I+4]={bxor_fn}(Rk[I-12],T3)\n\
    end\n\
    return Rk\n\
  end\n\
  local N2={bxor_fn}(An,1095062339)\n\
  local B2={bxor_fn}(Blk,2654435769)\n\
  local Cw={{An,Blk,N2,B2}}\n\
  for I=0,3 do local W=Cw[I+1];Out[I*4+1]={bxor_fn}({band_fn}(W,255),Rk[I*4+1]);Out[I*4+2]={bxor_fn}({band_fn}({rsh_fn}(W,8),255),Rk[I*4+2]);Out[I*4+3]={bxor_fn}({band_fn}({rsh_fn}(W,16),255),Rk[I*4+3]);Out[I*4+4]={bxor_fn}({band_fn}({rsh_fn}(W,24),255),Rk[I*4+4]) end\n\
  for Rd=1,10 do\n\
    for J=1,16 do Out[J]=AesS[Out[J]] end\n\
    Out[2],Out[6],Out[10],Out[14]=Out[6],Out[10],Out[14],Out[2]\n\
    Out[3],Out[11]=Out[11],Out[3];Out[7],Out[15]=Out[15],Out[7]\n\
    Out[4],Out[8],Out[12],Out[16]=Out[16],Out[4],Out[8],Out[12]\n\
    if Rd<10 then\n\
      for Col=0,3 do\n\
        local C=Col*4+1\n\
        local A0,A1,A2,A3=Out[C],Out[C+1],Out[C+2],Out[C+3]\n\
        local T={bxor_fn}(A0,A1,A2,A3)\n\
        local D0={bxor_fn}(A0,A1);local D1={bxor_fn}(A1,A2);local D2={bxor_fn}(A2,A3);local D3={bxor_fn}(A3,A0)\n\
        Out[C]={bxor_fn}(A0,T,D0>=128 and {bxor_fn}((D0*2)%256,27) or D0*2)\n\
        Out[C+1]={bxor_fn}(A1,T,D1>=128 and {bxor_fn}((D1*2)%256,27) or D1*2)\n\
        Out[C+2]={bxor_fn}(A2,T,D2>=128 and {bxor_fn}((D2*2)%256,27) or D2*2)\n\
        Out[C+3]={bxor_fn}(A3,T,D3>=128 and {bxor_fn}((D3*2)%256,27) or D3*2)\n\
      end\n\
    end\n\
    local Off=Rd*16\n\
    for J=1,16 do Out[J]={bxor_fn}(Out[J],Rk[Off+J]) end\n\
  end\n\
end\n"
    )
}

impl Drop for BuildKeys {
    fn drop(&mut self) {
        self.outer.fill(0);
        self.gate_key.fill(0);
        self.vm2_key.fill(0);
        self.constants.fill(0);
        self.constant_root.fill(0);
        self.structure_key.fill(0);
        self.structure_pad.fill(0);
        self.inner_key.fill(0);
        self.inner_pad.fill(0);
    }
}

#[cfg(test)]
mod sbox_tests {
    use super::*;

    #[test]
    fn structure_binding_changes_cipher_domains_without_changing_primary_handoff() {
        let mut keys=BuildKeys::deterministic_test(42);
        let primary=keys.vm3_outer_key();let old_root=keys.vm3_cipher_key();
        let old_data=keys.proto_data_key(3);let old_boot=keys.vm1_prototype_key(3);
        let old_outer=keys.vm1_cipher_key();let old_env=keys.environment_key(7);
        assert_ne!(primary,old_root);
        assert_ne!(old_data,keys.proto_data_key(4));
        keys.structure_key[0]^=1;
        assert_eq!(primary,keys.vm3_outer_key());
        assert_ne!(old_root,keys.vm3_cipher_key());
        assert_ne!(old_data,keys.proto_data_key(3));
        assert_eq!(old_boot,keys.vm1_prototype_key(3));
        assert_ne!(old_outer,keys.vm1_cipher_key());
        assert_ne!(old_env,keys.environment_key(7));
        let plain=b"structure-bound payload";
        let ct=crate::emit::xtea_ctr(plain,&old_root,17);
        assert_eq!(crate::emit::xtea_ctr(&ct,&old_root,17),plain);
        assert_ne!(crate::emit::xtea_ctr(&ct,&primary,17),plain);
        assert_ne!(crate::emit::xtea_ctr(&ct,&keys.vm3_cipher_key(),17),plain);
    }

    #[test]
    fn inner_source_key_is_independent_of_captured_stage_handoffs() {
        let mut keys=BuildKeys::deterministic_test(42);
        let outer=keys.vm3_cipher_key();let boot_outer=keys.vm1_cipher_key();
        let wrap=keys.proto_capsule_key(3);let data=keys.proto_data_key(3);
        let imports=keys.environment_key(7);let boot_imports=keys.bootstrap_import_key(7);
        let bootstrap=keys.vm1_prototype_key(3);
        let legacy_wrap=BuildKeys::combine_keys(&keys.proto_capsule_wrap_raw(3),&BuildKeys::words_to_bytes(outer));
        assert_ne!(wrap,legacy_wrap);
        keys.inner_key[0]^=1;
        assert_eq!(outer,keys.vm3_cipher_key());assert_eq!(boot_outer,keys.vm1_cipher_key());
        assert_ne!(wrap,keys.proto_capsule_key(3));assert_ne!(data,keys.proto_data_key(3));
        assert_ne!(imports,keys.environment_key(7));assert_ne!(boot_imports,keys.bootstrap_import_key(7));
        assert_ne!(bootstrap,keys.vm1_prototype_key(3));
    }

    #[test]
    fn keyed_sboxes_are_bijective_domain_separated_and_key_sensitive() {
        let k1 = BuildKeys::deterministic_test(9023744658744808297);
        let k2 = BuildKeys::deterministic_test(42);
        let (cs1, ics1) = k1.const_sbox();
        let (os1, ios1) = k1.opcode_sbox();
        let (cs2, _) = k2.const_sbox();
        for i in 0..256usize {
            assert_eq!(ics1[cs1[i] as usize] as usize, i);
            assert_eq!(cs1[ics1[i] as usize] as usize, i);
            assert_eq!(ios1[os1[i] as usize] as usize, i);
            assert_eq!(os1[ios1[i] as usize] as usize, i);
        }
        assert_ne!(cs1, os1, "constant and opcode S-Boxes must use distinct domains");
        assert_ne!(cs1, cs2, "distinct builds must derive distinct S-Boxes");
        assert_ne!(cs1, std::array::from_fn::<u8, 256, _>(|i| i as u8));
    }

    #[test]
    fn aes128_matches_nist_fips197_appendix_b_and_roundtrips() {
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
            0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
        ];
        let pt: [u8; 16] = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d,
            0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34,
        ];
        let expected: [u8; 16] = [
            0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb,
            0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a, 0x0b, 0x32,
        ];
        assert_eq!(aes128_encrypt_block(&pt, &key), expected);
        let msg = b"Hello\0AES-128-CTR\xffUnicode\xe2\x9c\x93_long_message_over_32_bytes!!";
        let ct = aes128_ctr(msg, &key, 0x1234_5678);
        assert_ne!(&ct[..], &msg[..]);
        assert_eq!(aes128_ctr(&ct, &key, 0x1234_5678), msg);
    }

    #[test]
    fn luau_aes_matches_rust_counter_vectors() {
        let mut source=String::from("local X,L,R,A=bit32.bxor,bit32.lshift,bit32.rshift,bit32.band\n");
        source.push_str(&aes128_ctr_luau("Cipher","X","L","R","A","",""));
        for key in [[0u8;16],[255u8;16],std::array::from_fn(|i|(i*17)as u8)] {
            let words=BuildKeys::bytes_to_words(&key);
            source.push_str(&format!("do local schedule=Cipher(nil,nil,{},{},{},{});local out={{}}\n",words[0],words[1],words[2],words[3]));
            for nonce in [0u32,0x12345678,u32::MAX] {
                for block in [0u32,1,65535,u32::MAX] {
                    let mut counter=[0;16];
                    counter[..4].copy_from_slice(&nonce.to_le_bytes());counter[4..8].copy_from_slice(&block.to_le_bytes());
                    counter[8..12].copy_from_slice(&(nonce^0x41455343).to_le_bytes());counter[12..].copy_from_slice(&(block^0x9e3779b9).to_le_bytes());
                    let expected=aes128_encrypt_block(&counter,&key);
                    source.push_str(&format!("Cipher({nonce},{block},nil,nil,nil,nil,schedule,out);assert(string.char(table.unpack(out))=={})\n",crate::emit::lua_string(&expected)));
                }
            }
            source.push_str("for i=1,176 do schedule[i]=nil end;for i=1,16 do out[i]=nil end;end\n");
        }
        source.push_str("print('AES_CTR_VECTORS_OK')\n");
        crate::parser::parse(&source).unwrap();
        std::fs::create_dir_all("target/ac-profile").unwrap();
        std::fs::write("target/ac-profile/aes-vectors.luau",source).unwrap();
    }
}
