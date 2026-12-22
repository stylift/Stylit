//! Compact LZ4-block compressor (Rust) + `buffer`/`bit32` decompressor (Luau)
//! applied to VM1 and VM3 binary payloads BEFORE encryption so ciphertext stays
//! high-entropy while emitted file sizes drop dramatically.

const HASH_BITS: usize = 14;
const HASH_SIZE: usize = 1 << HASH_BITS;
const MIN_MATCH: usize = 4;
const MAX_DISTANCE: usize = 65535;

#[inline]
fn hash4(data: &[u8], pos: usize) -> usize {
    let v = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
    ((v.wrapping_mul(2654435761)) >> (32 - HASH_BITS)) as usize
}

/// Compress `src` into `[1, u32_le(orig_len), lz4_block...]` when smaller than
/// `src`, or `[0, src...]` when incompressible.
pub fn compress(src: &[u8]) -> Vec<u8> {
    let n = src.len();
    if n < 16 {
        let mut raw = Vec::with_capacity(n + 1);
        raw.push(0);
        raw.extend_from_slice(src);
        return raw;
    }
    let mut out = Vec::with_capacity(n + 16);
    out.push(1);
    out.extend_from_slice(&(n as u32).to_le_bytes());

    let mut table = vec![u32::MAX; HASH_SIZE];
    let mut anchor = 0usize;
    let mut ip = 0usize;
    let mflimit = n.saturating_sub(12);
    let match_limit = n.saturating_sub(5);

    while ip < mflimit {
        let h = hash4(src, ip);
        let ref_idx = table[h];
        table[h] = ip as u32;

        if ref_idx != u32::MAX {
            let r = ref_idx as usize;
            let dist = ip - r;
            if dist > 0
                && dist <= MAX_DISTANCE
                && src[r] == src[ip]
                && src[r + 1] == src[ip + 1]
                && src[r + 2] == src[ip + 2]
                && src[r + 3] == src[ip + 3]
            {
                let mut mlen = MIN_MATCH;
                while ip + mlen < match_limit && src[r + mlen] == src[ip + mlen] {
                    mlen += 1;
                }
                let lit_len = ip - anchor;
                let ml_code = mlen - MIN_MATCH;
                let tok = ((lit_len.min(15) << 4) | ml_code.min(15)) as u8;
                out.push(tok);
                if lit_len >= 15 {
                    let mut rem = lit_len - 15;
                    while rem >= 255 {
                        out.push(255);
                        rem -= 255;
                    }
                    out.push(rem as u8);
                }
                out.extend_from_slice(&src[anchor..ip]);
                out.extend_from_slice(&(dist as u16).to_le_bytes());
                if ml_code >= 15 {
                    let mut rem = ml_code - 15;
                    while rem >= 255 {
                        out.push(255);
                        rem -= 255;
                    }
                    out.push(rem as u8);
                }
                ip += mlen;
                anchor = ip;
                if ip < mflimit {
                    table[hash4(src, ip - 2)] = (ip - 2) as u32;
                }
                continue;
            }
        }
        ip += 1;
    }

    // Final literals-only sequence.
    let last_lits = n - anchor;
    let tok = (last_lits.min(15) << 4) as u8;
    out.push(tok);
    if last_lits >= 15 {
        let mut rem = last_lits - 15;
        while rem >= 255 {
            out.push(255);
            rem -= 255;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(&src[anchor..n]);

    if out.len() >= n + 1 {
        let mut raw = Vec::with_capacity(n + 1);
        raw.push(0);
        raw.extend_from_slice(src);
        raw
    } else {
        out
    }
}

/// Pure-Luau `buffer` + `bit32` LZ4-block decompressor (~480 bytes minified).
/// Parameterized by local helper names so both VM1 and VM3 can embed it cleanly.
pub fn luau_decompressor(
    fn_name: &str,
    blen: &str,
    ru8: &str,
    ru16: &str,
    ru32: &str,
    _wu8: &str,
    bcr: &str,
    bcopy: &str,
    bfill: &str,
    rsh: &str,
    band: &str,
) -> String {
    format!(
        "local function {fn_name}(src)\n\
  local slen={blen}(src);if slen<1 then return end\n\
  local fl={ru8}(src,0)\n\
  if fl==0 then local out={bcr}(slen-1);{bcopy}(out,0,src,1,slen-1);{bfill}(src,0,0);return out end\n\
  if fl~=1 or slen<5 then {bfill}(src,0,0);return end\n\
  local ulen={ru32}(src,1);if ulen>67108864 then {bfill}(src,0,0);return end\n\
  local out={bcr}(ulen);local ip,op=5,0\n\
  while ip<slen do\n\
    local tok={ru8}(src,ip);ip=ip+1\n\
    local ll={rsh}(tok,4)\n\
    if ll==15 then local b repeat if ip>=slen then {bfill}(out,0,0);{bfill}(src,0,0);return end;b={ru8}(src,ip);ip=ip+1;ll=ll+b until b~=255 end\n\
    if ll>0 then if ip+ll>slen or op+ll>ulen then {bfill}(out,0,0);{bfill}(src,0,0);return end;{bcopy}(out,op,src,ip,ll);ip=ip+ll;op=op+ll end\n\
    if ip>=slen then break end\n\
    if ip+2>slen then {bfill}(out,0,0);{bfill}(src,0,0);return end\n\
    local off={ru16}(src,ip);ip=ip+2;if off==0 or off>op then {bfill}(out,0,0);{bfill}(src,0,0);return end\n\
    local ml={band}(tok,15)+4\n\
    if ml==19 then local b repeat if ip>=slen then {bfill}(out,0,0);{bfill}(src,0,0);return end;b={ru8}(src,ip);ip=ip+1;ml=ml+b until b~=255 end\n\
    if op+ml>ulen then {bfill}(out,0,0);{bfill}(src,0,0);return end\n\
    local mp=op-off\n\
    if off>=ml then {bcopy}(out,op,out,mp,ml);op=op+ml\n\
    else {bcopy}(out,op,out,mp,off);local copied=off;while copied<ml do local step=ml-copied;if step>copied then step=copied end;{bcopy}(out,op+copied,out,op,step);copied=copied+step end;op=op+ml end\n\
  end\n\
  {bfill}(src,0,0);if op~=ulen then {bfill}(out,0,0);{bfill}(src,0,0);return end;return out\n\
end\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decompress_ref(src: &[u8]) -> Option<Vec<u8>> {
        let slen = src.len();
        if slen < 1 {
            return None;
        }
        match src[0] {
            0 => Some(src[1..].to_vec()),
            1 => {
                if slen < 5 {
                    return None;
                }
                let ulen = u32::from_le_bytes(src[1..5].try_into().unwrap()) as usize;
                let mut out = Vec::with_capacity(ulen);
                let mut ip = 5usize;
                while ip < slen {
                    let tok = src[ip];
                    ip += 1;
                    let mut ll = (tok >> 4) as usize;
                    if ll == 15 {
                        loop {
                            let b = *src.get(ip)?;
                            ip += 1;
                            ll += b as usize;
                            if b != 255 {
                                break;
                            }
                        }
                    }
                    if ll > 0 {
                        out.extend_from_slice(src.get(ip..ip + ll)?);
                        ip += ll;
                    }
                    if ip >= slen {
                        break;
                    }
                    let off = u16::from_le_bytes(src.get(ip..ip + 2)?.try_into().unwrap()) as usize;
                    ip += 2;
                    if off == 0 || off > out.len() {
                        return None;
                    }
                    let mut ml = (tok & 15) as usize + 4;
                    if ml == 19 {
                        loop {
                            let b = *src.get(ip)?;
                            ip += 1;
                            ml += b as usize;
                            if b != 255 {
                                break;
                            }
                        }
                    }
                    let mut mp = out.len() - off;
                    for _ in 0..ml {
                        let b = out[mp];
                        out.push(b);
                        mp += 1;
                    }
                }
                (out.len() == ulen).then_some(out)
            }
            _ => None,
        }
    }

    #[test]
    fn lz4_round_trips_empty_rle_structured_and_random_inputs() {
        let mut cases: Vec<Vec<u8>> = vec![
            vec![],
            vec![42],
            vec![0; 5000],
            b"the quick brown fox jumps over the lazy dog ".repeat(200),
            (0..4096u32).map(|i| ((i.wrapping_mul(2654435761)) >> 24) as u8).collect(),
        ];
        // Overlapping RLE + mixed literals + long match > 270 bytes.
        let mut mixed = Vec::new();
        for i in 0..20 {
            mixed.extend_from_slice(b"ABCD");
            mixed.extend_from_slice(&vec![(i as u8) ^ 0x55; 300]);
            mixed.extend_from_slice(&(0..40u8).collect::<Vec<_>>());
        }
        cases.push(mixed);
        for (idx, data) in cases.iter().enumerate() {
            let c = compress(data);
            let d = decompress_ref(&c).expect("decompression must succeed");
            assert_eq!(&d, data, "round-trip mismatch on case {idx}");
        }
        // Verify repetitive case actually compressed significantly.
        assert!(compress(&cases[2]).len() < 100);
        assert!(compress(&cases[3]).len() < cases[3].len() / 5);
        let mut fixture=String::from("local blen,ru8,ru16,ru32,wu8,bcr,bcopy,bfill,rsh,band=buffer.len,buffer.readu8,buffer.readu16,buffer.readu32,buffer.writeu8,buffer.create,buffer.copy,buffer.fill,bit32.rshift,bit32.band\n");
        fixture.push_str(&luau_decompressor("decode","blen","ru8","ru16","ru32","wu8","bcr","bcopy","bfill","rsh","band"));
        for data in &cases {
            fixture.push_str(&format!("do local src=buffer.fromstring({});local out=decode(src);assert(out and buffer.tostring(out)=={});assert(buffer.tostring(src)==string.rep('\\0',blen(src))) end\n",crate::emit::lua_string(&compress(data)),crate::emit::lua_string(data)));
        }
        // Short-period overlap exercises logarithmic copies at non-power-of-two
        // lengths. Malformed source/output bounds still fail before each copy.
        for period in [1,2,3,7,15,31] {
            for length in [19,20,31,32,33,257,65537] {
                let data=(0..length).map(|i|(i%period+31)as u8).collect::<Vec<_>>();
                fixture.push_str(&format!("do local out=decode(buffer.fromstring({}));assert(out and buffer.tostring(out)=={}) end\n",crate::emit::lua_string(&compress(&data)),crate::emit::lua_string(&data)));
            }
        }
        for bad in [vec![],vec![2],vec![1,10,0,0,0,0,0,0],vec![1,0,0,0,0,16,99]] {
            fixture.push_str(&format!("do local src=buffer.fromstring({});assert(decode(src)==nil);assert(buffer.tostring(src)==string.rep('\\0',blen(src))) end\n",crate::emit::lua_string(&bad)));
        }
        fixture.push_str("print('LZ4_BUFFER_OK')\n");
        crate::parser::parse(&fixture).unwrap();
        std::fs::create_dir_all("target/dex-fast").unwrap();
        std::fs::write("target/dex-fast/lz4.luau",fixture).unwrap();
    }
}
