//! Encoded compiler templates and a retained native decoy graph.

use std::hint::black_box;

pub(crate) struct Sealed<const N: usize> {
    bytes: [u8; N],
    key: u64,
    stride: usize,
    offset: usize,
}

impl<const N: usize> Sealed<N> {
    pub(crate) const fn new(text: &str, key: u64) -> Self {
        assert!(text.len() == N);
        let mut bytes = [0; N];
        let stride = permutation_stride(N, key);
        let offset = if N == 0 {
            0
        } else {
            (key.rotate_left(17) as usize) % N
        };
        let mut slot = offset;
        let mut index = 0;
        while index < N {
            bytes[slot] = text.as_bytes()[index] ^ mask(key, index);
            slot = (slot + stride) % N;
            index += 1;
        }
        Self {
            bytes,
            key,
            stride,
            offset,
        }
    }

    // Keep the decoder out of its callers. The key barrier prevents LLVM from
    // replacing this loop with the plaintext template during LTO.
    #[inline(never)]
    pub(crate) fn reveal(&self) -> String {
        let key = black_box(self.key);
        let stride = black_box(self.stride);
        let mut slot = black_box(self.offset);
        let mut bytes = Vec::with_capacity(N);
        for index in 0..N {
            bytes.push(self.bytes[slot] ^ mask(key, index));
            slot = (slot + stride) % N;
        }
        String::from_utf8(bytes).expect("sealed template is UTF-8")
    }
}

const fn permutation_stride(len: usize, key: u64) -> usize {
    if len <= 2 {
        return 1;
    }
    let mut stride = (key as usize) % (len - 2) + 2;
    loop {
        let mut a = stride;
        let mut b = len;
        while b != 0 {
            let remainder = a % b;
            a = b;
            b = remainder;
        }
        if a == 1 {
            return stride;
        }
        stride += 1;
        if stride == len {
            stride = 2;
        }
    }
}

pub(crate) const fn text_key(text: &str) -> u64 {
    let mut key = 0xcbf2_9ce4_8422_2325u64;
    let mut index = 0;
    while index < text.len() {
        key = (key ^ text.as_bytes()[index] as u64).wrapping_mul(0x100000001b3);
        index += 1;
    }
    key ^ 0xa62b_8c51_3fd9_074e
}

macro_rules! sealed {
    ($text:literal) => {{
        const SOURCE: &str = $text;
        static TEMPLATE: $crate::native::Sealed<{ SOURCE.len() }> =
            $crate::native::Sealed::new(SOURCE, $crate::native::text_key(SOURCE));
        TEMPLATE.reveal()
    }};
}

pub(crate) use sealed;

const fn mask(key: u64, index: usize) -> u8 {
    let mut state = key.wrapping_add((index as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    state = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    state = (state ^ (state >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    (state ^ (state >> 31)) as u8
}

const BAIT_WORDS: usize = 512;

#[repr(C)]
struct Bait {
    magic: [u8; 16],
    version: u32,
    count: u32,
    words: [u64; BAIT_WORDS],
}

// A live reference in invoke keeps this read-only section through linker GC.
#[used]
#[cfg_attr(target_os = "windows", unsafe(link_section = ".lnxbait"))]
static BAIT: Bait = Bait {
    magic: *b"LNX.Native.Pass\0",
    version: 2,
    count: BAIT_WORDS as u32,
    words: bait_words(),
};

const fn bait_words() -> [u64; BAIT_WORDS] {
    let mut words = [0; BAIT_WORDS];
    let mut state = 0x6f84_190d_a537_b2ceu64;
    let mut index = 0;
    while index < words.len() {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        words[index] = mixed ^ (mixed >> 31);
        index += 1;
    }
    words
}

pub(crate) fn bait_gate(value: u64) -> bool {
    // Squares modulo 7 are 0, 1, 2, or 4. The product is at most 36.
    let residue = value % 7;
    black_box(residue * residue) % 7 == 6
}

#[inline(never)]
fn shadow_path(table: &Bait, mut value: u64) -> u64 {
    let mut cursor = value.rotate_left(13);
    for _ in 0..16 {
        let instruction = table.words[(cursor & (BAIT_WORDS - 1) as u64) as usize];
        value = match instruction & 3 {
            0 => value.wrapping_add(instruction).rotate_left(17),
            1 => value.wrapping_mul(instruction | 1) ^ cursor,
            2 => value.rotate_right(11).wrapping_sub(instruction),
            _ => (value ^ instruction).wrapping_add(cursor),
        };
        cursor = cursor.wrapping_add(instruction).rotate_left(7);
    }
    value
}

/// Route a compiler entry through an opaque function pointer. The decoy path
/// is unreachable for every input, and the real entry executes exactly once.
#[inline(never)]
pub(crate) fn invoke<A, T>(entry: fn(A) -> T, args: A) -> T {
    let table = black_box(&BAIT);
    let token = black_box(table.words[0]);
    if bait_gate(token) {
        black_box(shadow_path(table, token));
    }
    black_box(entry)(args)
}
