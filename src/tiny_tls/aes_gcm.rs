//! AES-128-GCM (FIPS 197, NIST SP 800-38D), for TLS_AES_128_GCM_SHA256.
//!
//! The AES rounds and the 64-bit carry-less multiply that GHASH needs run on the CPU's own
//! instructions when it has them: AES-NI + PCLMULQDQ on x86/x86-64, the ARMv8 AES + PMULL
//! extensions on aarch64. Everything else (key schedule, counter blocks, GHASH reduction) is
//! shared plain Rust.
//!
//! Without those instructions a portable fallback is used. It is constant-time (the S-box is
//! computed by GF(2^8) inversion instead of looked up in a table, so there is no cache-timing
//! leak) but very slow, so callers should prefer ChaCha20 there; see [`hardware_available`].

/// Whether this CPU can run AES-128-GCM at full speed
pub fn hardware_available() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
            && std::arch::is_x86_feature_detected!("sse2")
    }
    #[cfg(target_arch = "aarch64")]
    {
        // Rust's "aes" feature on aarch64 covers both AESE/AESMC and PMULL
        std::arch::is_aarch64_feature_detected!("aes")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

pub struct Aes128Gcm {
    round_keys: [[u8; 16]; 11],
    /// GHASH key H = AES(K, 0^128), as a big-endian integer
    h: u128,
    hw: bool,
}

impl Aes128Gcm {
    pub fn new(key: &[u8; 16]) -> Self {
        Self::with_backend(key, hardware_available())
    }

    fn with_backend(key: &[u8; 16], hw: bool) -> Self {
        let mut gcm = Aes128Gcm {
            round_keys: expand_key(key),
            h: 0,
            hw,
        };
        // nonce 0 and counter 0 make the all-zero block, so this is AES(K, 0^128)
        let mut h = [0u8; 16];
        gcm.ctr(&[0; 12], 0, &mut h);
        gcm.h = u128::from_be_bytes(h);
        gcm
    }

    /// Encrypt `data` in place and return the tag
    pub fn seal(&self, nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
        self.ctr(nonce, 2, data);
        self.tag(nonce, aad, data)
    }

    /// Check the tag, then decrypt `data` in place. Returns false if the tag is wrong.
    pub fn open(&self, nonce: &[u8; 12], aad: &[u8], data: &mut [u8], tag: &[u8]) -> bool {
        let expected = self.tag(nonce, aad, data);
        let diff = expected
            .iter()
            .zip(tag)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if tag.len() != 16 || diff != 0 {
            return false;
        }
        self.ctr(nonce, 2, data);
        true
    }

    fn tag(&self, nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
        let mut y = 0u128;
        self.ghash(&mut y, aad);
        self.ghash(&mut y, ciphertext);
        let lens = ((aad.len() as u128 * 8) << 64) | (ciphertext.len() as u128 * 8);
        y = self.gf_mul(y ^ lens, self.h);
        // tag = GHASH ^ AES(K, J0), where J0 = nonce || 1
        let mut tag = y.to_be_bytes();
        self.ctr(nonce, 1, &mut tag);
        tag
    }

    /// Absorb `data`, zero-padded to whole blocks
    fn ghash(&self, y: &mut u128, data: &[u8]) {
        for chunk in data.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            *y = self.gf_mul(*y ^ u128::from_be_bytes(block), self.h);
        }
    }

    fn gf_mul(&self, a: u128, b: u128) -> u128 {
        if self.hw {
            // SAFETY: hw is only true when hardware_available() said the instructions exist
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            return unsafe { x86::gf_mul(a, b) };
            #[cfg(target_arch = "aarch64")]
            return unsafe { arm::gf_mul(a, b) };
        }
        gf_mul_with(a, b, clmul_soft)
    }

    /// XOR `data` with the keystream AES(K, nonce || counter), AES(K, nonce || counter+1), ...
    fn ctr(&self, nonce: &[u8; 12], counter: u32, data: &mut [u8]) {
        if self.hw {
            // SAFETY: hw is only true when hardware_available() said the instructions exist
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            return unsafe { x86::ctr(&self.round_keys, nonce, counter, data) };
            #[cfg(target_arch = "aarch64")]
            return unsafe { arm::ctr(&self.round_keys, nonce, counter, data) };
        }
        let mut counter = counter;
        for chunk in data.chunks_mut(16) {
            let ks = encrypt_block_soft(&self.round_keys, &counter_block(nonce, counter));
            for (d, k) in chunk.iter_mut().zip(ks) {
                *d ^= k;
            }
            counter = counter.wrapping_add(1);
        }
    }
}

fn counter_block(nonce: &[u8; 12], counter: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..12].copy_from_slice(nonce);
    b[12..].copy_from_slice(&counter.to_be_bytes());
    b
}

// ---------------------------------------------------------------------------------------------
// GHASH multiply, shared by every backend.
//
// A block is read as a big-endian u128, which puts GCM's first bit (the x^0 coefficient) at bit
// 127: the polynomial is stored bit-reflected. Carry-less multiplying two reflected 128-bit
// values gives the reflected 255-bit product one bit short, hence the shift left by one. The
// high half then holds x^0..x^127 and the low half x^128..x^255, which is folded back using
// x^128 = x^7 + x^2 + x + 1; in reflected form, multiplying by x^k is a shift right by k.

#[inline(always)]
fn gf_mul_with(a: u128, b: u128, clmul: impl Fn(u64, u64) -> u128) -> u128 {
    let (a1, a0) = ((a >> 64) as u64, a as u64);
    let (b1, b0) = ((b >> 64) as u64, b as u64);
    let lo = clmul(a0, b0);
    let hi = clmul(a1, b1);
    let mid = clmul(a1, b0) ^ clmul(a0, b1);
    let (hi, lo) = (hi ^ (mid >> 64), lo ^ (mid << 64));
    let (hi, lo) = ((hi << 1) | (lo >> 127), lo << 1);
    // the shifts by 1, 2 and 7 below push a few terms past x^127 again; they land here
    let overflow = (lo << 127) ^ (lo << 126) ^ (lo << 121);
    let fold = |v: u128| v ^ (v >> 1) ^ (v >> 2) ^ (v >> 7);
    hi ^ fold(lo) ^ fold(overflow)
}

/// Constant-time 64x64 -> 128-bit carry-less multiply
fn clmul_soft(a: u64, b: u64) -> u128 {
    let a = u128::from(a);
    let mut r = 0u128;
    for i in 0..64 {
        let mask = 0u128.wrapping_sub(u128::from((b >> i) & 1));
        r ^= (a << i) & mask;
    }
    r
}

// ---------------------------------------------------------------------------------------------
// Portable AES-128, constant-time. Also builds the key schedule for the hardware backends.

/// Constant-time multiply in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1
fn gf8_mul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    for _ in 0..8 {
        r ^= a & 0u8.wrapping_sub(b & 1);
        a = (a << 1) ^ (0x1b & 0u8.wrapping_sub(a >> 7));
        b >>= 1;
    }
    r
}

/// The AES S-box, computed (multiplicative inverse, then the affine map) instead of looked up
fn sbox(x: u8) -> u8 {
    // x^254 is the inverse of x in GF(2^8) (and maps 0 to 0)
    let mut inv = 1u8;
    for bit in (0..8).rev() {
        inv = gf8_mul(inv, inv);
        if (254u8 >> bit) & 1 == 1 {
            inv = gf8_mul(inv, x);
        }
    }
    inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63
}

fn expand_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    let mut w = [[0u8; 4]; 44];
    for (i, word) in key.chunks(4).enumerate() {
        w[i].copy_from_slice(word);
    }
    for i in 4..44 {
        let mut t = w[i - 1];
        if i % 4 == 0 {
            t = [sbox(t[1]), sbox(t[2]), sbox(t[3]), sbox(t[0])];
            t[0] ^= RCON[i / 4 - 1];
        }
        for j in 0..4 {
            w[i][j] = w[i - 4][j] ^ t[j];
        }
    }
    let mut rk = [[0u8; 16]; 11];
    for (r, round) in rk.iter_mut().enumerate() {
        for c in 0..4 {
            round[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
        }
    }
    rk
}

fn encrypt_block_soft(rk: &[[u8; 16]; 11], input: &[u8; 16]) -> [u8; 16] {
    let xtime = |x: u8| (x << 1) ^ (0x1b & 0u8.wrapping_sub(x >> 7));
    let mut s = *input;
    for (a, k) in s.iter_mut().zip(&rk[0]) {
        *a ^= k;
    }
    for (round, key) in rk.iter().enumerate().skip(1) {
        // SubBytes + ShiftRows; the state is column-major, byte r + 4c is row r, column c
        let mut t = [0u8; 16];
        for c in 0..4 {
            for r in 0..4 {
                t[r + 4 * c] = sbox(s[r + 4 * ((c + r) % 4)]);
            }
        }
        if round < 10 {
            for c in 0..4 {
                let col = [t[4 * c], t[4 * c + 1], t[4 * c + 2], t[4 * c + 3]];
                let all = col[0] ^ col[1] ^ col[2] ^ col[3];
                for r in 0..4 {
                    t[4 * c + r] = col[r] ^ all ^ xtime(col[r] ^ col[(r + 1) % 4]);
                }
            }
        }
        for (a, (b, k)) in s.iter_mut().zip(t.iter().zip(key)) {
            *a = b ^ k;
        }
    }
    s
}

// ---------------------------------------------------------------------------------------------

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod x86 {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    /// Blocks encrypted side by side, so the AES unit's pipeline stays full
    const LANES: usize = 8;

    #[target_feature(enable = "aes,sse2")]
    pub unsafe fn ctr(rk: &[[u8; 16]; 11], nonce: &[u8; 12], mut counter: u32, data: &mut [u8]) {
        // SAFETY: unaligned loads and stores of exactly 16 bytes from and to live arrays
        unsafe {
            let keys: [__m128i; 11] =
                std::array::from_fn(|i| _mm_loadu_si128(rk[i].as_ptr().cast()));
            for chunk in data.chunks_mut(16 * LANES) {
                let mut b: [__m128i; LANES] = std::array::from_fn(|i| {
                    let cb = super::counter_block(nonce, counter.wrapping_add(i as u32));
                    _mm_xor_si128(_mm_loadu_si128(cb.as_ptr().cast()), keys[0])
                });
                for key in &keys[1..10] {
                    for x in &mut b {
                        *x = _mm_aesenc_si128(*x, *key);
                    }
                }
                let mut ks = [0u8; 16 * LANES];
                for (i, x) in b.iter().enumerate() {
                    let last = _mm_aesenclast_si128(*x, keys[10]);
                    _mm_storeu_si128(ks[16 * i..].as_mut_ptr().cast(), last);
                }
                for (d, k) in chunk.iter_mut().zip(ks) {
                    *d ^= k;
                }
                counter = counter.wrapping_add(LANES as u32);
            }
        }
    }

    #[target_feature(enable = "pclmulqdq,sse2")]
    pub unsafe fn gf_mul(a: u128, b: u128) -> u128 {
        super::gf_mul_with(a, b, |x, y| {
            let r = _mm_clmulepi64_si128(
                _mm_set_epi64x(0, x as i64),
                _mm_set_epi64x(0, y as i64),
                0x00,
            );
            let mut out = [0u8; 16];
            // SAFETY: 16-byte unaligned store into a 16-byte array
            unsafe { _mm_storeu_si128(out.as_mut_ptr().cast(), r) };
            u128::from_le_bytes(out)
        })
    }
}

#[cfg(target_arch = "aarch64")]
mod arm {
    use std::arch::aarch64::*;

    const LANES: usize = 8;

    #[target_feature(enable = "aes,neon")]
    pub unsafe fn ctr(rk: &[[u8; 16]; 11], nonce: &[u8; 12], mut counter: u32, data: &mut [u8]) {
        // SAFETY: loads and stores of exactly 16 bytes from and to live arrays
        unsafe {
            let keys: [uint8x16_t; 11] = std::array::from_fn(|i| vld1q_u8(rk[i].as_ptr()));
            for chunk in data.chunks_mut(16 * LANES) {
                let mut b: [uint8x16_t; LANES] = std::array::from_fn(|i| {
                    let cb = super::counter_block(nonce, counter.wrapping_add(i as u32));
                    vld1q_u8(cb.as_ptr())
                });
                // AESE is AddRoundKey + SubBytes + ShiftRows, AESMC is MixColumns
                for key in &keys[..9] {
                    for x in &mut b {
                        *x = vaesmcq_u8(vaeseq_u8(*x, *key));
                    }
                }
                let mut ks = [0u8; 16 * LANES];
                for (i, x) in b.iter().enumerate() {
                    let last = veorq_u8(vaeseq_u8(*x, keys[9]), keys[10]);
                    vst1q_u8(ks[16 * i..].as_mut_ptr(), last);
                }
                for (d, k) in chunk.iter_mut().zip(ks) {
                    *d ^= k;
                }
                counter = counter.wrapping_add(LANES as u32);
            }
        }
    }

    #[target_feature(enable = "aes,neon")]
    pub unsafe fn gf_mul(a: u128, b: u128) -> u128 {
        super::gf_mul_with(a, b, |x, y| vmull_p64(x, y))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tiny_tls::tests::hex;

    fn backends() -> Vec<bool> {
        if hardware_available() {
            vec![false, true]
        } else {
            vec![false]
        }
    }

    #[test]
    fn fips197_block() {
        // FIPS 197 appendix C.1
        let key: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let pt: [u8; 16] = hex("00112233445566778899aabbccddeeff").try_into().unwrap();
        let ct = encrypt_block_soft(&expand_key(&key), &pt);
        assert_eq!(ct.to_vec(), hex("69c4e0d86a7b0430d8cdb78070b4c55a"));
    }

    #[test]
    fn sbox_known_values() {
        assert_eq!(sbox(0x00), 0x63);
        assert_eq!(sbox(0x01), 0x7c);
        assert_eq!(sbox(0x53), 0xed);
        assert_eq!(sbox(0xff), 0x16);
    }

    /// The AES-128 test cases 1-4 from McGrew & Viega's GCM specification
    #[test]
    fn gcm_spec_vectors() {
        let k3 = "feffe9928665731c6d6a8f9467308308";
        let p3 = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
                  1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255";
        let c3 = "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
                  21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985";
        let cases: [(&str, &str, &str, &str, &str, &str); 4] = [
            (
                "00000000000000000000000000000000",
                "000000000000000000000000",
                "",
                "",
                "",
                "58e2fccefa7e3061367f1d57a4e7455a",
            ),
            (
                "00000000000000000000000000000000",
                "000000000000000000000000",
                "",
                "00000000000000000000000000000000",
                "0388dace60b6a392f328c2b971b2fe78",
                "ab6e47d42cec13bdf53a67b21257bddf",
            ),
            (
                k3,
                "cafebabefacedbaddecaf888",
                "",
                p3,
                c3,
                "4d5c2af327cd64a62cf35abd2ba6fab4",
            ),
            (
                k3,
                "cafebabefacedbaddecaf888",
                "feedfacedeadbeeffeedfacedeadbeefabaddad2",
                &p3[..120],
                &c3[..120],
                "5bc94fbc3221a5db94fae95ae7121a47",
            ),
        ];
        for hw in backends() {
            for (i, (k, iv, aad, p, c, t)) in cases.iter().enumerate() {
                let key: [u8; 16] = hex(k).try_into().unwrap();
                let nonce: [u8; 12] = hex(iv).try_into().unwrap();
                let gcm = Aes128Gcm::with_backend(&key, hw);
                let mut data = hex(p);
                let tag = gcm.seal(&nonce, &hex(aad), &mut data);
                assert_eq!(data, hex(c), "case {} ciphertext, hw={hw}", i + 1);
                assert_eq!(tag.to_vec(), hex(t), "case {} tag, hw={hw}", i + 1);
                assert!(gcm.open(&nonce, &hex(aad), &mut data, &tag));
                assert_eq!(data, hex(p), "case {} decrypt, hw={hw}", i + 1);
                let mut bad = tag;
                bad[0] ^= 1;
                assert!(!gcm.open(&nonce, &hex(aad), &mut data.clone(), &bad));
            }
        }
    }

    /// Hardware and portable backends must agree on every length, across the 8-block batches
    #[test]
    fn hardware_matches_portable() {
        if !hardware_available() {
            return;
        }
        let key = [0x42u8; 16];
        let nonce = [7u8; 12];
        let soft = Aes128Gcm::with_backend(&key, false);
        let hard = Aes128Gcm::with_backend(&key, true);
        assert_eq!(soft.h, hard.h);
        let mut x = 0x1234_5678_9abc_def0u64;
        for len in (0..300).chain([1023, 1024, 1025, 16384]) {
            let data: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x as u8
                })
                .collect();
            let (mut a, mut b) = (data.clone(), data.clone());
            let ta = soft.seal(&nonce, &data[..len.min(13)], &mut a);
            let tb = hard.seal(&nonce, &data[..len.min(13)], &mut b);
            assert_eq!(a, b, "len {len}");
            assert_eq!(ta, tb, "len {len}");
        }
        for (a, b) in [
            (0u64, 0u64),
            (u64::MAX, u64::MAX),
            (0x8000_0000_0000_0001, 3),
        ] {
            assert_eq!(
                gf_mul_with(u128::from(a) << 64 | 5, u128::from(b), clmul_soft),
                hard.gf_mul(u128::from(a) << 64 | 5, u128::from(b))
            );
        }
    }
}
