//! X25519 key exchange (RFC 7748), field arithmetic mod 2^255 - 19 with five 51-bit limbs

type Fe = [u64; 5];
const MASK: u64 = (1 << 51) - 1;

fn from_bytes(b: &[u8; 32]) -> Fe {
    let load = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().expect("8 bytes"));
    [
        load(0) & MASK,
        (load(6) >> 3) & MASK,
        (load(12) >> 6) & MASK,
        (load(19) >> 1) & MASK,
        (load(24) >> 12) & MASK, // also drops the top bit, as RFC 7748 requires
    ]
}

/// Carry so every limb is just over 51 bits at most
fn weak_reduce(a: Fe) -> Fe {
    let c = a.map(|x| x >> 51);
    [
        (a[0] & MASK) + c[4] * 19,
        (a[1] & MASK) + c[0],
        (a[2] & MASK) + c[1],
        (a[3] & MASK) + c[2],
        (a[4] & MASK) + c[3],
    ]
}

fn to_bytes(a: &Fe) -> [u8; 32] {
    let mut l = weak_reduce(*a);
    // q = 1 if l >= p, found by checking whether l + 19 overflows 2^255
    let mut q = (l[0] + 19) >> 51;
    q = (l[1] + q) >> 51;
    q = (l[2] + q) >> 51;
    q = (l[3] + q) >> 51;
    q = (l[4] + q) >> 51;
    l[0] += 19 * q;
    l[1] += l[0] >> 51;
    l[0] &= MASK;
    l[2] += l[1] >> 51;
    l[1] &= MASK;
    l[3] += l[2] >> 51;
    l[2] &= MASK;
    l[4] += l[3] >> 51;
    l[3] &= MASK;
    l[4] &= MASK;

    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&(l[0] | (l[1] << 51)).to_le_bytes());
    out[8..16].copy_from_slice(&((l[1] >> 13) | (l[2] << 38)).to_le_bytes());
    out[16..24].copy_from_slice(&((l[2] >> 26) | (l[3] << 25)).to_le_bytes());
    out[24..32].copy_from_slice(&((l[3] >> 39) | (l[4] << 12)).to_le_bytes());
    out
}

fn add(a: &Fe, b: &Fe) -> Fe {
    [
        a[0] + b[0],
        a[1] + b[1],
        a[2] + b[2],
        a[3] + b[3],
        a[4] + b[4],
    ]
}

fn sub(a: &Fe, b: &Fe) -> Fe {
    // add 16p first so no limb goes negative
    weak_reduce([
        (a[0] + 36028797018963664) - b[0],
        (a[1] + 36028797018963952) - b[1],
        (a[2] + 36028797018963952) - b[2],
        (a[3] + 36028797018963952) - b[3],
        (a[4] + 36028797018963952) - b[4],
    ])
}

fn mul(a: &Fe, b: &Fe) -> Fe {
    let m = |x: u64, y: u64| (x as u128) * (y as u128);
    let (b1, b2, b3, b4) = (b[1] * 19, b[2] * 19, b[3] * 19, b[4] * 19);
    let c0 = m(a[0], b[0]) + m(a[4], b1) + m(a[3], b2) + m(a[2], b3) + m(a[1], b4);
    let mut c1 = m(a[1], b[0]) + m(a[0], b[1]) + m(a[4], b2) + m(a[3], b3) + m(a[2], b4);
    let mut c2 = m(a[2], b[0]) + m(a[1], b[1]) + m(a[0], b[2]) + m(a[4], b3) + m(a[3], b4);
    let mut c3 = m(a[3], b[0]) + m(a[2], b[1]) + m(a[1], b[2]) + m(a[0], b[3]) + m(a[4], b4);
    let mut c4 = m(a[4], b[0]) + m(a[3], b[1]) + m(a[2], b[2]) + m(a[1], b[3]) + m(a[0], b[4]);

    c1 += c0 >> 51;
    c2 += c1 >> 51;
    c3 += c2 >> 51;
    c4 += c3 >> 51;
    let mut out = [
        (c0 as u64) & MASK,
        (c1 as u64) & MASK,
        (c2 as u64) & MASK,
        (c3 as u64) & MASK,
        (c4 as u64) & MASK,
    ];
    out[0] += ((c4 >> 51) as u64) * 19;
    out[1] += out[0] >> 51;
    out[0] &= MASK;
    out
}

fn square(a: &Fe) -> Fe {
    mul(a, a)
}

/// a^(p-2) = 1/a. p - 2 = 2^255 - 21: every bit from 0 to 254 is set except bits 2 and 4.
fn invert(a: &Fe) -> Fe {
    let mut r: Fe = [1, 0, 0, 0, 0];
    for bit in (0..255).rev() {
        r = square(&r);
        if bit != 2 && bit != 4 {
            r = mul(&r, a);
        }
    }
    r
}

fn cswap(swap: u64, a: &mut Fe, b: &mut Fe) {
    let mask = 0u64.wrapping_sub(swap);
    for i in 0..5 {
        let t = mask & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
    }
}

/// Scalar multiplication on the Montgomery curve: returns scalar * u
pub fn x25519(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let x1 = from_bytes(u);
    let a24: Fe = [121665, 0, 0, 0, 0];
    let (mut x2, mut z2): (Fe, Fe) = ([1, 0, 0, 0, 0], [0; 5]);
    let (mut x3, mut z3): (Fe, Fe) = (x1, [1, 0, 0, 0, 0]);
    let mut swap = 0u64;

    for t in (0..255).rev() {
        let bit = ((k[t / 8] >> (t % 8)) & 1) as u64;
        swap ^= bit;
        cswap(swap, &mut x2, &mut x3);
        cswap(swap, &mut z2, &mut z3);
        swap = bit;

        let a = add(&x2, &z2);
        let aa = square(&a);
        let b = sub(&x2, &z2);
        let bb = square(&b);
        let e = sub(&aa, &bb);
        let c = add(&x3, &z3);
        let d = sub(&x3, &z3);
        let da = mul(&d, &a);
        let cb = mul(&c, &b);
        x3 = square(&add(&da, &cb));
        z3 = mul(&x1, &square(&sub(&da, &cb)));
        x2 = mul(&aa, &bb);
        z2 = mul(&e, &add(&aa, &mul(&a24, &e)));
    }
    cswap(swap, &mut x2, &mut x3);
    cswap(swap, &mut z2, &mut z3);

    to_bytes(&mul(&x2, &invert(&z2)))
}

pub fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(secret, &base)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tiny_tls::tests::hex32;

    #[test]
    fn rfc7748_scalar_mult() {
        let k = hex32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u = hex32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let out = hex32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
        assert_eq!(x25519(&k, &u), out);
    }

    #[test]
    fn rfc7748_diffie_hellman() {
        let a = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let b = hex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let a_pub = public_key(&a);
        let b_pub = public_key(&b);
        assert_eq!(
            a_pub,
            hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        assert_eq!(
            b_pub,
            hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        );
        let shared = hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(x25519(&a, &b_pub), shared);
        assert_eq!(x25519(&b, &a_pub), shared);
    }

    #[test]
    fn rfc7748_iterated_1000() {
        let mut k = [0u8; 32];
        k[0] = 9;
        let mut u = k;
        for _ in 0..1000 {
            let next = x25519(&k, &u);
            u = k;
            k = next;
        }
        assert_eq!(
            k,
            hex32("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
        );
    }
}
