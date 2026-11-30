// X25519 (RFC 7748) in tl0: the ephemeral key exchange of commonware-
// stream's handshake (commonware-cryptography handshake::sake uses
// x25519-dalek; it rejects an all-zero shared secret as non-contributory).
//
// Build: crypto/x25519.tl YOURS.tl (needs nothing else).
// API (arena addresses; scalar and result secret):
//   x25519(out, scalar, u)    out[0..32] = X25519(scalar, u): scalar clamped,
//                             u's top bit masked, non-canonical u accepted
//                             (reduced mod p) as RFC 7748 asks. Returns 1
//                             when the result is all zero (a low-order u:
//                             reject it, as commonware does), else 0; the
//                             zero check is constant time.
//   x25519_base(out, scalar)  the same with u = 9 (the public key).
//
// Field 2^255 - 19 in ten limbs of 26 and 25 bits (radix 2^25.5, as ref10)
// held unsigned in u64: tl0 has no 64x64 high multiply, and these limbs keep
// every product sum below 2^63. Elements live in x2_f in slots of ten
// limbs; the ct_ field ops take public slot numbers. After every op each
// limb is below 2^26 (limb 1 below 2^25 + 2^18). The checker proves the
// bounds: x2_f is @range(2^27 - 1) and x2_t (an op's unreduced limbs,
// which ct_x2_carry carries into a slot) @range(2^63 - 1); a mul's folded
// columns are at most 172 products below 2^55 each (< 2^62.5), and sub
// adds 8p limb-wise so it never goes negative.
// The ladder is the RFC's: 255 steps, one constant-time conditional swap
// per step (mask from the scalar bit), inversion by Fermat's fixed chain.
// Every ct_ function passes ctlint.

const X2_M26 = 67108863;
const X2_M25 = 33554431;
const X2_NSLOT = 24;
// Bounds the checker proves at every store: limbs of a slot (2^27 - 1),
// unreduced limbs before a carry (2^63 - 1).
const X2_RF = 134217727;
const X2_RT = 9223372036854775807;

// slots: 0 x1, 1 x2, 2 z2, 3 x3, 4 z3, 5 a, 6 aa, 7 b, 8 bb, 9 e, 10 c,
// 11 d, 12 da, 13 cb, 14 t, 15..21 inversion temporaries, 22 out
@range(X2_RF) var x2_f: [u64; 240];
@range(X2_RT) var x2_t: [u64; 10];
var x2_k: [u8; 32];
var x2_o: [u8; 32];

// Limb i's width: 26 for even i, 25 for odd.
// ct-public: i
@total fn ct_x2_w(i: u64) -> u64 {
    return 26 - (i & 1);
}

// Carry the unreduced limbs in x2_t[0..10] (each at most X2_RT) into slot
// d, limbs below 2^26 (limb 1 below 2^25 + 2^18). Straight-line, the carry
// in locals, so the interval prover follows every sum.
// ct-public: d
@pre(d < X2_NSLOT)
fn ct_x2_carry(d: u64) -> u64 {
    let b = d * 10;
    let v = x2_t[0];
    let l0 = v & X2_M26;
    let c = v >> 26;
    v = x2_t[1] + c;
    let l1 = v & X2_M25;
    c = v >> 25;
    v = x2_t[2] + c;
    x2_f[b + 2] = v & X2_M26;
    c = v >> 26;
    v = x2_t[3] + c;
    x2_f[b + 3] = v & X2_M25;
    c = v >> 25;
    v = x2_t[4] + c;
    x2_f[b + 4] = v & X2_M26;
    c = v >> 26;
    v = x2_t[5] + c;
    x2_f[b + 5] = v & X2_M25;
    c = v >> 25;
    v = x2_t[6] + c;
    x2_f[b + 6] = v & X2_M26;
    c = v >> 26;
    v = x2_t[7] + c;
    x2_f[b + 7] = v & X2_M25;
    c = v >> 25;
    v = x2_t[8] + c;
    x2_f[b + 8] = v & X2_M26;
    c = v >> 26;
    v = x2_t[9] + c;
    x2_f[b + 9] = v & X2_M25;
    c = v >> 25;
    l0 = l0 + 19 * c;
    x2_f[b] = l0 & X2_M26;
    x2_f[b + 1] = l1 + (l0 >> 26);
    return 0;
}

// ct-public: d a b
@pre(d < X2_NSLOT && a < X2_NSLOT && b < X2_NSLOT)
fn ct_x2_add(d: u64, a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 10 fuel 10 {
        x2_t[i] = x2_f[a * 10 + i] + x2_f[b * 10 + i];
        i = i + 1;
    }
    return ct_x2_carry(d);
}

// d = a + 8p - b (8p limb-wise: 8 * (2^26 - 19), 8 * (2^25 - 1), ...; each
// at least 2^28 - 152, above X2_RF, so it never goes negative).
// ct-public: d a b
@pre(d < X2_NSLOT && a < X2_NSLOT && b < X2_NSLOT)
fn ct_x2_sub(d: u64, a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 10 fuel 10 {
        let p8 = 8 * ((1 << ct_x2_w(i)) - 1) - 144 * (1 - ((i + 15) >> 4));
        x2_t[i] = x2_f[a * 10 + i] + p8 - x2_f[b * 10 + i];
        i = i + 1;
    }
    return ct_x2_carry(d);
}

// d = a * b (d may be a or b): the 10 x 10 schoolbook columns unrolled
// (odd times odd limbs carry an extra factor 2, radix 2^25.5), columns 10..18
// folded into 0..8 with *19, into x2_t, then carried into d.
// ct-public: d a b
@pre(d < X2_NSLOT && a < X2_NSLOT && b < X2_NSLOT)
fn ct_x2_mul(d: u64, a: u64, b: u64) -> u64 {
    let pa = a * 10;
    let pb = b * 10;
    let a0 = x2_f[pa];
    let a1 = x2_f[pa + 1];
    let a2 = x2_f[pa + 2];
    let a3 = x2_f[pa + 3];
    let a4 = x2_f[pa + 4];
    let a5 = x2_f[pa + 5];
    let a6 = x2_f[pa + 6];
    let a7 = x2_f[pa + 7];
    let a8 = x2_f[pa + 8];
    let a9 = x2_f[pa + 9];
    let a1d = a1 * 2;
    let a3d = a3 * 2;
    let a5d = a5 * 2;
    let a7d = a7 * 2;
    let a9d = a9 * 2;
    let b0 = x2_f[pb];
    let b1 = x2_f[pb + 1];
    let b2 = x2_f[pb + 2];
    let b3 = x2_f[pb + 3];
    let b4 = x2_f[pb + 4];
    let b5 = x2_f[pb + 5];
    let b6 = x2_f[pb + 6];
    let b7 = x2_f[pb + 7];
    let b8 = x2_f[pb + 8];
    let b9 = x2_f[pb + 9];
    let h0 = a1d * b9 + a2 * b8 + a3d * b7 + a4 * b6 + a5d * b5 + a6 * b4 + a7d * b3 + a8 * b2 + a9d * b1;
    x2_t[0] = a0 * b0 + 19 * h0;
    let h1 = a2 * b9 + a3 * b8 + a4 * b7 + a5 * b6 + a6 * b5 + a7 * b4 + a8 * b3 + a9 * b2;
    x2_t[1] = a0 * b1 + a1 * b0 + 19 * h1;
    let h2 = a3d * b9 + a4 * b8 + a5d * b7 + a6 * b6 + a7d * b5 + a8 * b4 + a9d * b3;
    x2_t[2] = a0 * b2 + a1d * b1 + a2 * b0 + 19 * h2;
    let h3 = a4 * b9 + a5 * b8 + a6 * b7 + a7 * b6 + a8 * b5 + a9 * b4;
    x2_t[3] = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + 19 * h3;
    let h4 = a5d * b9 + a6 * b8 + a7d * b7 + a8 * b6 + a9d * b5;
    x2_t[4] = a0 * b4 + a1d * b3 + a2 * b2 + a3d * b1 + a4 * b0 + 19 * h4;
    let h5 = a6 * b9 + a7 * b8 + a8 * b7 + a9 * b6;
    x2_t[5] = a0 * b5 + a1 * b4 + a2 * b3 + a3 * b2 + a4 * b1 + a5 * b0 + 19 * h5;
    let h6 = a7d * b9 + a8 * b8 + a9d * b7;
    x2_t[6] = a0 * b6 + a1d * b5 + a2 * b4 + a3d * b3 + a4 * b2 + a5d * b1 + a6 * b0 + 19 * h6;
    let h7 = a8 * b9 + a9 * b8;
    x2_t[7] = a0 * b7 + a1 * b6 + a2 * b5 + a3 * b4 + a4 * b3 + a5 * b2 + a6 * b1 + a7 * b0 + 19 * h7;
    let h8 = a9d * b9;
    x2_t[8] = a0 * b8 + a1d * b7 + a2 * b6 + a3d * b5 + a4 * b4 + a5d * b3 + a6 * b2 + a7d * b1 + a8 * b0 + 19 * h8;
    x2_t[9] = a0 * b9 + a1 * b8 + a2 * b7 + a3 * b6 + a4 * b5 + a5 * b4 + a6 * b3 + a7 * b2 + a8 * b1 + a9 * b0;
    return ct_x2_carry(d);
}

// d = a * 121665 (a24 = (486662 - 2) / 4).
// ct-public: d a
@pre(d < X2_NSLOT && a < X2_NSLOT)
fn ct_x2_mul_a24(d: u64, a: u64) -> u64 {
    let i = 0;
    while i < 10 fuel 10 {
        x2_t[i] = x2_f[a * 10 + i] * 121665;
        i = i + 1;
    }
    return ct_x2_carry(d);
}

// d = a^(2^n) (n >= 1).
// ct-public: d a n
@pre(d < X2_NSLOT && a < X2_NSLOT && n <= 255)
fn ct_x2_sqn(d: u64, a: u64, n: u64) -> u64 {
    ct_x2_mul(d, a, a);
    let i = 1;
    while i < n fuel 255 {
        ct_x2_mul(d, d, d);
        i = i + 1;
    }
    return 0;
}

// ct-public: d a
@pre(d < X2_NSLOT && a < X2_NSLOT)
fn ct_x2_copy(d: u64, a: u64) -> u64 {
    let i = 0;
    while i < 10 fuel 10 {
        x2_f[d * 10 + i] = x2_f[a * 10 + i];
        i = i + 1;
    }
    return 0;
}

// d = a^(p - 2) = 1/a (0 for a = 0), the ref10 chain: 254 squarings, 11
// multiplications. Uses slots 15..21.
// ct-public: d a
@pre(d < X2_NSLOT && a < X2_NSLOT)
fn ct_x2_inv(d: u64, a: u64) -> u64 {
    ct_x2_sqn(15, a, 1);
    ct_x2_sqn(16, 15, 2);
    ct_x2_mul(16, 16, a);
    ct_x2_mul(15, 16, 15);
    ct_x2_sqn(17, 15, 1);
    ct_x2_mul(16, 17, 16);
    ct_x2_sqn(17, 16, 5);
    ct_x2_mul(16, 17, 16);
    ct_x2_sqn(17, 16, 10);
    ct_x2_mul(17, 17, 16);
    ct_x2_sqn(18, 17, 20);
    ct_x2_mul(17, 18, 17);
    ct_x2_sqn(17, 17, 10);
    ct_x2_mul(16, 17, 16);
    ct_x2_sqn(17, 16, 50);
    ct_x2_mul(17, 17, 16);
    ct_x2_sqn(18, 17, 100);
    ct_x2_mul(17, 18, 17);
    ct_x2_sqn(17, 17, 50);
    ct_x2_mul(16, 17, 16);
    ct_x2_sqn(16, 16, 5);
    ct_x2_mul(d, 16, 15);
    return 0;
}

// Swap slots a and b when bit is 1, in constant time.
// ct-public: a b
@pre(a < X2_NSLOT && b < X2_NSLOT)
fn ct_x2_cswap(bit: u64, a: u64, b: u64) -> u64 {
    let m = wsub(0, bit);
    let i = 0;
    while i < 10 fuel 10 {
        let x = x2_f[a * 10 + i];
        let y = x2_f[b * 10 + i];
        let t = m & (x ^ y);
        x2_f[a * 10 + i] = x ^ t;
        x2_f[b * 10 + i] = y ^ t;
        i = i + 1;
    }
    return 0;
}

// Little-endian 64-bit word from the 8 bytes at a.
// ct-public: a
@span(a, 8)
fn ct_x2_le64(a: u64) -> u64 {
    let v = 0;
    let i = 0;
    while i < 8 fuel 8 {
        v = v | (load8(a + i) << (8 * i));
        i = i + 1;
    }
    return v;
}

// Slot d from the 32 bytes at a, bit 255 ignored.
// ct-public: d a
@pre(d < X2_NSLOT)
@span(a, 32)
fn ct_x2_frombytes(d: u64, a: u64) -> u64 {
    let w0 = ct_x2_le64(a);
    let w1 = ct_x2_le64(a + 8);
    let w2 = ct_x2_le64(a + 16);
    let w3 = ct_x2_le64(a + 24);
    let b = d * 10;
    x2_f[b] = w0 & X2_M26;
    x2_f[b + 1] = (w0 >> 26) & X2_M25;
    x2_f[b + 2] = ((w0 >> 51) | ((w1 & 8191) << 13)) & X2_M26;
    x2_f[b + 3] = (w1 >> 13) & X2_M25;
    x2_f[b + 4] = (w1 >> 38) & X2_M26;
    x2_f[b + 5] = w2 & X2_M25;
    x2_f[b + 6] = (w2 >> 25) & X2_M26;
    x2_f[b + 7] = ((w2 >> 51) | ((w3 & 4095) << 13)) & X2_M25;
    x2_f[b + 8] = (w3 >> 12) & X2_M26;
    x2_f[b + 9] = (w3 >> 38) & X2_M25;
    return 0;
}

// Slot d through x2_t into the carry again.
// ct-public: d
@pre(d < X2_NSLOT)
fn ct_x2_recarry(d: u64) -> u64 {
    let i = 0;
    while i < 10 fuel 10 {
        x2_t[i] = x2_f[d * 10 + i];
        i = i + 1;
    }
    return ct_x2_carry(d);
}

// Slot d fully reduced (canonical, below p) and stored as 32 bytes at out;
// the freeze runs in locals (slot d keeps the carried limbs).
// ct-public: d out
@pre(d < X2_NSLOT)
@span(out, 32)
fn ct_x2_tobytes(out: u64, d: u64) -> u64 {
    ct_x2_recarry(d);
    ct_x2_recarry(d);
    ct_x2_recarry(d);
    let b = d * 10;
    let f0 = x2_f[b];
    let f1 = x2_f[b + 1];
    let f2 = x2_f[b + 2];
    let f3 = x2_f[b + 3];
    let f4 = x2_f[b + 4];
    let f5 = x2_f[b + 5];
    let f6 = x2_f[b + 6];
    let f7 = x2_f[b + 7];
    let f8 = x2_f[b + 8];
    let f9 = x2_f[b + 9];
    // now value < 2^255; q = 1 iff value + 19 >= 2^255 iff value >= p
    let c = (f0 + 19) >> 26;
    c = (f1 + c) >> 25;
    c = (f2 + c) >> 26;
    c = (f3 + c) >> 25;
    c = (f4 + c) >> 26;
    c = (f5 + c) >> 25;
    c = (f6 + c) >> 26;
    c = (f7 + c) >> 25;
    c = (f8 + c) >> 26;
    c = (f9 + c) >> 25;
    f0 = f0 + 19 * c;
    f1 = f1 + (f0 >> 26);
    f0 = f0 & X2_M26;
    f2 = f2 + (f1 >> 25);
    f1 = f1 & X2_M25;
    f3 = f3 + (f2 >> 26);
    f2 = f2 & X2_M26;
    f4 = f4 + (f3 >> 25);
    f3 = f3 & X2_M25;
    f5 = f5 + (f4 >> 26);
    f4 = f4 & X2_M26;
    f6 = f6 + (f5 >> 25);
    f5 = f5 & X2_M25;
    f7 = f7 + (f6 >> 26);
    f6 = f6 & X2_M26;
    f8 = f8 + (f7 >> 25);
    f7 = f7 & X2_M25;
    f9 = f9 + (f8 >> 26);
    f8 = f8 & X2_M26;
    f9 = f9 & X2_M25;
    let w0 = f0 | (f1 << 26) | (f2 << 51);
    let w1 = (f2 >> 13) | (f3 << 13) | (f4 << 38);
    let w2 = f5 | (f6 << 25) | (f7 << 51);
    let w3 = (f7 >> 13) | (f8 << 12) | (f9 << 38);
    let k = 0;
    while k < 8 fuel 8 {
        store8(out + k, (w0 >> (8 * k)) & 255);
        store8(out + 8 + k, (w1 >> (8 * k)) & 255);
        store8(out + 16 + k, (w2 >> (8 * k)) & 255);
        store8(out + 24 + k, (w3 >> (8 * k)) & 255);
        k = k + 1;
    }
    return 0;
}

// x2_k = the clamped scalar from the 32 bytes at s.
// ct-public: s
@span(s, 32)
fn ct_x2_clamp(s: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        x2_k[i] = load8(s + i);
        i = i + 1;
    }
    x2_k[0] = x2_k[0] & 248;
    x2_k[31] = (x2_k[31] & 127) | 64;
    return 0;
}

// The Montgomery ladder on x2_k and slot 0 (u); x2/z2 left in slots 1, 2.
fn ct_x2_ladder() -> u64 {
    let i = 0;
    while i < 10 fuel 10 {
        x2_f[10 + i] = 0;
        x2_f[20 + i] = 0;
        x2_f[30 + i] = x2_f[i];
        x2_f[40 + i] = 0;
        i = i + 1;
    }
    x2_f[10] = 1;
    x2_f[40] = 1;
    let swap = 0;
    let s = 0;
    while s < 255 fuel 255 {
        let t = 254 - s;
        let kt = (x2_k[t >> 3] >> (t & 7)) & 1;
        swap = swap ^ kt;
        ct_x2_cswap(swap, 1, 3);
        ct_x2_cswap(swap, 2, 4);
        swap = kt;
        ct_x2_add(5, 1, 2);
        ct_x2_mul(6, 5, 5);
        ct_x2_sub(7, 1, 2);
        ct_x2_mul(8, 7, 7);
        ct_x2_sub(9, 6, 8);
        ct_x2_add(10, 3, 4);
        ct_x2_sub(11, 3, 4);
        ct_x2_mul(12, 11, 5);
        ct_x2_mul(13, 10, 7);
        ct_x2_add(14, 12, 13);
        ct_x2_mul(3, 14, 14);
        ct_x2_sub(14, 12, 13);
        ct_x2_mul(14, 14, 14);
        ct_x2_mul(4, 0, 14);
        ct_x2_mul(1, 6, 8);
        ct_x2_mul_a24(14, 9);
        ct_x2_add(14, 6, 14);
        ct_x2_mul(2, 9, 14);
        s = s + 1;
    }
    ct_x2_cswap(swap, 1, 3);
    ct_x2_cswap(swap, 2, 4);
    return 0;
}

// x2 / z2 into the 32 bytes at out; returns 1 when they are all zero.
// ct-public: out
@span(out, 32)
fn ct_x2_finish(out: u64) -> u64 {
    ct_x2_inv(22, 2);
    ct_x2_mul(22, 22, 1);
    ct_x2_tobytes(out, 22);
    let acc = 0;
    let i = 0;
    while i < 32 fuel 32 {
        acc = acc | load8(out + i);
        i = i + 1;
    }
    // ct-declassify: whether the shared secret is all zero (a low-order
    // point, which the caller rejects in public)
    return wsub(acc, 1) >> 63;
}

// ct-secret: scalar
// ct-entry
// ct-public: out scalar u
@span(out, 32, scalar, 32, u, 32)
fn x25519(out: u64, scalar: u64, u: u64) -> u64 {
    ct_x2_clamp(scalar);
    ct_x2_frombytes(0, u);
    ct_x2_ladder();
    return ct_x2_finish(out);
}

// ct-public-out: out
// ct-secret: scalar
// ct-entry
// ct-public: out scalar
@span(out, 32, scalar, 32)
@total
fn x25519_base(out: u64, scalar: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        x2_o[i] = 0;
        i = i + 1;
    }
    x2_o[0] = 9;
    return x25519(out, scalar, bufaddr(x2_o));
}
