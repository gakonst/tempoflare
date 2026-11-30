// BN254 (alt_bn128) for the EVM precompiles 0x06 ecAdd, 0x07 ecMul and
// 0x08 ecPairing (EIP-196/197) in tl0. Public data only, so nothing here is
// constant time.
//
// An Fp element is a slot of the pool bnf: 10 limbs of 28 bits, little
// endian, Montgomery form (x * 2^280 mod p), fully reduced. Fp2 = Fp[i]/(i^2+1)
// is 2 slots (re, im), Fp6 = Fp2[v]/(v^3 - xi) with xi = 9 + i is 3 Fp2 (6
// slots), Fp12 = Fp6[w]/(w^2 - v) is 2 Fp6 (12 slots). Points are Jacobian
// over Fp2 (6 slots: X, Y, Z; Z = 0 is infinity); G1 points have zero
// imaginary parts. Each layer owns a fixed temp slot range (see BT_*).
//
// Pairing: optimal ate, f_{6u+2,Q}(P) * l_{T,pi(Q)}(P) * l_{T',-pi^2(Q)}(P)
// with T Jacobian and lines scaled by Fp2 factors, then the final
// exponentiation: easy part (p^6-1)(p^2+1), hard part by the u-chain.
// API: bn_init(); bn_fp_from_be / bn_fp_to_be; bn_pt_* ; bn_pair_begin(),
// bn_pair_add(P, Q), bn_pair_check() -> 1 when the product is one.

const BNL = 10;
const BLW = 28;
const BLM = 268435455;
const BN_PINV = 75916169;
const BN_NSLOT = 1024;
const BN_NS2 = BN_NSLOT - 1;
const BN_NS6 = BN_NSLOT - 5;
const BN_NS12 = BN_NSLOT - 11;

// raw constants (K_*), loaded from bn_khex
@slots(bnf, 20) const BK_RAW = 0;   // all BK_N raw constants
@slots(bnf, 1, BK_RAW) const BK_P = 0;
@slots(bnf, 1, BK_RAW) const BK_R2 = 1;
@slots(bnf, 1, BK_RAW) const BK_PM2 = 2;
@slots(bnf, 1, BK_RAW) const BK_R = 3;
@slots(bnf, 2, BK_RAW) const BK_B2 = 4;
@slots(bnf, 2, BK_RAW) const BK_G1 = 6;
@slots(bnf, 2, BK_RAW) const BK_G2 = 8;
@slots(bnf, 10, BK_RAW) const BK_GAM = 10;   // xi^(i(p-1)/6), i = 1..5
const BK_N = 20;
// Montgomery constants
@slots(bnf, 1) const BM_ONE = 20;
@slots(bnf, 1) const BM_ZERO = 21;
@slots(bnf, 2) const BM_B2 = 22;
@slots(bnf, 2) const BM_G1 = 24;
@slots(bnf, 2) const BM_G2 = 26;
@slots(bnf, 1) const BM_THREE = 28;
@slots(bnf, 1) const BM_RAW1 = 29;
@slots(bnf, 2) const BM_ONE2 = 30;
@slots(bnf, 2) const BM_ZERO2 = 32;
@slots(bnf, 10) const BM_GAM = 34;   // 5 Fp2: Frobenius coefficients w^(i(p-1))
// temps
@slots(bnf, 3) const BT_FP = 46;
@slots(bnf, 12) const BT_F2 = 50;
@slots(bnf, 32) const BT_F6 = 62;
@slots(bnf, 12) const BT_F6I = 96;
@slots(bnf, 24) const BT_F12 = 120;
@slots(bnf, 24) const BT_F12I = 150;
@slots(bnf, 24) const BT_POW = 180;
@slots(bnf, 56) const BT_PT = 204;
@slots(bnf, 44) const BT_ML = 260;
@slots(bnf, 24) const BT_PAIR = 320;
@slots(bnf, 216) const BT_FE = 600;
// free for callers: 400..599 and 816..1023 (BT_FE is 600..815)
const BN_USER = 400;

@range(BLM) var bnf: [u64; 10240];   // BN_NSLOT slots
@range(BLM) var bpl: [u64; 10];
@range(BLM) var bmm: [u64; 10];
@range(BLM) var btt: [u64; 10];
var bn_ready: u64;
var bn_khex: [u8; 1280] = "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47095e2ea93cb4fa22c83580c1a7aec3d9e1b91c4bb9be2ac0ddbb888f34693c4630644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd4530644e72e131a029b85045b68181585d2833e84879b9709143e1f593f00000012b149d40ceb8aaae81be18991be06ac3b5b4c5e559dbefa33267e6dc24a138e5009713b03af0fed4cd2cafadeed8fdf4a74fa084e52d1852e4a2bd0685c315d22fb347984f7911f74c0bec3cf559b143b78cc310c2c3330c99e39557176f553d16c9e55061ebae204ba4cc8bd75a079432ae2a1d0b7c9dce1665d51c640fcba2063cf305489af5dcdc5ec698b6e2f9b9dbaae0eda9c95998dc54014671a0135a07c03cbcac41049a0704b5a7ec796f2b21807dc98fa25bd282d37f632623b0e31284b71c2865a7dfe8b99fdd76e68b605c521e08292f2176d60b35dadcc9e470246996f3b4fae7e6a6327cfe12150b8e747992778eeec7e5ca5cf05f80f362ac2fb347984f7911f74c0bec3cf559b143b78cc310c2c3330c99e39557176f553d16c9e55061ebae204ba4cc8bd75a079432ae2a1d0b7c9dce1665d51c640fcba2063cf305489af5dcdc5ec698b6e2f9b9dbaae0eda9c95998dc54014671a0135a07c03cbcac41049a0704b5a7ec796f2b21807dc98fa25bd282d37f632623b0e305b54f5e64eea80180f3c0b75a181e84d33365f7be94ec72848a1f55921ea7622c145edbe7fd8aee9f3a80b03b0b1c923685d2ea1bdec763c13b4711cd2b81260183c1e74f798649e93a3661a4353ff4425c459b55aa1bd32ea2c810eab7692f12acf2ca76fd0675a27fb246c7729f7db080cb99678e2ac024c6b8ee6e0c2c4b";
var bn_rbytes: u64;   // address of bn_rbuf
var bn_rbuf: [u8; 32];   // r as 32 big-endian bytes

// --- Fp ---

@slots(bnf, d, a)
@pre(d < BN_NSLOT && a < BN_NSLOT)
fn bn_copy(d: u64, a: u64) -> u64 {
    let i = 0;
    while i < BNL fuel 10 {
        bnf[d * BNL + i] = bnf[a * BNL + i];
        i = i + 1;
    }
    return 0;
}

@slots(bnf, d)
@pre(d < BN_NSLOT)
fn bn_reduce_tt(d: u64) -> u64 {
    let b = 0;
    let i = 0;
    while i < BNL fuel 10 {
        let v = btt[i] + 268435456 - bpl[i] - b;
        bmm[i] = v & BLM;
        b = 1 - (v >> BLW);
        i = i + 1;
    }
    i = 0;
    if b == 1 {
        while i < BNL fuel 10 {
            bnf[d * BNL + i] = btt[i];
            i = i + 1;
        }
    } else {
        while i < BNL fuel 10 {
            bnf[d * BNL + i] = bmm[i];
            i = i + 1;
        }
    }
    return 0;
}

@slots(bnf, d, a, b)
@pre(d < BN_NSLOT && a < BN_NSLOT && b < BN_NSLOT)
fn bn_add(d: u64, a: u64, b: u64) -> u64 {
    let c = 0;
    let i = 0;
    while i < BNL fuel 10 {
        let v = bnf[a * BNL + i] + bnf[b * BNL + i] + c;
        btt[i] = v & BLM;
        c = v >> BLW;
        i = i + 1;
    }
    bn_reduce_tt(d);
    return 0;
}

@slots(bnf, d, a, b)
@pre(d < BN_NSLOT && a < BN_NSLOT && b < BN_NSLOT)
fn bn_sub(d: u64, a: u64, b: u64) -> u64 {
    let w = 0;
    let i = 0;
    while i < BNL fuel 10 {
        let v = bnf[a * BNL + i] + 268435456 - bnf[b * BNL + i] - w;
        btt[i] = v & BLM;
        w = 1 - (v >> BLW);
        i = i + 1;
    }
    let c = 0;
    i = 0;
    while i < BNL fuel 10 {
        let v = btt[i] + c;
        if w == 1 {
            v = v + bpl[i];
        }
        bnf[d * BNL + i] = v & BLM;
        c = v >> BLW;
        i = i + 1;
    }
    return 0;
}

@slots(bnf, d, a)
@pre(d < BN_NSLOT && a < BN_NSLOT)
fn bn_neg(d: u64, a: u64) -> u64 {
    bn_sub(d, BM_ZERO, a);
    return 0;
}

// Montgomery product d = a * b / 2^280 mod p (unrolled; generated by
// tests/evm/pc_gen_bn254.py).
@slots(bnf, d, a, b)
@pre(d < BN_NSLOT && a < BN_NSLOT && b < BN_NSLOT)
fn bn_mul(d: u64, a: u64, b: u64) -> u64 {
    let ao = a * BNL;
    let bo = b * BNL;
    let a0 = bnf[ao + 0];
    let a1 = bnf[ao + 1];
    let a2 = bnf[ao + 2];
    let a3 = bnf[ao + 3];
    let a4 = bnf[ao + 4];
    let a5 = bnf[ao + 5];
    let a6 = bnf[ao + 6];
    let a7 = bnf[ao + 7];
    let a8 = bnf[ao + 8];
    let a9 = bnf[ao + 9];
    let b0 = bnf[bo + 0];
    let b1 = bnf[bo + 1];
    let b2 = bnf[bo + 2];
    let b3 = bnf[bo + 3];
    let b4 = bnf[bo + 4];
    let b5 = bnf[bo + 5];
    let b6 = bnf[bo + 6];
    let b7 = bnf[bo + 7];
    let b8 = bnf[bo + 8];
    let b9 = bnf[bo + 9];
    let acc = 0;
    acc = acc + a0 * b0;
    let m0 = wmul(acc, BN_PINV) & BLM;
    acc = (acc + m0 * 142409031) >> BLW;
    acc = acc + a0 * b1 + a1 * b0 + m0 * 34128237;
    let m1 = wmul(acc, BN_PINV) & BLM;
    acc = (acc + m1 * 142409031) >> BLW;
    acc = acc + a0 * b2 + a1 * b1 + a2 * b0 + m0 * 30051644 + m1 * 34128237;
    let m2 = wmul(acc, BN_PINV) & BLM;
    acc = (acc + m2 * 142409031) >> BLW;
    acc = acc + a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + m0 * 111744647 + m1 * 30051644 + m2 * 34128237;
    let m3 = wmul(acc, BN_PINV) & BLM;
    acc = (acc + m3 * 142409031) >> BLW;
    acc = acc + a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0 + m0 * 140351361 + m1 * 111744647 + m2 * 30051644 + m3 * 34128237;
    let m4 = wmul(acc, BN_PINV) & BLM;
    acc = (acc + m4 * 142409031) >> BLW;
    acc = acc + a0 * b5 + a1 * b4 + a2 * b3 + a3 * b2 + a4 * b1 + a5 * b0 + m0 * 191371285 + m1 * 140351361 + m2 * 111744647 + m3 * 30051644 + m4 * 34128237;
    let m5 = wmul(acc, BN_PINV) & BLM;
    acc = (acc + m5 * 142409031) >> BLW;
    acc = acc + a0 * b6 + a1 * b5 + a2 * b4 + a3 * b3 + a4 * b2 + a5 * b1 + a6 * b0 + m0 * 163074117 + m1 * 191371285 + m2 * 140351361 + m3 * 111744647 + m4 * 30051644 + m5 * 34128237;
    let m6 = wmul(acc, BN_PINV) & BLM;
    acc = (acc + m6 * 142409031) >> BLW;
    acc = acc + a0 * b7 + a1 * b6 + a2 * b5 + a3 * b4 + a4 * b3 + a5 * b2 + a6 * b1 + a7 * b0 + m0 * 236132866 + m1 * 163074117 + m2 * 191371285 + m3 * 140351361 + m4 * 111744647 + m5 * 30051644 + m6 * 34128237;
    let m7 = wmul(acc, BN_PINV) & BLM;
    acc = (acc + m7 * 142409031) >> BLW;
    acc = acc + a0 * b8 + a1 * b7 + a2 * b6 + a3 * b5 + a4 * b4 + a5 * b3 + a6 * b2 + a7 * b1 + a8 * b0 + m0 * 6573682 + m1 * 236132866 + m2 * 163074117 + m3 * 191371285 + m4 * 140351361 + m5 * 111744647 + m6 * 30051644 + m7 * 34128237;
    let m8 = wmul(acc, BN_PINV) & BLM;
    acc = (acc + m8 * 142409031) >> BLW;
    acc = acc + a0 * b9 + a1 * b8 + a2 * b7 + a3 * b6 + a4 * b5 + a5 * b4 + a6 * b3 + a7 * b2 + a8 * b1 + a9 * b0 + m0 * 3 + m1 * 6573682 + m2 * 236132866 + m3 * 163074117 + m4 * 191371285 + m5 * 140351361 + m6 * 111744647 + m7 * 30051644 + m8 * 34128237;
    let m9 = wmul(acc, BN_PINV) & BLM;
    acc = (acc + m9 * 142409031) >> BLW;
    acc = acc + a1 * b9 + a2 * b8 + a3 * b7 + a4 * b6 + a5 * b5 + a6 * b4 + a7 * b3 + a8 * b2 + a9 * b1 + m1 * 3 + m2 * 6573682 + m3 * 236132866 + m4 * 163074117 + m5 * 191371285 + m6 * 140351361 + m7 * 111744647 + m8 * 30051644 + m9 * 34128237;
    let t0 = acc & BLM;
    acc = acc >> BLW;
    acc = acc + a2 * b9 + a3 * b8 + a4 * b7 + a5 * b6 + a6 * b5 + a7 * b4 + a8 * b3 + a9 * b2 + m2 * 3 + m3 * 6573682 + m4 * 236132866 + m5 * 163074117 + m6 * 191371285 + m7 * 140351361 + m8 * 111744647 + m9 * 30051644;
    let t1 = acc & BLM;
    acc = acc >> BLW;
    acc = acc + a3 * b9 + a4 * b8 + a5 * b7 + a6 * b6 + a7 * b5 + a8 * b4 + a9 * b3 + m3 * 3 + m4 * 6573682 + m5 * 236132866 + m6 * 163074117 + m7 * 191371285 + m8 * 140351361 + m9 * 111744647;
    let t2 = acc & BLM;
    acc = acc >> BLW;
    acc = acc + a4 * b9 + a5 * b8 + a6 * b7 + a7 * b6 + a8 * b5 + a9 * b4 + m4 * 3 + m5 * 6573682 + m6 * 236132866 + m7 * 163074117 + m8 * 191371285 + m9 * 140351361;
    let t3 = acc & BLM;
    acc = acc >> BLW;
    acc = acc + a5 * b9 + a6 * b8 + a7 * b7 + a8 * b6 + a9 * b5 + m5 * 3 + m6 * 6573682 + m7 * 236132866 + m8 * 163074117 + m9 * 191371285;
    let t4 = acc & BLM;
    acc = acc >> BLW;
    acc = acc + a6 * b9 + a7 * b8 + a8 * b7 + a9 * b6 + m6 * 3 + m7 * 6573682 + m8 * 236132866 + m9 * 163074117;
    let t5 = acc & BLM;
    acc = acc >> BLW;
    acc = acc + a7 * b9 + a8 * b8 + a9 * b7 + m7 * 3 + m8 * 6573682 + m9 * 236132866;
    let t6 = acc & BLM;
    acc = acc >> BLW;
    acc = acc + a8 * b9 + a9 * b8 + m8 * 3 + m9 * 6573682;
    let t7 = acc & BLM;
    acc = acc >> BLW;
    acc = acc + a9 * b9 + m9 * 3;
    let t8 = acc & BLM;
    acc = acc >> BLW;
    let t9 = acc & BLM;
    let bw = 0;
    let v0 = t0 + 268435456 - 142409031 - bw;
    bw = 1 - (v0 >> BLW);
    let v1 = t1 + 268435456 - 34128237 - bw;
    bw = 1 - (v1 >> BLW);
    let v2 = t2 + 268435456 - 30051644 - bw;
    bw = 1 - (v2 >> BLW);
    let v3 = t3 + 268435456 - 111744647 - bw;
    bw = 1 - (v3 >> BLW);
    let v4 = t4 + 268435456 - 140351361 - bw;
    bw = 1 - (v4 >> BLW);
    let v5 = t5 + 268435456 - 191371285 - bw;
    bw = 1 - (v5 >> BLW);
    let v6 = t6 + 268435456 - 163074117 - bw;
    bw = 1 - (v6 >> BLW);
    let v7 = t7 + 268435456 - 236132866 - bw;
    bw = 1 - (v7 >> BLW);
    let v8 = t8 + 268435456 - 6573682 - bw;
    bw = 1 - (v8 >> BLW);
    let v9 = t9 + 268435456 - 3 - bw;
    bw = 1 - (v9 >> BLW);
    let o = d * BNL;
    if bw == 1 {
        bnf[o + 0] = t0;
        bnf[o + 1] = t1;
        bnf[o + 2] = t2;
        bnf[o + 3] = t3;
        bnf[o + 4] = t4;
        bnf[o + 5] = t5;
        bnf[o + 6] = t6;
        bnf[o + 7] = t7;
        bnf[o + 8] = t8;
        bnf[o + 9] = t9;
    } else {
        bnf[o + 0] = v0 & BLM;
        bnf[o + 1] = v1 & BLM;
        bnf[o + 2] = v2 & BLM;
        bnf[o + 3] = v3 & BLM;
        bnf[o + 4] = v4 & BLM;
        bnf[o + 5] = v5 & BLM;
        bnf[o + 6] = v6 & BLM;
        bnf[o + 7] = v7 & BLM;
        bnf[o + 8] = v8 & BLM;
        bnf[o + 9] = v9 & BLM;
    }
    return 0;
}

@slots(bnf, a, b)
@pre(a < BN_NSLOT && b < BN_NSLOT)
fn bn_eq(a: u64, b: u64) -> u64 {
    let i = 0;
    while i < BNL fuel 10 {
        if bnf[a * BNL + i] != bnf[b * BNL + i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@slots(bnf, a)
@pre(a < BN_NSLOT)
fn bn_is_zero(a: u64) -> u64 {
    return bn_eq(a, BM_ZERO);
}

// d = a^e, e a raw exponent slot (all 280 bits). Uses BT_FP, BT_FP+1.
@slots(bnf, d, a, e)
@pre(d < BN_NSLOT && a < BN_NSLOT && e < BN_NSLOT)
fn bn_pow(d: u64, a: u64, e: u64) -> u64 {
    bn_copy(BT_FP, BM_ONE);
    bn_copy(BT_FP + 1, a);
    let i = 0;
    while i < BNL fuel 10 {
        let w = bnf[e * BNL + 9 - i];
        let k = 0;
        while k < BLW fuel 28 {
            bn_mul(BT_FP, BT_FP, BT_FP);
            if ((w >> (27 - k)) & 1) == 1 {
                bn_mul(BT_FP, BT_FP, BT_FP + 1);
            }
            k = k + 1;
        }
        i = i + 1;
    }
    bn_copy(d, BT_FP);
    return 0;
}

@slots(bnf, d, a)
@pre(d < BN_NSLOT && a < BN_NSLOT)
fn bn_inv(d: u64, a: u64) -> u64 {
    bn_pow(d, a, BK_PM2);
    return 0;
}

@slots(bnf, d)
@pre(d < BN_NSLOT)
fn bn_zero_raw(d: u64) -> u64 {
    let i = 0;
    while i < BNL fuel 10 {
        bnf[d * BNL + i] = 0;
        i = i + 1;
    }
    return 0;
}

// x = x * m + c on a raw slot.
@slots(bnf, d)
@pre(d < BN_NSLOT && m <= 256 && c0 <= 255)
fn bn_push(d: u64, m: u64, c0: u64) -> u64 {
    let c = c0;
    let i = 0;
    while i < BNL fuel 10 {
        let v = bnf[d * BNL + i] * m + c;
        bnf[d * BNL + i] = v & BLM;
        c = v >> BLW;
        i = i + 1;
    }
    return 0;
}

fn bn_hexval(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    return 0;
}

// 1 if raw a < raw b.
@slots(bnf, a, b)
@pre(a < BN_NSLOT && b < BN_NSLOT)
fn bn_raw_lt(a: u64, b: u64) -> u64 {
    let i = 0;
    while i < BNL fuel 10 {
        let x = bnf[a * BNL + 9 - i];
        let y = bnf[b * BNL + 9 - i];
        if x < y {
            return 1;
        }
        if x > y {
            return 0;
        }
        i = i + 1;
    }
    return 0;
}

// Slot d = the 32 big-endian bytes at addr in Montgomery form; 0 if >= p.
@slots(bnf, d)
@pre(d < BN_NSLOT)
@span(addr, 32)
fn bn_fp_from_be(d: u64, addr: u64) -> u64 {
    bn_zero_raw(d);
    let i = 0;
    while i < 32 fuel 32 {
        bn_push(d, 256, load8(addr + i));
        i = i + 1;
    }
    if bn_raw_lt(d, BK_P) == 0 {
        return 0;
    }
    bn_mul(d, d, BK_R2);
    return 1;
}

// The 32 big-endian bytes of Montgomery slot a at addr.
@slots(bnf, a)
@pre(a < BN_NSLOT)
@span(addr, 32)
fn bn_fp_to_be(addr: u64, a: u64) -> u64 {
    bn_mul(BT_FP + 2, a, BM_RAW1);
    let t = (BT_FP + 2) * BNL;
    let i = 0;
    while i < 32 fuel 32 {
        let q = 8 * (31 - i);
        let li = q / BLW;
        let sh = q % BLW;
        let v = bnf[t + li] >> sh;
        if sh > 20 && li < 9 {
            v = v | (bnf[t + li + 1] << (BLW - sh));
        }
        store8(addr + i, v & 255);
        i = i + 1;
    }
    return 0;
}

// --- Fp2 (slots a, a+1) ---

@slots(bnf, d, a)
@pre(d < BN_NS2 && a < BN_NS2)
fn bn2_copy(d: u64, a: u64) -> u64 {
    bn_copy(d, a);
    bn_copy(d + 1, a + 1);
    return 0;
}

@slots(bnf, d, a, b)
@pre(d < BN_NS2 && a < BN_NS2 && b < BN_NS2)
fn bn2_add(d: u64, a: u64, b: u64) -> u64 {
    bn_add(d, a, b);
    bn_add(d + 1, a + 1, b + 1);
    return 0;
}

@slots(bnf, d, a, b)
@pre(d < BN_NS2 && a < BN_NS2 && b < BN_NS2)
fn bn2_sub(d: u64, a: u64, b: u64) -> u64 {
    bn_sub(d, a, b);
    bn_sub(d + 1, a + 1, b + 1);
    return 0;
}

@slots(bnf, d, a)
@pre(d < BN_NS2 && a < BN_NS2)
fn bn2_neg(d: u64, a: u64) -> u64 {
    bn_neg(d, a);
    bn_neg(d + 1, a + 1);
    return 0;
}

@slots(bnf, d, a)
@pre(d < BN_NS2 && a < BN_NS2)
fn bn2_conj(d: u64, a: u64) -> u64 {
    bn_copy(d, a);
    bn_neg(d + 1, a + 1);
    return 0;
}

// Uses BT_F2 .. +3.
@slots(bnf, d, a, b)
@pre(d < BN_NS2 && a < BN_NS2 && b < BN_NS2)
fn bn2_mul(d: u64, a: u64, b: u64) -> u64 {
    bn_mul(BT_F2, a, b);
    bn_mul(BT_F2 + 1, a + 1, b + 1);
    bn_add(BT_F2 + 2, a, a + 1);
    bn_add(BT_F2 + 3, b, b + 1);
    bn_mul(BT_F2 + 2, BT_F2 + 2, BT_F2 + 3);
    bn_sub(d, BT_F2, BT_F2 + 1);
    bn_sub(BT_F2 + 2, BT_F2 + 2, BT_F2);
    bn_sub(d + 1, BT_F2 + 2, BT_F2 + 1);
    return 0;
}

@slots(bnf, d, a, s)
@pre(d < BN_NS2 && a < BN_NS2 && s < BN_NS2)
fn bn2_mulfp(d: u64, a: u64, s: u64) -> u64 {
    bn_mul(d, a, s);
    bn_mul(d + 1, a + 1, s);
    return 0;
}

// d = a * (9 + i) = (9 a0 - a1, a0 + 9 a1). Uses BT_F2+4 .. +7.
@slots(bnf, d, a)
@pre(d < BN_NS2 && a < BN_NS2)
fn bn2_mulxi(d: u64, a: u64) -> u64 {
    bn_add(BT_F2 + 4, a, a);
    bn_add(BT_F2 + 4, BT_F2 + 4, BT_F2 + 4);
    bn_add(BT_F2 + 4, BT_F2 + 4, BT_F2 + 4);
    bn_add(BT_F2 + 4, BT_F2 + 4, a);
    bn_add(BT_F2 + 5, a + 1, a + 1);
    bn_add(BT_F2 + 5, BT_F2 + 5, BT_F2 + 5);
    bn_add(BT_F2 + 5, BT_F2 + 5, BT_F2 + 5);
    bn_add(BT_F2 + 5, BT_F2 + 5, a + 1);
    bn_sub(BT_F2 + 6, BT_F2 + 4, a + 1);
    bn_add(d + 1, BT_F2 + 5, a);
    bn_copy(d, BT_F2 + 6);
    return 0;
}

// Uses BT_F2+8 .. +11 (and bn_inv's BT_FP).
@slots(bnf, d, a)
@pre(d < BN_NS2 && a < BN_NS2)
fn bn2_inv(d: u64, a: u64) -> u64 {
    bn_mul(BT_F2 + 8, a, a);
    bn_mul(BT_F2 + 9, a + 1, a + 1);
    bn_add(BT_F2 + 8, BT_F2 + 8, BT_F2 + 9);
    bn_inv(BT_F2 + 8, BT_F2 + 8);
    bn_mul(d, a, BT_F2 + 8);
    bn_mul(BT_F2 + 10, a + 1, BT_F2 + 8);
    bn_neg(d + 1, BT_F2 + 10);
    return 0;
}

@slots(bnf, a, b)
@pre(a < BN_NS2 && b < BN_NS2)
fn bn2_eq(a: u64, b: u64) -> u64 {
    return bn_eq(a, b) & bn_eq(a + 1, b + 1);
}

@slots(bnf, a)
@pre(a < BN_NS2)
fn bn2_is_zero(a: u64) -> u64 {
    return bn_is_zero(a) & bn_is_zero(a + 1);
}

// --- Fp6 (c0 = a, c1 = a+2, c2 = a+4) ---

@slots(bnf, d, a)
@pre(d < BN_NS6 && a < BN_NS6)
fn bn6_copy(d: u64, a: u64) -> u64 {
    let i = 0;
    while i < 6 fuel 6 {
        bn_copy(d + i, a + i);
        i = i + 1;
    }
    return 0;
}

@slots(bnf, d, a, b)
@pre(d < BN_NS6 && a < BN_NS6 && b < BN_NS6)
fn bn6_add(d: u64, a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 6 fuel 6 {
        bn_add(d + i, a + i, b + i);
        i = i + 1;
    }
    return 0;
}

@slots(bnf, d, a, b)
@pre(d < BN_NS6 && a < BN_NS6 && b < BN_NS6)
fn bn6_sub(d: u64, a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 6 fuel 6 {
        bn_sub(d + i, a + i, b + i);
        i = i + 1;
    }
    return 0;
}

@slots(bnf, d, a)
@pre(d < BN_NS6 && a < BN_NS6)
fn bn6_neg(d: u64, a: u64) -> u64 {
    let i = 0;
    while i < 6 fuel 6 {
        bn_neg(d + i, a + i);
        i = i + 1;
    }
    return 0;
}

// Karatsuba: 6 Fp2 products. Uses BT_F6 .. +25.
@slots(bnf, d, a, b)
@pre(d < BN_NS6 && a < BN_NS6 && b < BN_NS6)
fn bn6_mul(d: u64, a: u64, b: u64) -> u64 {
    let t = BT_F6;
    bn2_mul(t, a, b);              // v0
    bn2_mul(t + 2, a + 2, b + 2);  // v1
    bn2_mul(t + 4, a + 4, b + 4);  // v2
    // c0 = v0 + xi ((a1 + a2)(b1 + b2) - v1 - v2)
    bn2_add(t + 6, a + 2, a + 4);
    bn2_add(t + 8, b + 2, b + 4);
    bn2_mul(t + 6, t + 6, t + 8);
    bn2_sub(t + 6, t + 6, t + 2);
    bn2_sub(t + 6, t + 6, t + 4);
    bn2_mulxi(t + 6, t + 6);
    bn2_add(t + 6, t + 6, t);
    // c1 = (a0 + a1)(b0 + b1) - v0 - v1 + xi v2
    bn2_add(t + 10, a, a + 2);
    bn2_add(t + 12, b, b + 2);
    bn2_mul(t + 10, t + 10, t + 12);
    bn2_sub(t + 10, t + 10, t);
    bn2_sub(t + 10, t + 10, t + 2);
    bn2_mulxi(t + 12, t + 4);
    bn2_add(t + 10, t + 10, t + 12);
    // c2 = (a0 + a2)(b0 + b2) - v0 - v2 + v1
    bn2_add(t + 14, a, a + 4);
    bn2_add(t + 16, b, b + 4);
    bn2_mul(t + 14, t + 14, t + 16);
    bn2_sub(t + 14, t + 14, t);
    bn2_sub(t + 14, t + 14, t + 4);
    bn2_add(t + 14, t + 14, t + 2);
    bn2_copy(d, t + 6);
    bn2_copy(d + 2, t + 10);
    bn2_copy(d + 4, t + 14);
    return 0;
}

// d = a * v = (xi a2, a0, a1). Uses BT_F6+26 .. +31.
@slots(bnf, d, a)
@pre(d < BN_NS6 && a < BN_NS6)
fn bn6_mulv(d: u64, a: u64) -> u64 {
    let t = BT_F6 + 26;
    bn2_mulxi(t, a + 4);
    bn2_copy(t + 2, a);
    bn2_copy(t + 4, a + 2);
    bn6_copy(d, t);
    return 0;
}

// Uses BT_F6I .. +15.
@slots(bnf, d, a)
@pre(d < BN_NS6 && a < BN_NS6)
fn bn6_inv(d: u64, a: u64) -> u64 {
    let t = BT_F6I;
    // t0 = a0^2 - xi a1 a2
    bn2_mul(t, a, a);
    bn2_mul(t + 6, a + 2, a + 4);
    bn2_mulxi(t + 6, t + 6);
    bn2_sub(t, t, t + 6);
    // t1 = xi a2^2 - a0 a1
    bn2_mul(t + 2, a + 4, a + 4);
    bn2_mulxi(t + 2, t + 2);
    bn2_mul(t + 6, a, a + 2);
    bn2_sub(t + 2, t + 2, t + 6);
    // t2 = a1^2 - a0 a2
    bn2_mul(t + 4, a + 2, a + 2);
    bn2_mul(t + 6, a, a + 4);
    bn2_sub(t + 4, t + 4, t + 6);
    // den = a0 t0 + xi (a2 t1 + a1 t2)
    bn2_mul(t + 6, a + 4, t + 2);
    bn2_mul(t + 8, a + 2, t + 4);
    bn2_add(t + 6, t + 6, t + 8);
    bn2_mulxi(t + 6, t + 6);
    bn2_mul(t + 8, a, t);
    bn2_add(t + 6, t + 6, t + 8);
    bn2_inv(t + 10, t + 6);
    bn2_mul(d, t, t + 10);
    bn2_mul(d + 2, t + 2, t + 10);
    bn2_mul(d + 4, t + 4, t + 10);
    return 0;
}

// --- Fp12 (c0 = a .. a+5, c1 = a+6 .. a+11) ---

@slots(bnf, d, a)
@pre(d < BN_NS12 && a < BN_NS12)
fn bn12_copy(d: u64, a: u64) -> u64 {
    bn6_copy(d, a);
    bn6_copy(d + 6, a + 6);
    return 0;
}

@slots(bnf, d)
@pre(d < BN_NS12)
fn bn12_one(d: u64) -> u64 {
    let i = 0;
    while i < 12 fuel 12 {
        bn_copy(d + i, BM_ZERO);
        i = i + 1;
    }
    bn_copy(d, BM_ONE);
    return 0;
}

@slots(bnf, a)
@pre(a < BN_NS12)
fn bn12_is_one(a: u64) -> u64 {
    if bn_eq(a, BM_ONE) == 0 {
        return 0;
    }
    let i = 1;
    while i < 12 fuel 12 {
        if bn_is_zero(a + i) == 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// Uses BT_F12 .. +29.
@slots(bnf, d, a, b)
@pre(d < BN_NS12 && a < BN_NS12 && b < BN_NS12)
fn bn12_mul(d: u64, a: u64, b: u64) -> u64 {
    let t = BT_F12;
    bn6_mul(t, a, b);
    bn6_mul(t + 6, a + 6, b + 6);
    bn6_mul(t + 12, a, b + 6);
    bn6_mul(t + 18, a + 6, b);
    bn6_mulv(t + 6, t + 6);
    bn6_add(d, t, t + 6);
    bn6_add(d + 6, t + 12, t + 18);
    return 0;
}

// d = a^2 = (a0^2 + v a1^2) + 2 a0 a1 w, with 2 Fp6 products. Uses
// BT_F12 .. +29.
@slots(bnf, d, a)
@pre(d < BN_NS12 && a < BN_NS12)
fn bn12_sqr(d: u64, a: u64) -> u64 {
    let t = BT_F12;
    bn6_mul(t, a, a + 6);          // t0 = a0 a1
    bn6_add(t + 6, a, a + 6);      // a0 + a1
    bn6_mulv(t + 12, a + 6);
    bn6_add(t + 12, t + 12, a);    // a0 + v a1
    bn6_mul(t + 6, t + 6, t + 12);
    bn6_sub(t + 6, t + 6, t);
    bn6_mulv(t + 18, t);
    bn6_sub(d, t + 6, t + 18);
    bn6_add(d + 6, t, t);
    return 0;
}

@slots(bnf, d, a)
@pre(d < BN_NS12 && a < BN_NS12)
fn bn12_conj(d: u64, a: u64) -> u64 {
    bn6_copy(d, a);
    bn6_neg(d + 6, a + 6);
    return 0;
}

// Uses BT_F12I .. +29.
@slots(bnf, d, a)
@pre(d < BN_NS12 && a < BN_NS12)
fn bn12_inv(d: u64, a: u64) -> u64 {
    let t = BT_F12I;
    bn6_mul(t, a, a);
    bn6_mul(t + 6, a + 6, a + 6);
    bn6_mulv(t + 6, t + 6);
    bn6_sub(t, t, t + 6);
    bn6_inv(t + 12, t);
    bn6_mul(d, a, t + 12);
    bn6_mul(t + 18, a + 6, t + 12);
    bn6_neg(d + 6, t + 18);
    return 0;
}

// d = a^p: the w-basis coefficient i (slots a, a+6, a+2, a+8, a+4, a+10)
// becomes conj(c_i) w^(i(p-1)). d may alias a.
@slots(bnf, d, a)
@pre(d < BN_NS12 && a < BN_NS12)
fn bn12_frob(d: u64, a: u64) -> u64 {
    bn2_conj(d, a);
    bn2_conj(d + 6, a + 6);
    bn2_mul(d + 6, d + 6, BM_GAM);
    bn2_conj(d + 2, a + 2);
    bn2_mul(d + 2, d + 2, BM_GAM + 2);
    bn2_conj(d + 8, a + 8);
    bn2_mul(d + 8, d + 8, BM_GAM + 4);
    bn2_conj(d + 4, a + 4);
    bn2_mul(d + 4, d + 4, BM_GAM + 6);
    bn2_conj(d + 10, a + 10);
    bn2_mul(d + 10, d + 10, BM_GAM + 8);
    return 0;
}

@slots(bnf, d, a)
@pre(d < BN_NS12 && a < BN_NS12)
fn bn12_frob2(d: u64, a: u64) -> u64 {
    bn12_frob(d, a);
    bn12_frob(d, d);
    return 0;
}

const BN_U = 4965661367192848881;

// d = a^u. Uses BT_POW .. +23.
@slots(bnf, d, a)
@pre(d < BN_NS12 && a < BN_NS12)
fn bn12_pow_u(d: u64, a: u64) -> u64 {
    let acc = BT_POW;
    let base = BT_POW + 12;
    bn12_copy(base, a);
    bn12_copy(acc, a);
    let i = 1;
    while i < 63 fuel 63 {
        bn12_sqr(acc, acc);
        if ((BN_U >> (62 - i)) & 1) == 1 {
            bn12_mul(acc, acc, base);
        }
        i = i + 1;
    }
    bn12_copy(d, acc);
    return 0;
}

// f = f^((p^12-1)/r) up to a power coprime to r: easy part
// (p^6-1)(p^2+1), then the hard part's u-chain (Devegili et al., as in
// cloudflare/bn256). Uses BT_FE .. +215.
@slots(bnf, f)
@pre(f < BN_NS12)
fn bn_final_exp(f: u64) -> u64 {
    let e = BT_FE;
    let t1 = e;
    let t2 = e + 12;
    let fp = e + 24;
    let fp2 = e + 36;
    let fp3 = e + 48;
    let fu = e + 60;
    let fu2 = e + 72;
    let fu3 = e + 84;
    let y3 = e + 96;
    let fu2p = e + 108;
    let fu3p = e + 120;
    let y2 = e + 132;
    let y0 = e + 144;
    let y1 = e + 156;
    let y5 = e + 168;
    let y4 = e + 180;
    let y6 = e + 192;
    let t0 = e + 204;
    bn12_inv(t2, f);
    bn12_conj(t1, f);
    bn12_mul(t1, t1, t2);
    bn12_frob2(t2, t1);
    bn12_mul(t1, t1, t2);
    bn12_frob(fp, t1);
    bn12_frob2(fp2, t1);
    bn12_frob(fp3, fp2);
    bn12_pow_u(fu, t1);
    bn12_pow_u(fu2, fu);
    bn12_pow_u(fu3, fu2);
    bn12_frob(y3, fu);
    bn12_frob(fu2p, fu2);
    bn12_frob(fu3p, fu3);
    bn12_frob2(y2, fu2);
    bn12_mul(y0, fp, fp2);
    bn12_mul(y0, y0, fp3);
    bn12_conj(y1, t1);
    bn12_conj(y5, fu2);
    bn12_conj(y3, y3);
    bn12_mul(y4, fu, fu2p);
    bn12_conj(y4, y4);
    bn12_mul(y6, fu3, fu3p);
    bn12_conj(y6, y6);
    bn12_sqr(t0, y6);
    bn12_mul(t0, t0, y4);
    bn12_mul(t0, t0, y5);
    bn12_mul(t1, y3, y5);
    bn12_mul(t1, t1, t0);
    bn12_mul(t0, t0, y2);
    bn12_sqr(t1, t1);
    bn12_mul(t1, t1, t0);
    bn12_sqr(t1, t1);
    bn12_mul(t0, t1, y1);
    bn12_mul(t1, t1, y0);
    bn12_sqr(t0, t0);
    bn12_mul(t0, t0, t1);
    bn12_copy(f, t0);
    return 0;
}

// --- points over Fp2, Jacobian (X = p, Y = p+2, Z = p+4) ---

@slots(bnf, d, a)
@pre(d < BN_NS6 && a < BN_NS6)
fn bn_pt_copy(d: u64, a: u64) -> u64 {
    bn6_copy(d, a);
    return 0;
}

@slots(bnf, d)
@pre(d < BN_NS6)
fn bn_pt_set_inf(d: u64) -> u64 {
    bn2_copy(d, BM_ONE2);
    bn2_copy(d + 2, BM_ONE2);
    bn2_copy(d + 4, BM_ZERO2);
    return 0;
}

@slots(bnf, a)
@pre(a < BN_NS6)
fn bn_pt_is_inf(a: u64) -> u64 {
    return bn2_is_zero(a + 4);
}

// Uses BT_PT+30 .. +45.
@slots(bnf, d, a)
@pre(d < BN_NS6 && a < BN_NS6)
fn bn_pt_dbl(d: u64, a: u64) -> u64 {
    if bn_pt_is_inf(a) == 1 || bn2_is_zero(a + 2) == 1 {
        bn_pt_set_inf(d);
        return 0;
    }
    let t = BT_PT + 30;
    bn2_mul(t, a, a);              // A = X^2
    bn2_mul(t + 2, a + 2, a + 2);  // B = Y^2
    bn2_mul(t + 4, t + 2, t + 2);  // C = B^2
    bn2_add(t + 6, a, t + 2);
    bn2_mul(t + 6, t + 6, t + 6);
    bn2_sub(t + 6, t + 6, t);
    bn2_sub(t + 6, t + 6, t + 4);
    bn2_add(t + 6, t + 6, t + 6);  // D
    bn2_add(t + 8, t, t);
    bn2_add(t + 8, t + 8, t);      // E = 3A
    bn2_mul(t + 10, t + 8, t + 8); // F = E^2
    bn2_mul(t + 12, a + 2, a + 4);
    bn2_add(d + 4, t + 12, t + 12); // Z3 = 2 Y Z
    bn2_sub(t + 14, t + 10, t + 6);
    bn2_sub(d, t + 14, t + 6);     // X3 = F - 2D
    bn2_sub(t + 14, t + 6, d);
    bn2_mul(t + 14, t + 8, t + 14);
    bn2_add(t + 4, t + 4, t + 4);
    bn2_add(t + 4, t + 4, t + 4);
    bn2_add(t + 4, t + 4, t + 4);
    bn2_sub(d + 2, t + 14, t + 4); // Y3 = E (D - X3) - 8C
    return 0;
}

// d = a + b; d must not alias b unless it aliases a too. Uses BT_PT .. +29.
@slots(bnf, d, a, b)
@pre(d < BN_NS6 && a < BN_NS6 && b < BN_NS6)
fn bn_pt_add(d: u64, a: u64, b: u64) -> u64 {
    if bn_pt_is_inf(a) == 1 {
        bn_pt_copy(d, b);
        return 0;
    }
    if bn_pt_is_inf(b) == 1 {
        bn_pt_copy(d, a);
        return 0;
    }
    let t = BT_PT;
    bn2_mul(t, a + 4, a + 4);      // Z1Z1
    bn2_mul(t + 2, b + 4, b + 4);  // Z2Z2
    bn2_mul(t + 4, a, t + 2);      // U1
    bn2_mul(t + 6, b, t);          // U2
    bn2_mul(t + 8, a + 2, b + 4);
    bn2_mul(t + 8, t + 8, t + 2);  // S1
    bn2_mul(t + 10, b + 2, a + 4);
    bn2_mul(t + 10, t + 10, t);    // S2
    if bn2_eq(t + 4, t + 6) == 1 {
        if bn2_eq(t + 8, t + 10) == 1 {
            bn_pt_dbl(d, a);
            return 0;
        }
        bn_pt_set_inf(d);
        return 0;
    }
    bn2_sub(t + 12, t + 6, t + 4);   // H
    bn2_sub(t + 14, t + 10, t + 8);  // R
    bn2_mul(t + 16, t + 12, t + 12); // H^2
    bn2_mul(t + 18, t + 16, t + 12); // H^3
    bn2_mul(t + 20, t + 4, t + 16);  // U1 H^2
    bn2_mul(t + 22, a + 4, b + 4);
    bn2_mul(d + 4, t + 22, t + 12);  // Z3
    bn2_mul(t + 24, t + 14, t + 14);
    bn2_sub(t + 24, t + 24, t + 18);
    bn2_sub(t + 24, t + 24, t + 20);
    bn2_sub(d, t + 24, t + 20);      // X3
    bn2_sub(t + 26, t + 20, d);
    bn2_mul(t + 26, t + 14, t + 26);
    bn2_mul(t + 28, t + 8, t + 18);
    bn2_sub(d + 2, t + 26, t + 28);  // Y3
    return 0;
}

// d = k * a, k the n big-endian bytes at kaddr. d must not alias a.
@slots(bnf, d, a)
@pre(d < BN_NS6 && a < BN_NS6 && n <= 64)
@span(kaddr, n)
fn bn_pt_mul(d: u64, a: u64, kaddr: u64, n: u64) -> u64 {
    bn_pt_set_inf(d);
    let i = 0;
    while i < n fuel 64 {
        let byte = load8(kaddr + i);
        let k = 0;
        while k < 8 fuel 8 {
            bn_pt_dbl(d, d);
            if ((byte >> (7 - k)) & 1) == 1 {
                bn_pt_add(d, d, a);
            }
            k = k + 1;
        }
        i = i + 1;
    }
    return 0;
}

// Affine (x, y) of a (not infinity) into d, d+2. Uses BT_PT+46 .. +51.
@slots(bnf, d, a)
@pre(d < BN_NS6 && a < BN_NS6)
fn bn_pt_affine(d: u64, a: u64) -> u64 {
    let t = BT_PT + 46;
    bn2_inv(t, a + 4);
    bn2_mul(t + 2, t, t);
    bn2_mul(t + 4, t + 2, t);
    bn2_mul(d, a, t + 2);
    bn2_mul(d + 2, a + 2, t + 4);
    return 0;
}

// 1 if affine (x, y) = slots a, a+2 satisfies y^2 = x^3 + b (b an Fp2 slot).
@slots(bnf, a, b)
@pre(a < BN_NS6 && b < BN_NS6)
fn bn_on_curve(a: u64, b: u64) -> u64 {
    let t = BT_PT + 52;
    bn2_mul(t, a + 2, a + 2);
    bn2_mul(t + 2, a, a);
    bn2_mul(t + 2, t + 2, a);
    bn2_add(t + 2, t + 2, b);
    return bn2_eq(t, t + 2);
}

// --- pairing ---
// Miller state at BT_ML: T Jacobian (t .. t+5), P (t+6 xP, t+7 yP), Q affine
// (t+8 .. t+11), pi(Q) / -pi^2(Q) (t+12 .. t+15), temps t+16 .. t+31, the
// line l at t+32 .. t+43. Lines are scaled by Fp2 factors, which the final
// exponentiation kills.

// f (BT_PAIR) *= c0 + c1 w + c3 w^3 (c0 = slot pair t+32, c1 = t+38, c3 = t+40).
fn bn_ml_mul_line() -> u64 {
    let l = BT_ML + 32;
    bn2_copy(l + 2, BM_ZERO2);
    bn2_copy(l + 4, BM_ZERO2);
    bn2_copy(l + 10, BM_ZERO2);
    bn12_mul(BT_PAIR, BT_PAIR, l);
    return 0;
}

// T = 2T, f *= tangent line at P.
fn bn_ml_dbl() -> u64 {
    let t = BT_ML;
    let l = t + 32;
    bn2_mul(t + 16, t, t);            // A = X^2
    bn2_mul(t + 18, t + 2, t + 2);    // B = Y^2
    bn2_mul(t + 20, t + 18, t + 18);  // C = B^2
    bn2_add(t + 22, t, t + 18);
    bn2_mul(t + 22, t + 22, t + 22);
    bn2_sub(t + 22, t + 22, t + 16);
    bn2_sub(t + 22, t + 22, t + 20);
    bn2_add(t + 22, t + 22, t + 22);  // D
    bn2_add(t + 24, t + 16, t + 16);
    bn2_add(t + 24, t + 24, t + 16);  // E = 3A
    bn2_mul(t + 26, t + 24, t + 24);  // F = E^2
    bn2_mul(t + 28, t + 4, t + 4);    // ZZ
    bn2_mul(t + 30, t + 2, t + 4);
    bn2_add(t + 30, t + 30, t + 30);  // Z3 = 2YZ
    // line: (Z3 ZZ) yP - (E ZZ) xP w + (E X - 2B) w^3
    bn2_mul(l, t + 30, t + 28);
    bn2_mulfp(l, l, t + 7);
    bn2_mul(l + 6, t + 24, t + 28);
    bn2_mulfp(l + 6, l + 6, t + 6);
    bn2_neg(l + 6, l + 6);
    bn2_mul(l + 8, t + 24, t);
    bn2_sub(l + 8, l + 8, t + 18);
    bn2_sub(l + 8, l + 8, t + 18);
    bn_ml_mul_line();
    // X3 = F - 2D, Y3 = E (D - X3) - 8C, Z3
    bn2_sub(t, t + 26, t + 22);
    bn2_sub(t, t, t + 22);
    bn2_sub(t + 22, t + 22, t);
    bn2_mul(t + 22, t + 24, t + 22);
    bn2_add(t + 20, t + 20, t + 20);
    bn2_add(t + 20, t + 20, t + 20);
    bn2_add(t + 20, t + 20, t + 20);
    bn2_sub(t + 2, t + 22, t + 20);
    bn2_copy(t + 4, t + 30);
    return 0;
}

// T = T + Q (Q affine at q, q+2), f *= chord at P.
@slots(bnf, q)
@pre(q < BN_NS6)
fn bn_ml_add(q: u64) -> u64 {
    let t = BT_ML;
    let l = t + 32;
    bn2_mul(t + 16, t + 4, t + 4);    // ZZ
    bn2_mul(t + 18, q, t + 16);
    bn2_sub(t + 18, t + 18, t);       // H = xQ ZZ - X
    bn2_mul(t + 20, q + 2, t + 4);
    bn2_mul(t + 20, t + 20, t + 16);
    bn2_sub(t + 20, t + 20, t + 2);   // R = yQ Z ZZ - Y
    bn2_mul(t + 22, t + 4, t + 18);   // Z3 = Z H
    // line: Z3 yP - R xP w + (R xQ - yQ Z3) w^3
    bn2_mulfp(l, t + 22, t + 7);
    bn2_mulfp(l + 6, t + 20, t + 6);
    bn2_neg(l + 6, l + 6);
    bn2_mul(l + 8, t + 20, q);
    bn2_mul(t + 24, q + 2, t + 22);
    bn2_sub(l + 8, l + 8, t + 24);
    bn_ml_mul_line();
    bn2_mul(t + 24, t + 18, t + 18);  // HH
    bn2_mul(t + 26, t + 18, t + 24);  // HHH
    bn2_mul(t + 28, t, t + 24);       // V = X HH
    bn2_mul(t + 30, t + 20, t + 20);
    bn2_sub(t + 30, t + 30, t + 26);
    bn2_sub(t + 30, t + 30, t + 28);
    bn2_sub(t + 30, t + 30, t + 28);  // X3
    bn2_sub(t + 28, t + 28, t + 30);
    bn2_mul(t + 28, t + 20, t + 28);
    bn2_mul(t + 26, t + 2, t + 26);
    bn2_sub(t + 2, t + 28, t + 26);   // Y3
    bn2_copy(t, t + 30);
    bn2_copy(t + 4, t + 22);
    return 0;
}

const BN_LOOP_HI = 7;      // 6u+2 = 0x19d797039be763ba8 (65 bits)
const BN_LOOP_LO = 11347224129447541672;  // its low 64 bits

fn bn_pair_begin() -> u64 {
    bn_init();
    bn12_one(BT_PAIR + 12);
    return 0;
}

// Multiply the running product by the Miller value of (P, Q): P = affine G1
// (slots p, p+1), Q = affine twist point (slots q .. q+3), both valid and
// not infinity, Q in G2.
@slots(bnf, p, q)
@pre(p < BN_NS6 && q < BN_NS6)
fn bn_pair_add(p: u64, q: u64) -> u64 {
    let t = BT_ML;
    bn_copy(t + 6, p);
    bn_copy(t + 7, p + 1);
    bn2_copy(t + 8, q);
    bn2_copy(t + 10, q + 2);
    bn2_copy(t, q);
    bn2_copy(t + 2, q + 2);
    bn2_copy(t + 4, BM_ONE2);
    bn12_one(BT_PAIR);
    // bits of 6u+2 below the top one (bit 64)
    let i = 0;
    while i < 64 fuel 64 {
        let bit = (BN_LOOP_LO >> (63 - i)) & 1;
        bn12_sqr(BT_PAIR, BT_PAIR);
        bn_ml_dbl();
        if bit == 1 {
            bn_ml_add(t + 8);
        }
        i = i + 1;
    }
    // Q1 = pi(Q) = (conj(x) g1, conj(y) g2)
    bn2_conj(t + 12, t + 8);
    bn2_mul(t + 12, t + 12, BM_G1);
    bn2_conj(t + 14, t + 10);
    bn2_mul(t + 14, t + 14, BM_G2);
    bn_ml_add(t + 12);
    // -Q2 = -pi^2(Q) = (conj(x1) g1, -conj(y1) g2)
    bn2_conj(t + 12, t + 12);
    bn2_mul(t + 12, t + 12, BM_G1);
    bn2_conj(t + 14, t + 14);
    bn2_mul(t + 14, t + 14, BM_G2);
    bn2_neg(t + 14, t + 14);
    bn_ml_add(t + 12);
    bn12_mul(BT_PAIR + 12, BT_PAIR + 12, BT_PAIR);
    return 0;
}

// 1 when the product of the pairings added since bn_pair_begin is one.
fn bn_pair_check() -> u64 {
    let f = BT_PAIR + 12;
    bn_final_exp(f);
    return bn12_is_one(f);
}

@once fn bn_init() -> u64 {
    if bn_ready == 1 {
        return 0;
    }
    bn_ready = 1;
    bpl[0] = 142409031; bpl[1] = 34128237; bpl[2] = 30051644; bpl[3] = 111744647;
    bpl[4] = 140351361; bpl[5] = 191371285; bpl[6] = 163074117; bpl[7] = 236132866;
    bpl[8] = 6573682; bpl[9] = 3;
    let k = 0;
    while k < BK_N fuel 20 {
        bn_zero_raw(BK_RAW + k);
        let i = 0;
        while i < 64 fuel 64 {
            bn_push(BK_RAW + k, 16, bn_hexval(bn_khex[k * 64 + i]));
            i = i + 1;
        }
        k = k + 1;
    }
    bn_rbytes = bufaddr(bn_rbuf);
    k = 0;
    while k < 32 fuel 32 {
        bn_rbuf[k] = (bn_hexval(bn_khex[BK_R * 64 + 2 * k]) * 16 + bn_hexval(bn_khex[BK_R * 64 + 2 * k + 1]));
        k = k + 1;
    }
    bn_zero_raw(BM_ZERO);
    bn_zero_raw(BM_RAW1);
    bnf[BM_RAW1 * BNL] = 1;
    bn_mul(BM_ONE, BM_RAW1, BK_R2);
    bn_add(BM_THREE, BM_ONE, BM_ONE);
    bn_add(BM_THREE, BM_THREE, BM_ONE);
    k = 0;
    while k < 6 fuel 6 {
        bn_mul(BM_B2 + k, BK_B2 + k, BK_R2);
        k = k + 1;
    }
    k = 0;
    while k < 10 fuel 10 {
        bn_mul(BM_GAM + k, BK_GAM + k, BK_R2);
        k = k + 1;
    }
    bn_copy(BM_ONE2, BM_ONE);
    bn_copy(BM_ONE2 + 1, BM_ZERO);
    bn_copy(BM_ZERO2, BM_ZERO);
    bn_copy(BM_ZERO2 + 1, BM_ZERO);
    return 0;
}

