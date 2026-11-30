// Precompile 0x0a KZG point evaluation (EIP-4844) over the BLS12-381
// files in src-tl/crypto: checks versioned_hash = 0x01 || sha256(C)[1..],
// z, y < r, C and the proof in G1, then e(C - y G1, G2) == e(proof,
// [tau]G2 - z G2) as e(C - y G1, G2) * e(-proof, [tau]G2 - z G2) == 1, through crypto's pairing_check_multi.
// Output: FIELD_ELEMENTS_PER_BLOB (4096) and BLS_MODULUS, 32 bytes each.

@deterministic;

// [tau]G2 = g2_monomial[1] of the KZG ceremony (c-kzg-4844 trusted_setup.txt)
// and the G1 generator, compressed.
var pck_tau_hex: [u8; 192] = "b5bfd7dd8cdeb128843bc287230af38926187075cbfbefa81009a2ce615ac53d2914e5870cb452d2afaaab24f3499f72185cbfee53492714734429b7b38608e23926c911cceceac9a36851477ba4c60b087041de621000edc98edada20c1def2";
var pck_g1_hex: [u8; 96] = "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb";
var pck_r_hex: [u8; 64] = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001";

const PCK = 2000;          // fe slots 2000.. are this file's
@slots(fe, 4) const PCK_RAW = 2000;      // raw temps (4)
@slots(fe, 3) const PCK_G1 = 2004;       // G1 generator, projective (3)
@slots(fe, 6) const PCK_TAU = 2008;      // [tau]G2, projective (6)
@slots(fe, 6) const PCK_G2 = 2014;       // G2 generator, projective (6)
@slots(fe, 2) const PCK_C = 2020;        // affine (2)
@slots(fe, 2) const PCK_PI = 2022;       // affine (2)
@slots(fe, 3) const PCK_A = 2024;        // projective (3)
@slots(fe, 6) const PCK_B = 2028;        // projective (6)
@slots(fe, 12) const PCK_T = 2034;        // temps (12)
@slots(fe, 4) const PCK_AF = 1996;  // affine temps (4); transient (was 2064, inside TH_SIG)

var pck_ready: u64;
@range(140737488355328) var pck_tmp: u64;          // arena, 64 bytes

// pck_tmp, the 64-byte scratch pck_x_setup allocates.
@span(return, 64) fn pck_tmpp() -> u64 {
    if pck_tmp == 0 { rt_fatal(SPAN_BAD); return 0; }
    return pck_tmp;
}

// The 48 bytes of the [tau]G2 hex constant from hex digit o, into pck_tmp.
@pre(o <= 96)
fn pck_hex_tau(o: u64) -> u64 {
    let i = 0;
    while i < 48 fuel 48 {
        span_st8(pck_tmpp(), 64, i, (hexval(pck_tau_hex[o + 2 * i]) * 16 + hexval(pck_tau_hex[o + 2 * i + 1])) & 255);
        i = i + 1;
    }
    return 0;
}

// 1 if the 32 big-endian bytes at offset o of the 192-byte input p are < r.
@pre(o <= 160)
fn pck_lt_r(p: u64, o: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let r = hexval(pck_r_hex[2 * i]) * 16 + hexval(pck_r_hex[2 * i + 1]);
        let c = span_ld8(p, 192, o + i);
        if c < r {
            return 1;
        }
        if c > r {
            return 0;
        }
        i = i + 1;
    }
    return 0;
}

fn pck_init() -> u64 {
    if pck_ready == 1 {
        return 0;
    }
    pck_ready = 1;
    pck_x_setup();
    let i = 0;
    while i < 48 fuel 48 {
        span_st8(pck_tmpp(), 64, i, (hexval(pck_g1_hex[2 * i]) * 16 + hexval(pck_g1_hex[2 * i + 1])) & 255);
        i = i + 1;
    }
    pck_x_g1gen();
    pck_hex_tau(0);
    pck_raw_bytes(PCK_RAW, pck_tmp, 48);
    pck_hex_tau(96);
    pck_raw_bytes(PCK_RAW + 1, pck_tmp, 48);
    pck_x_tau();
    return 0;
}

@span(buf, len) fn pc_kzg(buf: u64, off: Off, len: Len) -> u64 {
    if len != 192 {
        return 1;
    }
    let p = pc_inp(buf, off, len);
    // versioned hash
    pc_sha256(pc_sub(pc_inp(buf, off, len), len, 96, 48), 0, 48, pck_tmpp());
    if span_ld8(p, 192, 0) != 1 {
        return 1;
    }
    let i = 0;
    while i < 31 fuel 31 {
        if span_ld8(pc_inp(buf, off, len), 192, 1 + i) != span_ld8(pck_tmpp(), 64, 1 + i) {
            return 1;
        }
        i = i + 1;
    }
    if pck_lt_r(p, 32) == 0 || pck_lt_r(p, 64) == 0 {
        return 1;
    }
    let cs = pck_g1(PCK_C, wadd(p, 96));
    if cs == 0 {
        return 1;
    }
    let ps = pck_g1(PCK_PI, wadd(p, 144));
    if ps == 0 {
        return 1;
    }
    if pck_x_check(p, cs, ps) == 0 {
        return 1;
    }
    i = 0;
    while i < 32 fuel 32 {
        span_st8(pc_outp(), PC_OUT_CAP, i, 0);
        span_st8(pc_outp(), PC_OUT_CAP, 32 + i, (hexval(pck_r_hex[2 * i]) * 16 + hexval(pck_r_hex[2 * i + 1])) & 255);
        i = i + 1;
    }
    span_st8(pc_outp(), PC_OUT_CAP, 30, 16);
    pc_out_len = 64;
    return 0;
}

// ---- the BLS12-381 arithmetic in src-tl/crypto (not checked yet) ----

@trusted("crypto's fp_zero_raw and fp_push_hex over the n <= 64 bytes at addr (pck_tmp or inside the 192-byte input)")
@slots(fe, d)
fn pck_raw_bytes(d: u64, addr: u64, n: u64) -> u64 {
    fp_zero_raw(d);
    let i = 0;
    while i < n fuel 64 {
        let c = load8(addr + i);
        fp_push_hex(d, c >> 4);
        fp_push_hex(d, c & 15);
        i = i + 1;
    }
    return 0;
}

fn pck_x_setup() -> u64 {
    bls_init();
    curve_init();
    pairing_init();
    pck_tmp = arena_alloc(64);
    return 0;
}

// The G1 generator from its 48 compressed bytes in pck_tmp.
fn pck_x_g1gen() -> u64 {
    pck_raw_bytes(PCK_RAW, pck_tmp, 48);
    g1_decompress(PCK_AF, PCK_RAW);
    ct_g1_from_affine(PCK_G1, PCK_AF);
    return 0;
}

// [tau]G2 from its raw coordinates at PCK_RAW, and the G2 generator.
fn pck_x_tau() -> u64 {
    g2_decompress(PCK_AF, PCK_RAW);
    ct_g2_from_affine(PCK_TAU, PCK_AF);
    ct_g2_from_affine(PCK_G2, S_G2GEN);
    return 0;
}

// Decode the compressed G1 point at addr into affine d; 0 if invalid or
// outside G1, 1 for a point, 2 for infinity.
@slots(fe, d)
fn pck_g1(d: u64, addr: u64) -> u64 {
    pck_raw_bytes(PCK_RAW, addr, 48);
    let st = g1_decompress(d, PCK_RAW);
    if st != 1 {
        return st;
    }
    ct_g1_from_affine(PCK_T, d);
    if g1_in_subgroup(PCK_T) == 0 {
        return 0;
    }
    return 1;
}

// e(C - y G1, G2) * e(-proof, [tau]G2 - z G2) == 1 for the 192-byte input
// at p (z at 32, y at 64), C at PCK_C (cs: 1 a point, 2 infinity) and the
// proof at PCK_PI (ps likewise): 1 if it holds.
fn pck_x_check(p: u64, cs: u64, ps: u64) -> u64 {
    // A = C - y G1
    pck_raw_bytes(PCK_RAW + 2, p + 64, 32);
    ct_g1_mul(PCK_T, PCK_G1, PCK_RAW + 2);
    ct_g1_neg(PCK_T, PCK_T);
    if cs == 1 {
        ct_g1_from_affine(PCK_T + 3, PCK_C);
        ct_g1_add(PCK_A, PCK_T + 3, PCK_T);
    } else {
        ct_g1_copy(PCK_A, PCK_T);
    }
    // B = [tau]G2 - z G2
    pck_raw_bytes(PCK_RAW + 3, p + 32, 32);
    ct_g2_mul(PCK_T, PCK_G2, PCK_RAW + 3);
    ct_g2_neg(PCK_T, PCK_T);
    ct_g2_add(PCK_B, PCK_TAU, PCK_T);
    let n = 0;
    if ct_g1_to_affine(PCK_AF, PCK_A) == 0 {
        ct_fp_copy(PAIR_P, PCK_AF);
        ct_fp_copy(PAIR_P + 1, PCK_AF + 1);
        ct_fp2_copy(PAIR_Q, S_G2GEN);
        ct_fp2_copy(PAIR_Q + 2, S_G2GEN + 2);
        n = 1;
    }
    if ps == 1 && ct_g2_to_affine(PCK_AF, PCK_B) == 0 {
        ct_fp_copy(PAIR_P + 2 * n, PCK_PI);
        ct_fp_neg(PAIR_P + 2 * n + 1, PCK_PI + 1);
        ct_fp2_copy(PAIR_Q + 4 * n, PCK_AF);
        ct_fp2_copy(PAIR_Q + 4 * n + 2, PCK_AF + 2);
        n = n + 1;
    }
    if n > 0 && pairing_check_multi(n) == 0 {
        return 0;
    }
    return 1;
}
