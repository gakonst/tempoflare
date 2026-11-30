// BLS12-381 test driver: reads vector lines "op tok tok ..." (hex tokens)
// from stdin, runs op on the inputs and compares with the expected tokens
// on the same line; prints "fail <line> <op>" per mismatch and
// "pass <n> fail <m>" at the end. Build:
//   tlc build0 src-tl/rt.tl src-tl/crypto/bls12381_consts.tl
//     src-tl/crypto/bls12381_fp.tl src-tl/crypto/bls12381_tower.tl
//     src-tl/crypto/bls12381_curve.tl src-tl/crypto/bls12381_pairing.tl
//     src-tl/crypto/drivers/bls_test.tl -o bls_test

@slots(fe, 1024) const D_RAW = 4096;
@slots(fe, 1024) const D_IN = 5120;
@slots(fe, 16) const D_OUT = 6144;
@slots(fe, 96) const D_TMP = 7168;

const D_TOK = 65536;   // bytes of one "#hex" token

@range(MAX_SRC) var pos: u64;
@range(1024) var ntok: u64;
var n_pass: u64;
var n_fail: u64;
// "#hex" byte-string tokens of the current line: token i's bt_len[i] bytes
// at d_byt[D_TOK * i..]
var d_byt: [u8; 1048576];
@range(65536) var bt_len: [u64; 16];
@range(16) var nbt: u64;
var d_xo: [u8; 8192];

// Parse the next line holding an op into raw slots D_RAW.. and Montgomery
// D_IN.. (and its "#hex" tokens into d_byt); returns the op (first token)
// or 0 at end of input.
fn read_line() -> u64 {
    ntok = 0;
    nbt = 0;
    let op = 0;
    let first = 1;
    let p = pos;
    let lm = 0;
    if len > 0 {
        lm = len - 1;
    }
    let it = 0;
    while it < MAX_SRC && p < len fuel MAX_SRC {
        it = it + 1;
        let c = src[p];
        if c == 10 {
            p = p + 1;
            if first == 0 {
                pos = p;
                return op;
            }
        } else if c == 32 {
            p = p + 1;
        } else if c == 35 && first == 1 {
            while p < len && src[p] != 10 fuel MAX_SRC {
                p = p + 1;
            }
        } else if c == 35 {
            p = p + 1;
            let k = nbt;
            if k >= 16 {
                exit(5);
            }
            let nb = 0;
            while p < lm && nb < D_TOK && hexval(src[p]) < 16 fuel D_TOK {
                d_byt[D_TOK * k + nb] = (hexval(src[p]) * 16 + hexval(src[p + 1])) & 255;
                nb = nb + 1;
                p = p + 2;
            }
            bt_len[k] = nb;
            nbt = k + 1;
        } else if first == 1 {
            op = 0;
            let k = 0;
            while k < 32 && p < len && hexval(src[p]) < 16 fuel 32 {
                op = wadd(wmul(op, 16), hexval(src[p]));
                p = p + 1;
                k = k + 1;
            }
            first = 0;
        } else {
            let t = ntok;
            if t >= 1024 {
                exit(5);
            }
            let sl = D_RAW + t;
            fp_zero_raw(sl);
            let k = 0;
            while k < 200 && p < len && hexval(src[p]) < 16 fuel 200 {
                fp_push_hex(sl, hexval(src[p]));
                p = p + 1;
                k = k + 1;
            }
            ct_fp_to_mont(D_IN + t, sl);
            ntok = t + 1;
        }
    }
    pos = p;
    if first == 0 {
        return op;
    }
    return 0;
}

// Byte token i's room (its bytes are the first bt_len[i]).
@span(return, 65536) @pre(i < 16)
fn bt_at(i: u64) -> u64 {
    return bufaddr(d_byt) + D_TOK * i;
}

// Compare n Fp slots at D_OUT with the expected at D_IN + off.
@pre(off <= 1024 && n <= 16)
fn check_out(off: u64, n: u64) -> u64 {
    let ok = 1;
    let i = 0;
    while i < n fuel 16 {
        ok = ok & ct_fp_eq(D_OUT + i, D_IN + off + i);
        i = i + 1;
    }
    return ok;
}

@pre(off <= 1024 && n <= 16)
fn check_raw(off: u64, n: u64) -> u64 {
    let ok = 1;
    let i = 0;
    while i < n fuel 16 {
        ok = ok & ct_fp_eq(D_OUT + i, D_RAW + off + i);
        i = i + 1;
    }
    return ok;
}

fn run_op(op: u64) -> u64 {
    let a = D_IN;
    let o = D_OUT;
    if op == 1 { ct_fp_add(o, a, a + 1); return check_out(2, 1); }
    if op == 2 { ct_fp_sub(o, a, a + 1); return check_out(2, 1); }
    if op == 3 { ct_fp_mul(o, a, a + 1); return check_out(2, 1); }
    if op == 4 { ct_fp_inv(o, a); return check_out(1, 1); }
    if op == 5 { ct_fp_sqrt_cand(o, a); return check_out(1, 1); }
    if op == 6 { ct_fp2_mul(o, a, a + 2); return check_out(4, 2); }
    if op == 7 { ct_fp2_inv(o, a); return check_out(2, 2); }
    if op == 8 { ct_fp2_sqr(o, a); return check_out(2, 2); }
    if op == 9 { ct_fp6_mul(o, a, a + 6); return check_out(12, 6); }
    if op == 10 { ct_fp6_inv(o, a); return check_out(6, 6); }
    if op == 11 { ct_fp12_mul(o, a, a + 12); return check_out(24, 12); }
    if op == 12 { ct_fp12_sqr(o, a); return check_out(12, 12); }
    if op == 13 { ct_fp12_inv(o, a); return check_out(12, 12); }
    if op == 14 { ct_fp12_frob(o, a, 1); return check_out(12, 12); }
    if op == 15 { ct_fp12_frob(o, a, 2); return check_out(12, 12); }
    if op == 16 { ct_fp12_frob(o, a, 3); return check_out(12, 12); }
    return run_op2(op);
}

fn bls_test_drv_main() -> u64 {
    bls_init();
    curve_init();
    pairing_init();
    h2c_init();
    read_all();
    pos = 0;
    let line = 0;
    while line < 1048576 fuel 1048576 {
        let op = read_line();
        if op == 0 {
            break;
        }
        line = line + 1;
        if run_op(op) == 1 {
            n_pass = wadd(n_pass, 1);
        } else {
            n_fail = wadd(n_fail, 1);
            put('f'); put('a'); put('i'); put('l'); put(' ');
            put_num(line); put(' '); put_num(op); put(10);
        }
    }
    put('p'); put('a'); put('s'); put('s'); put(' ');
    put_num(n_pass);
    put(' '); put('f'); put('a'); put('i'); put('l'); put(' ');
    put_num(n_fail);
    put(10);
    flush();
    return n_fail != 0;
}

@pre(i < 1024)
fn rawv(i: u64) -> u64 {
    return fe[(D_RAW + i) * NL];
}

@pre(i <= 1024 && n <= 16 && infi < 1024)
fn same_out(i: u64, n: u64, inf: u64, infi: u64) -> u64 {
    let ok = check_out(i, n);
    if inf != rawv(infi) {
        return 0;
    }
    return ok;
}

fn run_op2(op: u64) -> u64 {
    let a = D_IN;
    let o = D_OUT;
    let t = D_TMP;
    let r = D_RAW;
    if op == 17 {
        ct_g1_from_affine(t, a);
        ct_g1_from_affine(t + 3, a + 2);
        ct_g1_add(t, t, t + 3);
        return same_out(4, 2, ct_g1_to_affine(o, t), 6);
    }
    if op == 18 {
        ct_g1_from_affine(t, a);
        ct_g1_dbl(t, t);
        return same_out(2, 2, ct_g1_to_affine(o, t), 4);
    }
    if op == 19 {
        ct_g1_from_affine(t, a);
        ct_g1_mul(t, t, r + 2);
        return same_out(3, 2, ct_g1_to_affine(o, t), 5);
    }
    if op == 20 {
        ct_g2_from_affine(t, a);
        ct_g2_from_affine(t + 6, a + 4);
        ct_g2_add(t, t, t + 6);
        return same_out(8, 4, ct_g2_to_affine(o, t), 12);
    }
    if op == 21 {
        ct_g2_from_affine(t, a);
        ct_g2_dbl(t, t);
        return same_out(4, 4, ct_g2_to_affine(o, t), 8);
    }
    if op == 22 {
        ct_g2_from_affine(t, a);
        ct_g2_mul(t, t, r + 4);
        return same_out(5, 4, ct_g2_to_affine(o, t), 9);
    }
    if op == 23 {
        let c = g1_decompress(o, r);
        if c != rawv(1) {
            return 0;
        }
        if c == 0 {
            return 1;
        }
        return check_out(2, 2);
    }
    if op == 24 {
        g1_compress(o, a, rawv(2));
        return check_raw(3, 1);
    }
    if op == 25 {
        let c = g2_decompress(o, r);
        if c != rawv(2) {
            return 0;
        }
        if c == 0 {
            return 1;
        }
        return check_out(3, 4);
    }
    if op == 26 {
        g2_compress(o, a, rawv(4));
        return check_raw(5, 2);
    }
    if op == 27 {
        let ok = g1_on_curve(a);
        ct_g1_from_affine(t, a);
        if ok == 1 {
            ok = g1_in_subgroup(t);
        }
        return ok == rawv(2);
    }
    if op == 28 {
        let ok = g2_on_curve(a);
        ct_g2_from_affine(t, a);
        if ok == 1 {
            ok = g2_in_subgroup(t);
        }
        return ok == rawv(4);
    }
    return run_op3(op);
}

fn run_op3(op: u64) -> u64 {
    let a = D_IN;
    let o = D_OUT;
    let t = D_TMP;
    let r = D_RAW;
    if op == 29 {
        pairing(o, a, a + 2);
        return check_out(6, 12);
    }
    if op == 30 {
        // e(aP, bQ) == e(P, Q)^(ab mod r), raw a, b, ab at tokens 6, 7, 8
        ct_g1_from_affine(t, a);
        ct_g1_mul(t, t, r + 6);
        ct_g1_to_affine(t + 3, t);
        ct_g2_from_affine(t + 6, a + 2);
        ct_g2_mul(t + 6, t + 6, r + 7);
        ct_g2_to_affine(t + 12, t + 6);
        pairing(t + 20, t + 3, t + 12);
        pairing(t + 40, a, a + 2);
        fp12_pow(t + 40, t + 40, r + 8, 280);
        return ct_fp12_eq(t + 20, t + 40);
    }
    if op == 31 {
        return minsig_verify(r, r + 1, a + 3) == rawv(5);
    }
    if op == 32 {
        // G1 x y inf k -> x y inf (inf 1: the input is infinity)
        ct_g1_from_affine(t, a);
        if rawv(2) == 1 {
            ct_g1_set_inf(t);
        }
        ct_g1_mul(t, t, r + 3);
        return same_out(4, 2, ct_g1_to_affine(o, t), 6);
    }
    if op == 33 {
        // G2 x0 x1 y0 y1 inf k -> x0 x1 y0 y1 inf
        ct_g2_from_affine(t, a);
        if rawv(4) == 1 {
            ct_g2_set_inf(t);
        }
        ct_g2_mul(t, t, r + 5);
        return same_out(6, 4, ct_g2_to_affine(o, t), 10);
    }
    if op >= 80 {
        return run_op4(op);
    }
    return 0;
}

// ---- hash_to_G1, message-level MinSig, Fr and threshold ops ----
// Byte-string tokens are written "#hex" ("#" alone is empty); they are
// stored in d_byt (bt_at) and do not take a slot.

@span(a, n, b, n)
fn bytes_eq(a: u64, b: u64, n: u64) -> u64 {
    let x = 0;
    let i = 0;
    while i < n && i < 1048576 fuel 1048576 {
        x = x | (load8(a + i) ^ load8(b + i));
        i = i + 1;
    }
    return x == 0;
}

@slots(fe, d, want)
fn fr_raw_check(d: u64, want: u64) -> u64 {
    ct_fr_from_mont(D_TMP + 60, d);
    return ct_fp_eq(D_TMP + 60, want);
}

fn run_op4(op: u64) -> u64 {
    let a = D_IN;
    let o = D_OUT;
    let t = D_TMP;
    let r = D_RAW;
    let l0 = bt_len[0];
    let l1 = bt_len[1];
    if op == 80 {
        let n = rawv(0);
        if n > 8160 || l1 > 255 {
            return 0;
        }
        expand_message_xmd(bt_at(0), l0, bt_at(1), l1, n, bufaddr(d_xo));
        if bt_len[2] != n {
            return 0;
        }
        return bytes_eq(bufaddr(d_xo), bt_at(2), n);
    }
    if op == 81 {
        if l1 > 255 {
            return 0;
        }
        hash_to_field_g1(o, bt_at(0), l0, bt_at(1), l1);
        return check_out(0, 2);
    }
    if op == 82 {
        if l1 > 255 {
            return 0;
        }
        hash_to_g1(o, bt_at(0), l0, bt_at(1), l1);
        return check_out(0, 2);
    }
    if op == 83 {
        map_to_curve_g1(o, a);
        return check_out(1, 2);
    }
    if op == 84 {
        return minsig_verify_msg(r, r + 1, bt_at(0), l0) == rawv(3);
    }
    if op == 85 {
        return minsig_verify_ns(r, r + 1, bt_at(0), l0, bt_at(1), l1) == rawv(3);
    }
    if op == 86 {
        // raw a, b, a*b, a+b, a-b, 1/a (all mod r)
        ct_fr_to_mont(t, r);
        ct_fr_to_mont(t + 1, r + 1);
        ct_fr_mul(t + 2, t, t + 1);
        let ok = fr_raw_check(t + 2, r + 2);
        ct_fr_add(t + 2, t, t + 1);
        ok = ok & fr_raw_check(t + 2, r + 3);
        ct_fr_sub(t + 2, t, t + 1);
        ok = ok & fr_raw_check(t + 2, r + 4);
        ct_fr_inv(t + 2, t);
        return ok & fr_raw_check(t + 2, r + 5);
    }
    if op == 160 {
        return jitdiff(rawv(0), rawv(1));
    }
    if op == 161 {
        return jd_inv(rawv(0), rawv(1));
    }
    if op == 150 {
        // G1 x y want: g1_in_subgroup on (x : y : 1) and on (y x : y y : y)
        // against want, and want against r (x, y) == O (ct_g1_mul)
        if g1_on_curve(a) == 0 {
            return 0;
        }
        let want = rawv(2);
        ct_g1_from_affine(t, a);
        let ok = g1_in_subgroup(t) == want;
        ct_fp_mul(t + 3, a, a + 1);
        ct_fp_mul(t + 4, a + 1, a + 1);
        ct_fp_copy(t + 5, a + 1);
        ok = ok & (g1_in_subgroup(t + 3) == want);
        ct_g1_mul(t + 6, t, K_ORD);
        return ok & (g1_is_inf(t + 6) == want);
    }
    if op == 151 {
        // G2 x0 x1 y0 y1 want, as op 150 with the scale y
        if g2_on_curve(a) == 0 {
            return 0;
        }
        let want = rawv(4);
        ct_g2_from_affine(t, a);
        let ok = g2_in_subgroup(t) == want;
        ct_fp2_mul(t + 6, a, a + 2);
        ct_fp2_mul(t + 8, a + 2, a + 2);
        ct_fp2_copy(t + 10, a + 2);
        ok = ok & (g2_in_subgroup(t + 6) == want);
        ct_g2_mul(t + 12, t, K_ORD);
        return ok & (g2_is_inf(t + 12) == want);
    }
    if op == 162 {
        return clear_check(rawv(0), rawv(1));
    }
    if op == 163 {
        return smdiff(rawv(0), rawv(1));
    }
    if op == 87 {
        // n, n participant indices, n compressed partials, expected, ok
        let n = rawv(0);
        if n > 256 {
            return 0;
        }
        let i = 0;
        while i < n fuel 256 {
            th_idx[i] = rawv(1 + i);
            ct_fp_copy(TH_CSIG + i, r + 1 + n + i);
            i = i + 1;
        }
        let ok = threshold_recover_bytes(o, n);
        if ok != rawv(2 + 2 * n) {
            return 0;
        }
        if ok == 0 {
            return 1;
        }
        return check_raw(1 + 2 * n, 1);
    }
    return 0;
}


// ---- op a0 "seed count": the generated kernels of bls12381_jit.tl against
// their tl0 bodies (bj_on 1 vs 0), count random cases per kernel (one in
// eight an edge value: 0, 1, the largest input the kernel allows), each
// also with the output aliasing the first input; outputs must match limb
// for limb. Passes trivially (prints "jitdiff off") without BMI2 / ADX.

@slots(fe, 24) const JD_IN = 7400;
@slots(fe, 20) const JD_X = 7440;
@slots(fe, 20) const JD_Y = 7460;
// tl0-body temps of g1_mul_x2_jac (t..t+6) and g2_mul_absx_jac (t..t+13)
@slots(fe, 14) const JD_SCR = 12900;
var jd_seed: u64;

fn jd_rand() -> u64 {
    jd_seed = wadd(jd_seed, 11400714819323198485);
    let z = jd_seed;
    z = wmul(z ^ (z >> 30), 13787848793156543929);
    z = wmul(z ^ (z >> 27), 10723151780598845931);
    return z ^ (z >> 31);
}

// Slot s = a value below (k + 1) p: a random element (or an edge one) plus
// k p for a random k <= kmax.
@slots(fe, s)
fn jd_fill(s: u64, kmax: u64) -> u64 {
    let o = s * NL;
    let e = jd_rand() & 7;
    let i = 0;
    while i < 5 fuel 5 {
        fe[o + i] = jd_rand();
        i = i + 1;
    }
    fe[o + 5] = jd_rand() % BFP_P5;
    let k = jd_rand() % (kmax + 1);
    if e == 0 {
        // p - 1 + kmax p: the largest allowed
        fe[o + 0] = BFP_P0 - 1;
        fe[o + 1] = BFP_P1;
        fe[o + 2] = BFP_P2;
        fe[o + 3] = BFP_P3;
        fe[o + 4] = BFP_P4;
        fe[o + 5] = BFP_P5;
        k = kmax;
    }
    if e == 1 || e == 2 {
        i = 0;
        while i < 6 fuel 6 {
            fe[o + i] = 0;
            i = i + 1;
        }
        fe[o] = e >> 1;   // e - 1
        k = 0;
    }
    while k > 0 fuel 8 {
        fe[o + 0] = adc(fe[o + 0], BFP_P0, 0);
        fe[o + 1] = adc(fe[o + 1], BFP_P1, carry());
        fe[o + 2] = adc(fe[o + 2], BFP_P2, carry());
        fe[o + 3] = adc(fe[o + 3], BFP_P3, carry());
        fe[o + 4] = adc(fe[o + 4], BFP_P4, carry());
        fe[o + 5] = adc(fe[o + 5], BFP_P5, carry());
        k = k - 1;
    }
    return 0;
}

// Slots of the first input, and of the output, per kernel kind.
fn jd_nin(kind: u64) -> u64 {
    if kind <= 5 { return 1; }
    if kind <= 7 { return 2; }
    if kind == 8 || kind == 15 || kind == 16 { return 6; }
    if kind == 13 || kind == 14 { return 3; }
    if kind == 22 { return 4; }
    if kind == 26 { return 3; }
    if kind == 27 { return 6; }
    if kind == 23 || kind == 24 { return 6; }
    if kind == 25 { return 7; }
    if kind >= 17 { return 1; }
    return 12;
}

// Kernel kind on the inputs at JD_IN.. (the second input at JD_IN + 12)
// into d (alias: d = the first input, copied there first; the Miller line
// product always works in place).
@slots(fe, d)
fn jd_op(kind: u64, d: u64, alias: u64) -> u64 {
    if alias == 1 || kind == 12 {
        let m = jd_nin(kind);
        let i = 0;
        while i < m && i < 12 fuel 12 {
            ct_fp_copy(d + i, JD_IN + i);
            i = i + 1;
        }
        return jd_run(kind, d, d);
    }
    return jd_run(kind, d, JD_IN);
}

// jd_op's kernel call with the first input at a (JD_IN, or d when aliased).
@slots(fe, d, a)
fn jd_run(kind: u64, d: u64, a: u64) -> u64 {
    let b = JD_IN + 12;
    if kind == 0 { ct_fp_mul(d, a, b); }
    if kind == 1 { ct_fp_sqr(d, a); }
    if kind == 2 { ct_fp_mul2(d, a, b, b + 1, b + 2); }
    if kind == 3 { ct_fp_add(d, a, b); }
    if kind == 4 { ct_fp_sub(d, a, b); }
    if kind == 5 { ct_fp_addnr(d, a, b); }
    if kind == 6 { ct_fp2_mul(d, a, b); }
    if kind == 7 { ct_fp2_sqr(d, a); }
    if kind == 8 { ct_fp6_mul(d, a, b); }
    if kind == 9 { ct_fp12_mul(d, a, b); }
    if kind == 10 { ct_fp12_sqr(d, a); }
    if kind == 11 { bp_cyc_sqr(d, a); }
    if kind == 12 { bp_fp12_mul_line(d, b); }
    if kind == 13 { ct_g1_add(d, a, b); }
    if kind == 14 { ct_g1_dbl(d, a); }
    if kind == 15 { ct_g2_add(d, a, b); }
    if kind == 16 { ct_g2_dbl(d, a); }
    if kind == 17 { ct_fp_inv(d, a); }
    if kind == 18 { ct_fp_sqrt_cand(d, a); }
    if kind == 19 { fp_pow_pub(d, a, S_PM34); }
    if kind == 20 { fp_pow_pub(d, a, K_PM2); }
    if kind == 21 { fp_pow_pub(d, a, K_SQ); }
    if kind == 22 {
        // x^2 a (Jacobian) and the verdict in slot d + 3
        let ok = g1_mul_x2_jac(d, a, JD_SCR);
        ct_fp_copy(d + 3, S_ZERO);
        fe[(d + 3) * NL] = ok;
    }
    if kind == 23 || kind == 24 {
        // Miller steps: T at d (6 slots), the line at d + 6 (12 slots,
        // from JD_IN + 12), P or Q, P from JD_IN + 6
        let i = 0;
        while i < 12 fuel 12 {
            ct_fp_copy(d + 6 + i, b + i);
            i = i + 1;
        }
        if kind == 23 { ml_dbl(d, d + 6, JD_IN + 6); }
        if kind == 24 { ml_add(d, d + 6, JD_IN + 6, JD_IN + 10); }
    }
    if kind == 25 {
        // |x| a on G2 (Jacobian) and the verdict in slot d + 6
        let ok = g2_mul_absx_jac(d, a, JD_SCR);
        ct_fp_copy(d + 6, S_ZERO);
        fe[(d + 6) * NL] = ok;
    }
    if kind == 26 || kind == 27 {
        // the cofactor chains on the Jacobian point at JD_IN (never
        // aliased), the counter in limb 0 of the slot after the point
        let lvl = 1;
        if kind == 27 {
            lvl = 2;
        }
        ct_fp_copy(d + 3 * lvl, S_ZERO);
        h2c_mul_jac(lvl, d, JD_IN);
    }
    // the scalar multiplications' table lookups (table and digit slot
    // filled by jitdiff)
    if kind == 28 { ct_g1_lookup(d, JD_TAB, JD_TAB + 48); }
    if kind == 29 { ct_g2_lookup(d, JD_TAB, JD_TAB + 48); }
    return 0;
}

const JD_NK = 30;
@slots(fe, 49) const JD_TAB = 13200;

// Input bounds per kind (inputs below (k + 1) p): products take up to 4p
// (one product) or 2p (two, addnr); b1 of the Fp2 product reduced.
fn jd_kmax(kind: u64, i: u64) -> u64 {
    if kind <= 1 { return 3; }
    if kind == 2 || kind == 5 { return 1; }
    if kind == 6 && i != 13 { return 1; }
    return 0;
}

fn jd_nout(kind: u64) -> u64 {
    if kind <= 5 { return 1; }
    if kind == 23 || kind == 24 { return 18; }
    if kind == 26 { return 4; }
    if kind == 27 { return 7; }
    if kind == 28 { return 3; }
    if kind == 29 { return 6; }
    return jd_nin(kind);
}

fn jitdiff(seed: u64, count: u64) -> u64 {
    if bj_on == 0 {
        put('j'); put('i'); put('t'); put('d'); put('i'); put('f'); put('f'); put(' ');
        put('o'); put('f'); put('f'); put(10);
        return 1;
    }
    jd_seed = seed;
    let bad = 0;
    let kind = 0;
    while kind < JD_NK fuel 64 {
        let n = 0;
        while n < count && n < 1000000 fuel 1000000 {
            let i = 0;
            while i < 24 fuel 24 {
                jd_fill(JD_IN + i, jd_kmax(kind, i));
                i = i + 1;
            }
            if kind >= 28 {
                // a table of 48 reduced slots, a random entry and sign
                i = 0;
                while i < 48 fuel 48 {
                    jd_fill(JD_TAB + i, 0);
                    i = i + 1;
                }
                ct_fp_copy(JD_TAB + 48, S_ZERO);
                fe[(JD_TAB + 48) * NL] = jd_rand() % (16 - 8 * (kind - 28));
                fe[(JD_TAB + 48) * NL + 1] = jd_rand() & 1;
            }
            let alias = n & 1;
            bj_on = 1;
            jd_op(kind, JD_X, alias);
            bj_on = 0;
            jd_op(kind, JD_Y, alias);
            bj_on = 1;
            let m = jd_nout(kind) * NL;
            let diff = 0;
            i = 0;
            while i < m && i < 128 fuel 128 {
                if diff == 0 && fe[JD_X * NL + i] != fe[JD_Y * NL + i] {
                    bad = wadd(bad, 1);
                    put('j'); put('i'); put('t'); put(' '); put_num(kind); put(' '); put_num(n); put(10);
                    diff = 1;
                }
                i = i + 1;
            }
            n = n + 1;
        }
        kind = kind + 1;
    }
    return bad == 0;
}


// ---- op a1 "seed count": ct_fp_inv (the safegcd kernel of
// bls12381_jit.tl, else its tl0 body) against its tl0 body and against the
// p - 2 power chain (ct_fp_pow), with a 1/a = 1, on edge inputs (0, 1, 2^k
// and p - 2^k for every k < 381, p - 1, (p - 1) / 2, (p + 1) / 2, p - 2^k -
// 1, all ones below 2^k) and count random ones, each also plus p (inputs
// below 2p).

// Slot s = p (raw limbs).
@slots(fe, s)
fn jdi_p(s: u64) -> u64 {
    let o = s * NL;
    fe[o + 0] = BFP_P0;
    fe[o + 1] = BFP_P1;
    fe[o + 2] = BFP_P2;
    fe[o + 3] = BFP_P3;
    fe[o + 4] = BFP_P4;
    fe[o + 5] = BFP_P5;
    return 0;
}

// Slot d = a - b (raw limbs, no borrow out expected).
@slots(fe, d, a, b)
fn jdi_sub(d: u64, a: u64, b: u64) -> u64 {
    let x = a * NL;
    let y = b * NL;
    let o = d * NL;
    fe[o + 0] = sbb(fe[x + 0], fe[y + 0], 0);
    fe[o + 1] = sbb(fe[x + 1], fe[y + 1], carry());
    fe[o + 2] = sbb(fe[x + 2], fe[y + 2], carry());
    fe[o + 3] = sbb(fe[x + 3], fe[y + 3], carry());
    fe[o + 4] = sbb(fe[x + 4], fe[y + 4], carry());
    fe[o + 5] = sbb(fe[x + 5], fe[y + 5], carry());
    return 0;
}

// Slot d = a + b (raw limbs).
@slots(fe, d, a, b)
fn jdi_add(d: u64, a: u64, b: u64) -> u64 {
    let x = a * NL;
    let y = b * NL;
    let o = d * NL;
    fe[o + 0] = adc(fe[x + 0], fe[y + 0], 0);
    fe[o + 1] = adc(fe[x + 1], fe[y + 1], carry());
    fe[o + 2] = adc(fe[x + 2], fe[y + 2], carry());
    fe[o + 3] = adc(fe[x + 3], fe[y + 3], carry());
    fe[o + 4] = adc(fe[x + 4], fe[y + 4], carry());
    fe[o + 5] = adc(fe[x + 5], fe[y + 5], carry());
    return 0;
}

// Slot s = 2^k (raw).
@slots(fe, s)
fn jdi_pow2(s: u64, k: u64) -> u64 {
    fp_zero_raw(s);
    fe[s * NL + k / 64] = 1 << (k % 64);
    return 0;
}

// Inverts the input at JD_IN (< p) and JD_IN + p: kernel, tl0 body and
// power chain must agree limb for limb, and a 1/a = 1 unless a = 0.
fn jdi_one(n: u64) -> u64 {
    let a = JD_IN;
    jdi_p(JD_IN + 2);
    jdi_add(JD_IN + 1, a, JD_IN + 2);
    let ok = 1;
    let v = 0;
    while v < 2 fuel 2 {
        let x = a + v;
        let on = bj_on;
        ct_fp_inv(JD_X, x);
        bj_on = 0;
        ct_fp_inv(JD_X + 1, x);
        bj_on = on;
        ct_fp_pow(JD_X + 2, x, K_PM2);
        ct_fp_mul(JD_X + 3, x, JD_X);
        let good = ct_fp_eq(JD_X, JD_X + 1) & ct_fp_eq(JD_X, JD_X + 2);
        if ct_fp_is_zero(a) == 1 {
            good = good & ct_fp_is_zero(JD_X);
        } else {
            good = good & ct_fp_eq(JD_X + 3, S_ONE);
        }
        if good == 0 {
            put('i'); put('n'); put('v'); put(' '); put_num(n); put(' '); put_num(v); put(10);
            ok = 0;
        }
        v = v + 1;
    }
    return ok;
}

fn jd_inv(seed: u64, count: u64) -> u64 {
    jd_seed = seed;
    let ok = 1;
    let n = 0;
    // 0, 1, p - 1, (p - 1) / 2, (p + 1) / 2
    fp_zero_raw(JD_IN);
    ok = ok & jdi_one(n);
    n = wadd(n, 1);
    jdi_pow2(JD_IN, 0);
    ok = ok & jdi_one(n);
    n = wadd(n, 1);
    jdi_p(JD_IN + 3);
    jdi_pow2(JD_IN + 4, 0);
    jdi_sub(JD_IN, JD_IN + 3, JD_IN + 4);
    ok = ok & jdi_one(n);
    n = wadd(n, 1);
    jdi_p(JD_IN + 3);
    let i = 0;
    while i < 6 fuel 6 {
        let hi = 0;
        if i < 5 {
            hi = fe[(JD_IN + 3) * NL + i + 1] << 63;
        }
        fe[JD_IN * NL + i] = (fe[(JD_IN + 3) * NL + i] >> 1) | hi;
        i = i + 1;
    }
    ok = ok & jdi_one(n);
    n = wadd(n, 1);
    jdi_pow2(JD_IN + 4, 0);
    jdi_add(JD_IN, JD_IN, JD_IN + 4);
    ok = ok & jdi_one(n);
    n = wadd(n, 1);
    // 2^k, p - 2^k, p - 2^k - 1, 2^k - 1
    let k = 1;
    while k < 381 fuel 380 {
        jdi_pow2(JD_IN, k);
        ok = ok & jdi_one(n);
        n = wadd(n, 1);
        jdi_p(JD_IN + 3);
        jdi_pow2(JD_IN + 4, k);
        jdi_sub(JD_IN, JD_IN + 3, JD_IN + 4);
        ok = ok & jdi_one(n);
        n = wadd(n, 1);
        jdi_pow2(JD_IN + 4, 0);
        jdi_sub(JD_IN, JD_IN, JD_IN + 4);
        ok = ok & jdi_one(n);
        n = wadd(n, 1);
        jdi_pow2(JD_IN + 3, k);
        jdi_sub(JD_IN, JD_IN + 3, JD_IN + 4);
        ok = ok & jdi_one(n);
        n = wadd(n, 1);
        k = k + 1;
    }
    // random elements below p
    let c = 0;
    while c < count && c < 1000000 fuel 1000000 {
        jd_fill(JD_IN, 0);
        ok = ok & jdi_one(n);
        n = wadd(n, 1);
        c = c + 1;
    }
    return ok;
}

// ---- op a2 "seed count": h2c_clear_affine (bls12381_h2c.tl's Jacobian
// chain) against the complete-formula chain (g1_mul_u64_pub), with the
// kernels and with the tl0 bodies: on count points q = map(u0) + map(u1)
// for random u0, u1, on q + T for T = (0, 2) of order 3 (3 divides h_eff,
// so the same result), and on T itself (infinity, reached through the
// exceptional addition the chain meets and its fallback).

@slots(fe, 24) const CC = 7500;

@slots(fe, q, want)
fn clear_same(q: u64, want: u64, winf: u64) -> u64 {
    let a = CC + 20;
    let inf = h2c_clear_affine(a, q);
    if inf != winf {
        return 0;
    }
    if inf == 1 {
        return 1;
    }
    return ct_fp_eq(a, want) & ct_fp_eq(a + 1, want + 1);
}

fn clear_check(seed: u64, count: u64) -> u64 {
    let jit = bj_on;
    let t = CC;
    let q = CC + 4;
    let u = CC + 8;
    let r = CC + 12;
    let w = CC + 16;
    ct_fp_copy(t, S_ZERO);
    ct_fp_add(t + 1, S_ONE, S_ONE);
    ct_fp_copy(t + 2, S_ONE);
    jd_seed = seed;
    let ok = 1;
    let pass = 0;
    while pass < 2 fuel 2 {
        bj_on = jit * (1 - pass);
        let n = 0;
        while n < count && n < 4096 fuel 4096 {
            jd_fill(u, 0);
            jd_fill(u + 1, 0);
            h2c_q(q, u);
            ct_g1_copy(w, q);
            g1_mul_u64_pub(w, w, H_EFF_G1);
            let winf = h2c_to_affine_pub(r, w);
            ok = ok & clear_same(q, r, winf);
            ct_g1_add(w, q, t);
            ok = ok & clear_same(w, r, winf);
            n = n + 1;
        }
        ok = ok & clear_same(t, r, 1);
        pass = pass + 1;
    }
    bj_on = jit;
    return ok;
}

// ---- op a3 "seed count": ct_g1_mul / ct_g2_mul (bls12381_curve.tl's split
// and windows) against the plain double-and-add-always ladder below on count
// random points of G1 and G2 (random multiples of a hash_to_G1 point and of
// the G2 generator) and random 256-bit scalars (any value, also >= r),
// compared in affine coordinates.

@slots(fe, 20) const SD_P = 13250;
@slots(fe, 30) const SD_T = 13270;
@slots(fe, 1) const SD_K = 13300;
@slots(fe, 1) const SD_M = 13301;

// d = k p by 256 doublings, each followed by an addition kept under a mask.
@slots(fe, d, p, k)
fn sd_g1_ref(d: u64, p: u64, k: u64) -> u64 {
    let acc = SD_T + 6;
    let tmp = SD_T + 9;
    ct_g1_set_inf(acc);
    let i = 256;
    while i > 0 fuel 256 {
        i = i - 1;
        ct_g1_dbl(acc, acc);
        ct_g1_add(tmp, acc, p);
        ct_g1_select(acc, fp_raw_bit(k, i), tmp, acc);
    }
    ct_g1_copy(d, acc);
    return 0;
}

@slots(fe, d, p, k)
fn sd_g2_ref(d: u64, p: u64, k: u64) -> u64 {
    let acc = SD_T + 6;
    let tmp = SD_T + 12;
    ct_g2_set_inf(acc);
    let i = 256;
    while i > 0 fuel 256 {
        i = i - 1;
        ct_g2_dbl(acc, acc);
        ct_g2_add(tmp, acc, p);
        ct_g2_select(acc, fp_raw_bit(k, i), tmp, acc);
    }
    ct_g2_copy(d, acc);
    return 0;
}

@slots(fe, d)
fn sd_rand_k(d: u64) -> u64 {
    fp_zero_raw(d);
    let i = 0;
    while i < 4 fuel 4 {
        fe[d * NL + i] = jd_rand();
        i = i + 1;
    }
    return 0;
}

// 1 if the projective points a and b (G1: g 1, G2: g 2) are equal.
@slots(fe, a, b)
fn sd_same(g: u64, a: u64, b: u64) -> u64 {
    let x = D_TMP + 80;
    let y = D_TMP + 90;
    if g == 1 {
        let ia = ct_g1_to_affine(x, a);
        let ib = ct_g1_to_affine(y, b);
        return ia == ib && ct_fp_eq(x, y) == 1 && ct_fp_eq(x + 1, y + 1) == 1;
    }
    let ia = ct_g2_to_affine(x, a);
    let ib = ct_g2_to_affine(y, b);
    return ia == ib && ct_fp2_eq(x, y) == 1 && ct_fp2_eq(x + 2, y + 2) == 1;
}

fn smdiff(seed: u64, count: u64) -> u64 {
    jd_seed = seed;
    let bad = 0;
    // a G1 point: hash_to_G1 of the seed's bytes (little endian)
    let i = 0;
    while i < 8 fuel 8 {
        d_xo[i] = (seed >> (8 * i)) & 255;
        i = i + 1;
    }
    hash_to_g1(SD_P + 12, bufaddr(d_xo), 8, bufaddr(bls_dst_pop), 43);
    let n = 0;
    while n < count && n < 100000 fuel 100000 {
        sd_rand_k(SD_M);
        ct_g1_from_affine(SD_P, SD_P + 12);
        sd_g1_ref(SD_P, SD_P, SD_M);
        sd_rand_k(SD_K);
        ct_g1_mul(SD_T + 20, SD_P, SD_K);
        sd_g1_ref(SD_T, SD_P, SD_K);
        if sd_same(1, SD_T, SD_T + 20) == 0 {
            bad = wadd(bad, 1);
            put('s'); put('m'); put(' '); put('1'); put(' '); put_num(n); put(10);
        }
        ct_g2_from_affine(SD_P, S_G2GEN);
        sd_g2_ref(SD_P, SD_P, SD_M);
        sd_rand_k(SD_K);
        ct_g2_mul(SD_T + 20, SD_P, SD_K);
        sd_g2_ref(SD_T, SD_P, SD_K);
        if sd_same(2, SD_T, SD_T + 20) == 0 {
            bad = wadd(bad, 1);
            put('s'); put('m'); put(' '); put('2'); put(' '); put_num(n); put(10);
        }
        n = n + 1;
    }
    return bad == 0;
}
