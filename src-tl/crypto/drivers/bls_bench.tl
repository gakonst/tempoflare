// BLS12-381 throughput bench (no Python): builds its own inputs with the
// library (hash_to_G1 points, multiples of the G2 generator, a MinSig key
// and signature, EIP-2537 encodings), checks that the signature verifies and
// that the EIP-2537 pairing check holds, then times each op on process CPU
// time (clock_gettime CLOCK_PROCESS_CPUTIME_ID; SHA-256 on the generated
// code the node uses, sha256_use_jit): the call count doubles until
// a run takes >= bb_target ns, best of three such runs. Prints
// "bench <name> <ops/s> <ns/op>". Usage: bls_bench [quick] (quick: 50 ms
// runs instead of 300 ms; a t in that argument, as in "t" or "qt", times
// the tl0 bodies instead of bls12381_jit.tl's kernels); a second argument, a decimal bit mask of the ops
// (bit i: op i in bb_names), runs only those. Build and run:
// tests/crypto/bls/bench.sh.

var bb_ts: [u8; 16];
var bb_arg: [u8; 16];
var bb_mask: u64;
var bb_target: u64;
var bb_seed: u64;
var bb_msg: [u8; 64] = "tempo block 0000000000000000000000000000000000000000000000000000";
var bb_names: [u8; 1024] = "fp_mul fp_sqr fp_inv fp2_mul fp12_mul cyc_sqr g1_ct_mul g2_ct_mul g1_subgroup g2_subgroup g1_decompress g2_decompress pairing hash_to_g1 minsig_verify(H-given) minsig_verify(H-given,cold-key) minsig_verify(msg) eip2537_pairing_check(2) eip2537_g1msm(1) eip2537_g1msm(8) eip2537_g1msm(128) eip2537_g2msm(1) eip2537_g2msm(8) eip2537_g2msm(128) eip2537_map_g2 miller_loop(2,lines) final_exp_cube fp_add fp2_sqr eip2537_map_g1 hash_to_g2 eip2537_g1msm(2) eip2537_g1msm(4) eip2537_g1msm(16) eip2537_g1msm(32) eip2537_g1msm(64) eip2537_g2msm(2) eip2537_g2msm(4) eip2537_g2msm(16) eip2537_g2msm(32) eip2537_g2msm(64) ";

const BB_NOPS = 41;
var bb_lt: u64;
// Slots (free in every layer): scalars and points.
@slots(fe, 1) const BB_SK = 13000;
@slots(fe, 1) const BB_K = 13001;
@slots(fe, 2) const BB_P = 13002;
@slots(fe, 4) const BB_Q = 13004;
@slots(fe, 2) const BB_H = 13008;
@slots(fe, 1) const BB_SIG = 13010;
@slots(fe, 9) const BB_PK = 13011;
@slots(fe, 20) const BB_X = 13020;
@slots(fe, 20) const BB_Y = 13040;
@slots(fe, 40) const BB_T = 13060;
@slots(fe, 200) const BB_PJ = 13100;

// EIP-2537 inputs and output (bb_setup): map_fp2_to_G2's 128 bytes, the
// pairing check's 768, 128 G1 and 128 G2 MSM terms, one result.
var bb_in: [u8; 128];
var bb_pin: [u8; 768];
var bb_g1in: [u8; 20480];
var bb_g2in: [u8; 36864];
var bb_out: [u8; 512];
var bb_msk: [u8; 1] = "P";
// The point counts of the eip2537_g1msm / g2msm ops 31..40.
var bb_msmk: [u64; 5];

// The little-endian word at bytes o..o+8 of bb_ts.
@pre(o <= 8)
fn bb_ts64(o: u64) -> u64 {
    let v = 0;
    let i = 8;
    while i > 0 fuel 8 {
        i = i - 1;
        v = (v << 8) | bb_ts[o + i];
    }
    return v;
}

fn bb_now() -> u64 {
    if syscall6(228, 2, bufaddr(bb_ts), 0, 0, 0, 0) != 0 {
        exit(90);
    }
    return wadd(wmul(bb_ts64(0), 1000000000), bb_ts64(8));
}

@trusted("the argv intrinsic: at most 16 bytes of argument i into the 16-byte bb_arg; its length")
fn bb_argv(i: u64) -> u64 {
    return argv(i, bb_arg, 0, 16);
}

// splitmix64
fn bb_rand() -> u64 {
    bb_seed = wadd(bb_seed, 11400714819323198485);
    let z = bb_seed;
    z = wmul(z ^ (z >> 30), 13787848793156543929);
    z = wmul(z ^ (z >> 27), 10723151780598845931);
    return z ^ (z >> 31);
}

// Raw slot d = a random value below 2^252 (a valid scalar, mod-r free).
@slots(fe, d)
fn bb_rand_raw(d: u64) -> u64 {
    fp_zero_raw(d);
    let i = 0;
    while i < 63 fuel 63 {
        fp_push_hex(d, bb_rand() & 15);
        i = i + 1;
    }
    return 0;
}

fn bb_word(w: u64) -> u64 {
    let i = 0;
    let k = 0;
    while k < w fuel 64 {
        while i < 1023 && bb_names[i] != ' ' fuel 1024 {
            i = i + 1;
        }
        if i < 1023 {
            i = i + 1;
        }
        k = k + 1;
    }
    while i < 1023 && bb_names[i] != ' ' fuel 1024 {
        put(bb_names[i]);
        i = i + 1;
    }
    return 0;
}

fn bb_die(code: u64) -> ! {
    put('b'); put('e'); put('n'); put('c'); put('h'); put(':'); put(' ');
    put('s'); put('e'); put('l'); put('f'); put('-'); put('c'); put('h'); put('e'); put('c'); put('k');
    put(' '); put_num(code); put(10);
    flush();
    exit(1);
    return 0;
}

// The op under test, n times.
fn bb_run(op: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 100000000 fuel 100000000 {
        if op == 0 { ct_fp_mul(BB_X, BB_X, BB_X + 1); }
        if op == 1 { ct_fp_sqr(BB_X, BB_X); }
        if op == 2 { ct_fp_inv(BB_X + 2, BB_X); }
        if op == 3 { ct_fp2_mul(BB_X, BB_X, BB_X + 2); }
        if op == 4 { ct_fp12_mul(BB_Y, BB_Y, BB_T); }
        if op == 5 { bp_cyc_sqr(BB_Y, BB_Y); }
        if op == 6 { ct_g1_from_affine(BB_PJ, BB_P); ct_g1_mul(BB_PJ, BB_PJ, BB_K); }
        if op == 7 { ct_g2_from_affine(BB_PJ, BB_Q); ct_g2_mul(BB_PJ, BB_PJ, BB_K); }
        if op == 8 { ct_g1_from_affine(BB_PJ, BB_P); g1_in_subgroup(BB_PJ); }
        if op == 9 { ct_g2_from_affine(BB_PJ, BB_Q); g2_in_subgroup(BB_PJ); }
        if op == 10 { g1_decompress(BB_PJ, BB_SIG); }
        if op == 11 { g2_decompress(BB_PJ, BB_PK); }
        if op == 12 { pairing(BB_Y, BB_P, BB_Q); }
        if op == 13 { hash_to_g1(BB_PJ, bb_msg, 64, bls_dst_pop, 43); }
        if op == 14 { minsig_verify(BB_SIG, BB_PK, BB_H); }
        if op == 15 {
            let c = 0;
            while c < BL_NCACHE fuel 8 {
                bl_cvalid[c] = 0;
                c = c + 1;
            }
            minsig_verify(BB_SIG, BB_PK, BB_H);
        }
        if op == 16 { minsig_verify_msg(BB_SIG, BB_PK, bb_msg, 64); }
        if op == 17 { bls2537_call(15, bb_pin, 768, bb_out); }
        if op == 18 { bls2537_call(12, bb_g1in, 160, bb_out); }
        if op == 19 { bls2537_call(12, bb_g1in, 160 * 8, bb_out); }
        if op == 20 { bls2537_call(12, bb_g1in, 160 * 128, bb_out); }
        if op == 21 { bls2537_call(14, bb_g2in, 288, bb_out); }
        if op == 22 { bls2537_call(14, bb_g2in, 288 * 8, bb_out); }
        if op == 23 { bls2537_call(14, bb_g2in, 288 * 128, bb_out); }
        if op == 24 { bls2537_call(17, bb_in, 128, bb_out); }
        if op == 25 {
            ct_fp_copy(PAIR_P, BB_P);
            ct_fp_copy(PAIR_P + 1, BB_P + 1);
            ct_fp_copy(PAIR_P + 2, BB_H);
            ct_fp_copy(PAIR_P + 3, BB_H + 1);
            bl_lb[0] = bl_gen_lines();
            bl_lb[1] = bb_lt;
            miller_multi(BB_T + 12, 2);
        }
        if op == 26 { final_exp_cube(BB_T + 12, BB_Y); }
        if op == 27 { ct_fp_add(BB_X, BB_X, BB_X + 1); }
        if op == 28 { ct_fp2_sqr(BB_X + 2, BB_X + 2); }
        if op == 29 { bls2537_call(16, bb_in, 64, bb_out); }
        if op == 30 { hash_to_g2(BB_PJ, bb_msg, 64, bls_dst_pop, 43); }
        if op >= 31 && op <= 35 { bls2537_call(12, bb_g1in, 160 * bb_msmk[op - 31], bb_out); }
        if op >= 36 && op <= 40 { bls2537_call(14, bb_g2in, 288 * bb_msmk[op - 36], bb_out); }
        i = i + 1;
    }
    return 0;
}

// v hundredths -> "v/100.vv"
fn bb_putc(v: u64) -> u64 {
    put_num(v / 100);
    put('.');
    put('0' + (v / 10) % 10);
    put('0' + v % 10);
    return 0;
}

fn bb_time(op: u64) -> u64 {
    let best = 0;
    let bestn = 1;
    let rep = 0;
    while rep < 3 fuel 3 {
        let n = 1;
        let dt = 0;
        let k = 0;
        while k < 40 fuel 40 {
            let t0 = bb_now();
            bb_run(op, n);
            dt = wsub(bb_now(), t0);
            if dt >= bb_target {
                break;
            }
            if n < 1099511627776 {
                n = n * 2;
            }
            k = k + 1;
        }
        // keep the lowest ns per call
        if best == 0 || wmul(dt, bestn) < wmul(best, n) {
            best = dt;
            bestn = n;
        }
        rep = rep + 1;
    }
    put('b'); put('e'); put('n'); put('c'); put('h'); put(' ');
    bb_word(op);
    put(' ');
    if best == 0 || bestn == 0 || bestn >= 184467440 {
        bb_die(6);
    }
    bb_putc(bestn * 100000000000 / best);
    put(' ');
    put_num(best / bestn);
    put(10);
    flush();
    return 0;
}

// Inputs and self-checks.
fn bb_setup() -> u64 {
    bb_seed = 2537;
    // P = hash_to_G1("P"), Q = k G2.
    hash_to_g1(BB_P, bb_msk, 1, bls_dst_pop, 43);
    bb_rand_raw(BB_K);
    ct_g2_from_affine(BB_PJ, S_G2GEN);
    ct_g2_mul(BB_PJ, BB_PJ, BB_K);
    ct_g2_to_affine(BB_Q, BB_PJ);
    // MinSig key and signature on bb_msg.
    bb_rand_raw(BB_SK);
    hash_to_g1(BB_H, bb_msg, 64, bls_dst_pop, 43);
    ct_g1_from_affine(BB_PJ, BB_H);
    ct_g1_mul(BB_PJ, BB_PJ, BB_SK);
    ct_g1_to_affine(BB_T, BB_PJ);
    g1_compress(BB_SIG, BB_T, 0);
    ct_g2_from_affine(BB_PJ, S_G2GEN);
    ct_g2_mul(BB_PJ, BB_PJ, BB_SK);
    ct_g2_to_affine(BB_T, BB_PJ);
    g2_compress(BB_PK, BB_T, 0);
    if minsig_verify(BB_SIG, BB_PK, BB_H) != 1 {
        bb_die(1);
    }
    bb_lt = bls_pk_lines(BB_PK);
    if minsig_verify_msg(BB_SIG, BB_PK, bb_msg, 64) != 1 {
        bb_die(2);
    }
    // Field inputs.
    ct_fp_copy(BB_X, BB_P);
    ct_fp_copy(BB_X + 1, BB_P + 1);
    ct_fp2_copy(BB_X + 2, BB_Q);
    pairing(BB_Y, BB_P, BB_Q);
    pairing(BB_T, BB_H, BB_Q);
    // EIP-2537: pairing check e(P, Q) e(-P, Q) == 1.
    ct_g1_from_affine(BB_PJ, BB_P);
    ep_g1_out(bb_pin, BB_PJ);
    ct_g2_from_affine(BB_PJ, BB_Q);
    ep_g2_out(bufaddr(bb_pin) + 128, BB_PJ);
    ct_g1_from_affine(BB_PJ, BB_P);
    ct_g1_neg(BB_PJ, BB_PJ);
    ep_g1_out(bufaddr(bb_pin) + 384, BB_PJ);
    ct_g2_from_affine(BB_PJ, BB_Q);
    ep_g2_out(bufaddr(bb_pin) + 512, BB_PJ);
    if bls2537_call(15, bb_pin, 768, bb_out) != 32 || bb_out[31] != 1 {
        bb_die(3);
    }
    // MSM inputs: 128 points P, 2P, ... (Q, 2Q, ...) with random scalars.
    ct_g1_from_affine(BB_PJ + 10, BB_P);
    ct_g1_copy(BB_PJ, BB_PJ + 10);
    ct_g2_from_affine(BB_PJ + 30, BB_Q);
    ct_g2_copy(BB_PJ + 20, BB_PJ + 30);
    let i = 0;
    while i < 128 fuel 128 {
        ep_g1_out(bufaddr(bb_g1in) + 160 * i, BB_PJ);
        ep_g2_out(bufaddr(bb_g2in) + 288 * i, BB_PJ + 20);
        let j = 0;
        while j < 32 fuel 32 {
            let b = bb_rand() & 255;
            bb_g1in[160 * i + 128 + j] = b;
            bb_g2in[288 * i + 256 + j] = b;
            j = j + 1;
        }
        ct_g1_add(BB_PJ, BB_PJ, BB_PJ + 10);
        ct_g2_add(BB_PJ + 20, BB_PJ + 20, BB_PJ + 30);
        i = i + 1;
    }
    if bls2537_call(12, bb_g1in, 160 * 8, bb_out) != 128 || bls2537_call(14, bb_g2in, 288 * 8, bb_out) != 256 {
        bb_die(4);
    }
    // map_fp2_to_G2 input: the first two coordinates of Q.
    i = 0;
    while i < 128 fuel 128 {
        bb_in[i] = bb_g2in[i];
        i = i + 1;
    }
    if bls2537_call(17, bb_in, 128, bb_out) != 256 || bls2537_call(16, bb_in, 64, bb_out) != 128 {
        bb_die(5);
    }
    return 0;
}

fn main() -> u64 {
    // SHA-256 on SHA-NI (else x86-64) code, as the node runs it
    // (hash_use_jit): expand_message_xmd in hash_to_g1 / hash_to_g2
    sha256_use_jit();
    bls2537_init();
    bb_target = 300000000;
    if argc() > 1 {
        let n1 = bb_argv(1);
        let k1 = 0;
        while k1 < n1 && k1 < 16 fuel 16 {
            if bb_arg[k1] == 'q' {
                bb_target = 50000000;
            }
            if bb_arg[k1] == 't' {
                bj_on = 0;
            }
            k1 = k1 + 1;
        }
    }
    bb_msmk[0] = 2;
    bb_msmk[1] = 4;
    bb_msmk[2] = 16;
    bb_msmk[3] = 32;
    bb_msmk[4] = 64;
    bb_mask = 0;
    if argc() > 2 {
        let n = bb_argv(2);
        let k = 0;
        while k < n && k < 16 fuel 16 {
            bb_mask = wsub(wadd(wmul(bb_mask, 10), bb_arg[k]), '0');
            k = k + 1;
        }
    }
    bb_setup();
    let op = 0;
    while op < BB_NOPS fuel 64 {
        if bb_mask == 0 || ((bb_mask >> op) & 1) == 1 {
            bb_time(op);
        }
        op = op + 1;
    }
    return 0;
}
