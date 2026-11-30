// Test driver for src-tl/crypto/bn254_precompile.tl over crypto/bn254.tl
// and crypto/bn254_jit.tl (build: tlc build0 rt.tl crypto/bn254.tl
// crypto/bn254_jit.tl crypto/bn254_precompile.tl crypto/drivers/bn254.tl
// -o bn). Self-checking: one vector per line on stdin, hex fields ("-"
// empty), its expected result last; '#' lines are comments:
//   a IN OUT     ecAdd (0x06), OUT 64 bytes or "fail"
//   m IN OUT     ecMul (0x07), OUT 64 bytes or "fail"
//   p IN OUT     ecPairing (0x08), OUT the 32-byte 0/1 word or "fail"
//   d N SEED     differential: N rounds of random and edge inputs (valid,
//                infinity, negated and doubled points, invalid and
//                non-canonical coordinates, odd lengths, scalars around 0,
//                r and 2^256, twist points off G2, multi-pair checks past
//                one Miller batch), each run on the generated code and on
//                crypto/bn254.tl; every case counts as a vector and passes
//                when both give the same status and bytes
// With the generated code available every a / m / p vector runs on both
// engines (two vectors each). Prints MISMATCH lines and "bn254: ok / total
// vectors"; exit 1 unless all pass.

const BND_IN = 8388672;   // one line's input bytes: MAX_SRC / 2 + 64
const BND_CI = 4672;      // a differential case's input: 24 * 192 + 64

@range(MAX_SRC) var bnd_ts: [u64; 8];
@range(MAX_SRC) var bnd_te: [u64; 8];
@range(8) var bnd_nt: u64;
var bnd_ok: u64;
var bnd_total: u64;
var bnd_line: u64;

fn bnd_hx(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    if c >= 'A' && c <= 'F' {
        return c - 'A' + 10;
    }
    exit(4);
    return 0;
}

fn bnd_nib(v: u64) -> u64 {
    if v < 10 {
        return '0' + v;
    }
    return 'a' + (v & 15) - 10;
}

// Token src[s..e) into bnd_ts/bnd_te (the first 8 tokens of a line).
fn bnd_tok(s: u64, e: u64) -> u64 {
    let k = bnd_nt;
    if k < 8 && s < e && e <= MAX_SRC {
        bnd_ts[k] = s;
        bnd_te[k] = e;
        bnd_nt = k + 1;
    }
    return 0;
}

// Split src[s..e) on blanks into bnd_ts/bnd_te (at most 8 tokens).
fn bnd_split(s: u64, e: u64) -> u64 {
    bnd_nt = 0;
    let end = e;
    if end > len {
        end = len;
    }
    let p = s;
    let st = 0;
    let tok = 0;
    while p < end fuel MAX_SRC {
        if src[p] == ' ' {
            if tok == 1 {
                bnd_tok(st, p);
                tok = 0;
            }
        } else if tok == 0 {
            st = p;
            tok = 1;
        }
        p = p + 1;
    }
    if tok == 1 {
        bnd_tok(st, end);
    }
    return 0;
}

// Byte length of token k's hex ("-" is empty).
@pre(k < 8)
fn bnd_blen(k: u64) -> u64 {
    let s = bnd_ts[k];
    let e = bnd_te[k];
    if e < s {
        return 0;
    }
    if e - s == 1 && at(s) == '-' {
        return 0;
    }
    return (e - s) / 2;
}

// Token k's bytes into the cap bytes at a; returns their count.
@pre(k < 8)
@span(a, cap)
fn bnd_bytes(k: u64, a: u64, cap: u64) -> u64 {
    let n = bnd_blen(k);
    if n > cap {
        exit(5);
    }
    let s = bnd_ts[k];
    let i = 0;
    while i < n && i < cap && i < MAX_SRC fuel MAX_SRC {
        store8(a + i, (bnd_hx(at(s + 2 * i)) * 16 + bnd_hx(at(s + 2 * i + 1))) & 255);
        i = i + 1;
    }
    return n;
}

@pre(k < 8)
fn bnd_num(k: u64) -> u64 {
    let v = 0;
    let p = bnd_ts[k];
    let e = bnd_te[k];
    let i = 0;
    while i < 20 && p < e fuel 20 {
        v = wadd(wmul(v, 10), wsub(at(p), '0'));
        p = p + 1;
        i = i + 1;
    }
    return v;
}

// 1 when token k is the word "fail".
@pre(k < 8)
fn bnd_isfail(k: u64) -> u64 {
    let s = bnd_ts[k];
    return bnd_te[k] == s + 4 && at(s) == 'f' && at(s + 1) == 'a';
}

// 1 when the n bytes at a equal token k's first n bytes of hex and token k
// holds exactly n bytes.
@pre(k < 8)
@span(a, 64)
fn bnd_eq(a: u64, n: u64, k: u64) -> u64 {
    if n > 64 || bnd_blen(k) != n {
        return 0;
    }
    let s = bnd_ts[k];
    let i = 0;
    while i < n && i < 64 fuel 64 {
        let b = bnd_hx(at(s + 2 * i)) * 16 + bnd_hx(at(s + 2 * i + 1));
        if load8(a + i) != b {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@span(a, 64)
fn bnd_puthex(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 64 fuel 64 {
        put(bnd_nib(load8(a + i) >> 4));
        put(bnd_nib(load8(a + i) & 15));
        i = i + 1;
    }
    return 0;
}

var bnd_m_bad: [u8; 16] = "MISMATCH line ";
var bnd_m_got: [u8; 8] = " got ";

// Count one vector; print the line number and what we got on a mismatch.
@span(a, 64)
fn bnd_check(good: u64, a: u64, n: u64) -> u64 {
    bnd_total = wadd(bnd_total, 1);
    if good == 1 {
        bnd_ok = wadd(bnd_ok, 1);
        return 0;
    }
    let i = 0;
    while i < 16 && bnd_m_bad[i] != 0 fuel 16 {
        put(bnd_m_bad[i]);
        i = i + 1;
    }
    put_num(bnd_line);
    i = 0;
    while i < 8 && bnd_m_got[i] != 0 fuel 8 {
        put(bnd_m_got[i]);
        i = i + 1;
    }
    bnd_puthex(a, n);
    put('\n');
    return 0;
}

var bnd_m_sum: [u8; 32] = "bn254: ";
var bnd_m_vec: [u8; 16] = " vectors";

// One line src[s..e): a vector unless empty or a '#' comment.
@span(inb, BND_IN, o, 64)
fn bnd_line1(s: u64, e: u64, inb: u64, o: u64) -> u64 {
    bnd_line = wadd(bnd_line, 1);
    if e > s && at(s) != '#' {
        bnd_split(s, e);
        bnd_vec(inb, o);
    }
    return 0;
}

// Runs bnd_vec on every non-empty line; prints "NAME: ok / total vectors".
fn bnd_run() -> u64 {
    read_all();
    let inb = rt_alloc(BND_IN);
    let o = rt_alloc(64);
    let s = 0;
    let p = 0;
    while p < len fuel MAX_SRC {
        if src[p] == '\n' {
            bnd_line1(s, p, inb, o);
            s = p + 1;
        }
        p = p + 1;
    }
    if s < len {
        bnd_line1(s, len, inb, o);
    }
    let i = 0;
    while i < 32 && bnd_m_sum[i] != 0 fuel 32 {
        put(bnd_m_sum[i]);
        i = i + 1;
    }
    put_num(bnd_ok);
    put(' ');
    put('/');
    put(' ');
    put_num(bnd_total);
    i = 0;
    while i < 16 && bnd_m_vec[i] != 0 fuel 16 {
        put(bnd_m_vec[i]);
        i = i + 1;
    }
    put('\n');
    flush();
    if bnd_ok != bnd_total || bnd_total == 0 {
        return 1;
    }
    return 0;
}

// Runs the precompile named by token 0 on token 1's bytes and compares
// with token 2 (the output hex, or "fail" for an invalid input).
@span(inb, BND_IN, o, 64)
fn bnd_vec1(inb: u64, o: u64) -> u64 {
    let c = at(bnd_ts[0]);
    let n = bnd_bytes(1, inb, BND_IN);
    if n > BND_IN {
        exit(5);
    }
    let r = bnd_call(c, inb, n, o);
    if bnd_isfail(2) == 1 {
        return bnd_check(r == 0, o, r);
    }
    return bnd_check(r != 0 && bnd_eq(o, r, 2), o, r);
}

@span(inp, n, o, 64)
fn bnd_call(c: u64, inp: u64, n: u64, o: u64) -> u64 {
    if n > BND_IN {
        exit(5);
    }
    if c == 'a' {
        return bn254_add_precompile(inp, n, o);
    }
    if c == 'm' {
        return bn254_mul_precompile(inp, n, o);
    }
    if c == 'p' {
        return bn254_pairing_precompile(inp, n, o);
    }
    exit(5);
    return 0;
}

@span(inb, BND_IN, o, 64)
fn bnd_vec(inb: u64, o: u64) -> u64 {
    if at(bnd_ts[0]) == 'd' {
        return bnd_diff(bnd_num(1), bnd_num(2));
    }
    if bnj_init() == 0 {
        return bnd_vec1(inb, o);
    }
    bnj_off = 0;
    bnd_vec1(inb, o);
    bnj_off = 1;
    bnd_vec1(inb, o);
    bnj_off = 0;
    return 0;
}

// ---- differential (d N SEED) ----

var bnd_rs: u64;
var bnd_ci: [u8; 4672];   // case input (BND_CI: up to 24 pairs of 192 bytes)
var bnd_oj: [u8; 64];
var bnd_ot: [u8; 64];
var bnd_sc: [u8; 96];     // ecMul input scratch of bnd_g1mul
var bnd_g1: [u8; 512];    // pool: 8 valid G1 encodings (64 bytes each)
var bnd_g2: [u8; 1024];   // pool: 8 G2 encodings (128 bytes each)
var bnd_pk: [u8; 32];     // the 32 bytes of p
var bnd_h: [u8; 256];     // the G2 generator, then the twist point T0
var bnd_kb: [u8; 8];      // a scalar for bn_pt_mul
var bnd_g2gen: [u8; 256] = "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c21800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa";
// a twist point outside G2 (order a multiple of r and of cofactor primes)
var bnd_t0: [u8; 256] = "23445bb31738f7d93d9c172411e20b8f6b0d549b6f03675a1600a35a099950d80dbd9d7381e74ef5e8e25d940ed904759531985d5d9dc9f81818e811892f902b2b1b84bfc21e1beb24c243d78e7708c13fe099648e4d401260947b0f23311ae8089640eb115c71746298ca6700be9c43b81165b9020638372942fd8b929a1fbf";
// slots of crypto/bn254.tl (callers' range) for the G2 pool
@slots(bnf, 6) const BND_Q = 500;
@slots(bnf, 6) const BND_J = 506;
@slots(bnf, 6) const BND_K = 512;
@slots(bnf, 4) const BND_A = 518;

fn bnd_rand() -> u64 {
    let x = bnd_rs;
    x = x ^ (x >> 12);
    x = x ^ (x << 25);
    x = x ^ (x >> 27);
    bnd_rs = x;
    return wmul(x, 2685821657736338717);
}

@span(a, n)
fn bnd_rbytes(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 4096 fuel 4096 {
        store8(a + i, bnd_rand() & 255);
        i = i + 1;
    }
    return 0;
}

@span(d, n, a, n)
fn bnd_cpy(d: u64, a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 4096 fuel 4096 {
        store8(d + i, load8(a + i));
        i = i + 1;
    }
    return 0;
}

@span(d, n)
fn bnd_zero(d: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 8192 fuel 8192 {
        store8(d + i, 0);
        i = i + 1;
    }
    return 0;
}

// The 32 bytes at d = p - (the 32 bytes at a) (a < p), or p + a when add
// is 1 (a < 2^256 - p), big endian.
@span(d, 32, a, 32)
fn bnd_pm(d: u64, a: u64, add: u64) -> u64 {
    let c = 0;
    let i = 0;
    while i < 32 fuel 32 {
        let k = 31 - i;
        let v = 0;
        if add == 1 {
            v = bnd_pk[k] + load8(a + k) + c;
            c = (v >> 8) & 1;
        } else {
            v = bnd_pk[k] + 256 - load8(a + k) - c;
            c = 1 - ((v >> 8) & 1);
        }
        store8(d + k, v & 255);
        i = i + 1;
    }
    return 0;
}

// Runs case kind c on bnd_ci[0..n) on both engines and counts it.
fn bnd_case(c: u64, n: u64) -> u64 {
    if n > BND_CI {
        exit(5);
    }
    let oj = bufaddr(bnd_oj);
    let ot = bufaddr(bnd_ot);
    bnd_zero(oj, 64);
    bnd_zero(ot, 64);
    bnj_off = 0;
    let rj = bnd_call(c, bufaddr(bnd_ci), n, oj);
    bnj_off = 1;
    let rt = bnd_call(c, bufaddr(bnd_ci), n, ot);
    bnj_off = 0;
    let good = rj == rt;
    let i = 0;
    while i < 64 fuel 64 {
        if bnd_oj[i] != bnd_ot[i] {
            good = 0;
        }
        i = i + 1;
    }
    return bnd_check(good, oj, 64);
}

// Encoding of crypto/bn254.tl's affine twist point (slots s .. s+3) at d.
@slots(bnf, s)
@pre(s < BN_NS6)
@span(d, 128)
fn bnd_put_g2(d: u64, s: u64) -> u64 {
    bn_fp_to_be(d, s + 1);
    bn_fp_to_be(d + 32, s);
    bn_fp_to_be(d + 64, s + 3);
    bn_fp_to_be(d + 96, s + 2);
    return 0;
}

// Slots s .. s+5 = the Jacobian twist point encoded at a (valid hex).
@slots(bnf, s)
@pre(s < BN_NS6)
@span(a, 128)
fn bnd_get_g2(s: u64, a: u64) -> u64 {
    bn_fp_from_be(s + 1, a);
    bn_fp_from_be(s, a + 32);
    bn_fp_from_be(s + 3, a + 64);
    bn_fp_from_be(s + 2, a + 96);
    bn2_copy(s + 4, BM_ONE2);
    return 0;
}

// d = the 128 bytes of hex h (bnd_g2gen / bnd_t0).
@span(d, 128, h, 256)
fn bnd_hexbytes(d: u64, h: u64) -> u64 {
    let i = 0;
    while i < 128 fuel 128 {
        store8(d + i, (bnd_hx(load8(h + 2 * i)) * 16 + bnd_hx(load8(h + 2 * i + 1))) & 255);
        i = i + 1;
    }
    return 0;
}

// G2 pool entry k = [m] g (g: Jacobian slots, m < 2^64) encoded, through
// crypto/bn254.tl; m = 0 gives the encoding of infinity (zeros).
@slots(bnf, g)
@pre(g < BN_NS6)
@span(d, 128)
fn bnd_g2mul(d: u64, g: u64, m: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        bnd_kb[i] = (m >> (56 - 8 * i)) & 255;
        i = i + 1;
    }
    bn_pt_mul(BND_K, g, bufaddr(bnd_kb), 8);
    if bn_pt_is_inf(BND_K) == 1 {
        return bnd_zero(d, 128);
    }
    bn_pt_affine(BND_A, BND_K);
    return bnd_put_g2(d, BND_A);
}

// G1 encoding [k] (1, 2) at d through the default engine (k < 2^64).
@span(d, 64)
fn bnd_g1mul(d: u64, k: u64) -> u64 {
    bnd_zero(bufaddr(bnd_sc), 96);
    bnd_sc[31] = 1;
    bnd_sc[63] = 2;
    let i = 0;
    while i < 8 fuel 8 {
        bnd_sc[88 + i] = (k >> (56 - 8 * i)) & 255;
        i = i + 1;
    }
    bnj_off = 0;
    bn254_mul_precompile(bufaddr(bnd_sc), 96, d);
    return 0;
}

// One G1 coordinate pair at d: a pool point, infinity, a negated pool
// point, an invalid or non-canonical encoding (kind from r).
@span(d, 64)
fn bnd_some_g1(d: u64, r: u64) -> u64 {
    let k = r % 16;
    let src0 = bufaddr(bnd_g1) + 64 * ((r >> 8) % 8);
    if k < 8 {
        return bnd_cpy(d, src0, 64);
    }
    if k == 8 {
        return bnd_zero(d, 64);
    }
    if k == 9 || k == 10 {
        bnd_cpy(d, src0, 32);
        return bnd_pm(d + 32, src0 + 32, 0);
    }
    if k == 11 {
        bnd_cpy(d, src0, 64);
        return bnd_pm(d + 32, src0 + 32, 1);
    }
    if k == 12 {
        bnd_pm(d, src0, 1);
        return bnd_cpy(d + 32, src0 + 32, 32);
    }
    if k == 13 {
        bnd_cpy(d, src0, 64);
        store8(d + 63, (load8(d + 63) ^ 1) & 255);
        return 0;
    }
    if k == 14 {
        return bnd_rbytes(d, 64);
    }
    bnd_zero(d, 64);
    store8(d + 31, (r >> 16) & 3);
    store8(d + 63, (r >> 20) & 3);
    return 0;
}

// One G2 encoding at d: pool points (in G2), infinity, off the curve,
// non-canonical, or on the twist outside G2.
@span(d, 128)
fn bnd_some_g2(d: u64, r: u64) -> u64 {
    let k = r % 16;
    let src0 = bufaddr(bnd_g2) + 128 * ((r >> 8) % 8);
    if k < 9 {
        return bnd_cpy(d, src0, 128);
    }
    if k == 9 {
        return bnd_zero(d, 128);
    }
    if k == 10 {
        bnd_cpy(d, src0, 128);
        store8(d + 127, (load8(d + 127) ^ 1) & 255);
        return 0;
    }
    if k == 11 {
        bnd_cpy(d, src0, 128);
        let w = 32 * ((r >> 12) & 3);
        return bnd_pm(d + w, src0 + w, 1);
    }
    if k == 12 {
        return bnd_rbytes(d, 128);
    }
    // 13..15: the caller puts a twist point outside G2 here (bnd_g2_off)
    return bnd_cpy(d, src0, 128);
}

fn bnd_diff(rounds: u64, seed: u64) -> u64 {
    if bnj_init() == 0 {
        return 0;
    }
    bnd_rs = wadd(wmul(seed, 2654435761), 88172645463325252);
    bnp_setup();
    bnd_zero(bufaddr(bnd_ci), BND_CI);
    let i = 0;
    while i < 32 fuel 32 {
        bnd_pk[i] = (bn_hexval(bn_khex[BK_P * 64 + 2 * i]) * 16 + bn_hexval(bn_khex[BK_P * 64 + 2 * i + 1])) & 255;
        i = i + 1;
    }
    // pools: G1 [k] G for random k (and k = 1); G2 the generator and
    // random multiples
    i = 0;
    while i < 8 fuel 8 {
        let k = bnd_rand();
        if i == 0 {
            k = 1;
        }
        bnd_g1mul(bufaddr(bnd_g1) + 64 * i, k);
        i = i + 1;
    }
    let h = bufaddr(bnd_h);
    bnd_hexbytes(h, bufaddr(bnd_g2gen));
    bnd_get_g2(BND_Q, h);
    bnd_cpy(bufaddr(bnd_g2), h, 128);
    i = 1;
    while i < 8 fuel 8 {
        bnd_g2mul(bufaddr(bnd_g2) + 128 * i, BND_Q, bnd_rand());
        i = i + 1;
    }
    bnd_hexbytes(h + 128, bufaddr(bnd_t0));
    let rd = 0;
    while rd < rounds && rd < 100000 fuel 100000 {
        bnd_diff_round();
        rd = rd + 1;
    }
    return 0;
}

fn bnd_diff_round() -> u64 {
    let ci = bufaddr(bnd_ci);
    // ecAdd: two G1 encodings, edge pairs, odd lengths
    let j = 0;
    while j < 4 fuel 4 {
        let r = bnd_rand();
        bnd_some_g1(ci, r);
        if j == 1 {
            bnd_cpy(ci + 64, ci, 64);
        } else if j == 2 {
            bnd_cpy(ci + 64, ci, 32);
            bnd_pm(ci + 96, ci + 32, 0);
        } else {
            bnd_some_g1(ci + 64, bnd_rand());
        }
        let n = 128;
        if (r >> 32) % 8 == 0 {
            n = (r >> 40) % 160;
        }
        bnd_case('a', n);
        j = j + 1;
    }
    // ecMul: scalars random, small, around r, p, 2^256
    j = 0;
    while j < 3 fuel 3 {
        let r = bnd_rand();
        bnd_some_g1(ci, r);
        let k = (r >> 24) % 10;
        if k < 3 {
            bnd_rbytes(ci + 64, 32);
        } else if k == 3 {
            bnd_zero(ci + 64, 32);
            bnd_ci[95] = (r >> 32) & 3;
        } else if k <= 6 {
            let c = 0;
            while c < 32 fuel 32 {
                bnd_ci[64 + c] = bn_rbuf[c];
                c = c + 1;
            }
            // r ends in 0x01: no borrow or carry out of the last byte
            if k == 4 {
                bnd_ci[95] = wsub(bnd_ci[95], 1) & 255;
            }
            if k == 6 {
                bnd_ci[95] = (bnd_ci[95] + 1) & 255;
            }
        } else if k == 7 {
            bnd_cpy(ci + 64, bufaddr(bnd_pk), 32);
        } else if k == 8 {
            let c = 0;
            while c < 32 fuel 32 {
                bnd_ci[64 + c] = 255;
                c = c + 1;
            }
        } else {
            bnd_zero(ci + 64, 32);
            bnd_rbytes(ci + 88, 8);
        }
        let n = 96;
        if (r >> 40) % 8 == 0 {
            n = (r >> 48) % 128;
        }
        bnd_case('m', n);
        j = j + 1;
    }
    // ecPairing: a relation e(aG, bH) e(-bG, aH) = 1 with extra pairs
    let r = bnd_rand();
    let a = (r % 1000) + 2;
    let b = ((r >> 16) % 1000) + 2;
    bnd_g1mul(ci, a);
    bnd_g2mul(ci + 64, BND_Q, b);
    bnd_g1mul(ci + 192, b);
    bnd_pm(ci + 224, ci + 224, 0);
    bnd_g2mul(ci + 256, BND_Q, a);
    bnd_case('p', 384);
    // one pool pair and one edge pair (a twist point off G2 half the time)
    let x0 = bnd_rand();
    bnd_cpy(ci, bufaddr(bnd_g1) + 64 * (x0 % 8), 64);
    bnd_cpy(ci + 64, bufaddr(bnd_g2) + 128 * ((x0 >> 4) % 8), 128);
    bnd_some_g1(ci + 192, x0 >> 8);
    if (x0 >> 30) % 2 == 0 {
        bnd_g2_off(ci + 256, x0 >> 32);
    } else {
        bnd_some_g2(ci + 256, x0 >> 32);
    }
    bnd_case('p', 384);
    // the relation again with random pool pairs and edge encodings appended (some valid,
    // some not), up to 20 pairs (more than one Miller batch); a cancelling
    // pair fills index k + 1 too, which the next step then skips
    let np = 2 + (r >> 32) % 19;
    let k = 2;
    let skip = 0;
    while k < np && k < 24 fuel 24 {
        if skip == 1 {
            skip = 0;
        } else {
            let x = bnd_rand();
            let e = ci + 192 * k;
            if x % 4 == 0 {
                bnd_some_g1(e, x >> 8);
                bnd_some_g2(e + 64, x >> 24);
                if (x >> 24) % 16 >= 13 {
                    bnd_g2_off(e + 64, x >> 40);
                }
            } else {
                bnd_cpy(e, bufaddr(bnd_g1) + 64 * ((x >> 8) % 8), 64);
                bnd_cpy(e + 64, bufaddr(bnd_g2) + 128 * ((x >> 16) % 8), 128);
                if x % 4 == 1 {
                    // cancel it: the same G2 point against the negated G1 point
                    if k + 1 < np {
                        bnd_cpy(e + 192, e, 32);
                        bnd_pm(e + 224, e + 32, 0);
                        bnd_cpy(e + 256, e + 64, 128);
                        skip = 1;
                    }
                }
            }
        }
        k = k + 1;
    }
    let n = 192 * np;
    if (r >> 56) % 8 == 0 {
        n = n - 1 - (r >> 59);
    }
    bnd_case('p', n);
    return 0;
}

// A twist point outside G2 at d (kind from r): [m] T0, [r] T0 (no
// order-r part), [m] T0 + [b] H, T0 itself (T0 at bnd_h + 128).
@span(d, 128)
fn bnd_g2_off(d: u64, r: u64) -> u64 {
    let t0 = bufaddr(bnd_h) + 128;
    bnd_get_g2(BND_J, t0);
    let k = r % 4;
    if k == 0 {
        return bnd_cpy(d, t0, 128);
    }
    if k == 1 {
        bn_pt_mul(BND_K, BND_J, bufaddr(bn_rbuf), 32);
        bn_pt_affine(BND_A, BND_K);
        return bnd_put_g2(d, BND_A);
    }
    let i = 0;
    while i < 8 fuel 8 {
        bnd_kb[i] = (r >> (8 * i)) & 255;
        i = i + 1;
    }
    bn_pt_mul(BND_K, BND_J, bufaddr(bnd_kb), 4);
    if k == 3 {
        bn_pt_add(BND_K, BND_K, BND_Q);
    }
    if bn_pt_is_inf(BND_K) == 1 {
        return bnd_cpy(d, t0, 128);
    }
    bn_pt_affine(BND_A, BND_K);
    return bnd_put_g2(d, BND_A);
}

fn bn254_drv_main() -> u64 {
    return bnd_run();
}
