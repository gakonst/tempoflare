// Test driver for crypto/chacha_jit.tl, built by tests/crypto/chacha20poly1305/
// run.sh (rt.tl crypto/keccak.tl crypto/keccak_f.tl crypto/chacha20poly1305.tl
// crypto/jit_map.tl crypto/x86_jit.tl crypto/chacha_jit.tl
// crypto/drivers/vecfile.tl crypto/drivers/chacha20poly1305.tl
// crypto/drivers/chacha20poly1305_jit.tl x86dec.tl crypto/jit_bound.tl
// crypto/jit_bound_cp.tl).
// With no argument: the vector lines of drivers/chacha20poly1305.tl
// (chacha20poly1305_drv_main) on stdin, run on the generated code. With
// "x": seal and open every length 0..1100 with four aad lengths, and 150
// sampled lengths up to 70,000 (the 16-block ChaCha20's 1 KiB and the IFMA
// Poly1305's 128-byte and 512-byte edges, 4 KiB, 16 k +- 1, random) with
// aad lengths up to 1,029 (the IFMA kernel on the aad too), on the
// generated code and on the tl0 rounds, and the two must agree byte for
// byte (in place too, and a flipped tag bit must fail); ChaCha20 alone
// across the 32-bit block counter's wrap too. Four variants: everything
// cp_use_jit builds (mode 3 with AVX-512 and IFMA, 2 without IFMA, 1
// without AVX-512), without the 16-block ChaCha20, with the scalar
// Poly1305 only, and with Poly1305 alone generated (the path a CPU without
// AVX-512 takes).

const CPJ_MAX = 1100;
const CPJ_BIG = 70000;
const CPJ_BUF = 70144;
const CPJ_NS = 150;

var cpj_x: u64;
var cpj_v: u64;               // variant: 0 all, 1 no cc16, 2 no pz, 3 Poly1305 only
var cpj_m_bad: [u8; 48] = "chacha20poly1305 jit: MISMATCH n=";
var cpj_m_aad: [u8; 8] = " aad=";
var cpj_m_step: [u8; 8] = " step=";
var cpj_m_var: [u8; 8] = " var=";
var cpj_m_mode: [u8; 32] = "chacha20poly1305 jit: mode ";
var cpj_m_vn: [u8; 88] = "all generated        no 16-block ChaCha20 scalar Poly1305      Poly1305 only        ";
var cpj_m_ok: [u8; 48] = " seals and opens agree with the tl0 rounds";
// the fixed lengths of the sampled set
// (five decimal digits each)
var cpj_fixed: [u8; 150] = "005110051200513010230102401025011510115201279012800128102047020480204904095040960409708191081931638316384163853276765535655366553769631699997000003456";

@pre(s < 30)
fn cpj_fixed_at(s: u64) -> u64 {
    let v = 0;
    let i = 0;
    while i < 5 fuel 5 {
        v = wadd(wmul(v, 10), wsub(cpj_fixed[5 * s + i], 48));
        i = i + 1;
    }
    return v;
}

fn cpj_rand() -> u64 {
    let x = cpj_x;
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    cpj_x = x;
    return x;
}

fn cpj_fail(n: u64, an: u64, what: u64) -> ! {
    vf_puts(bufaddr(cpj_m_bad), 48);
    put_num(n);
    vf_puts(bufaddr(cpj_m_aad), 8);
    put_num(an);
    vf_puts(bufaddr(cpj_m_step), 8);
    put_num(what);
    vf_puts(bufaddr(cpj_m_var), 8);
    put_num(cpj_v);
    put(10);
    flush();
    exit(1);
    return 0;
}

fn cpj_jit() -> u64 {
    cp_use_jit();
    if cpj_v == 1 {
        cp_jit_cc16 = 0;
    }
    if cpj_v == 2 {
        cp_jit_pz = 0;
    }
    if cpj_v == 3 {
        cp_jit_cc = 0;
        cp_jit_cc16 = 0;
        cp_jit_pz = 0;
    }
    return 0;
}

// n random bytes at a.
@span(a, n)
fn cpj_fill(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel CPJ_BUF {
        store8(a + i, cpj_rand() & 255);
        i = i + 1;
    }
    return 0;
}

// 1 when the n bytes at a and at b are equal.
@span(a, n, b, n)
fn cpj_same(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel CPJ_BUF {
        if load8(a + i) != load8(b + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// One case: n bytes with an bytes of aad, sealed and opened on the
// generated code and on the tl0 rounds.
@span(key, 32, nonce, 12, aad, an, pt, n, a, n, b, n, o, n, ta, 16, tb, 16)
fn cpj_case(key: u64, nonce: u64, aad: u64, an: u64, pt: u64, n: u64, a: u64, b: u64, o: u64, ta: u64, tb: u64) -> u64 {
    cpj_fill(key, 32);
    cpj_fill(nonce, 12);
    cpj_fill(aad, an);
    cpj_fill(pt, n);
    cpj_jit();
    cp_seal(key, nonce, aad, an, pt, n, a, ta);
    cp_use_generic();
    cp_seal(key, nonce, aad, an, pt, n, b, tb);
    if cpj_same(a, b, n) == 0 || cpj_same(ta, tb, 16) == 0 {
        cpj_fail(n, an, 1);
    }
    cpj_jit();
    if cp_open(key, nonce, aad, an, a, n, ta, o) != n {
        cpj_fail(n, an, 2);
    }
    if cpj_same(o, pt, n) == 0 {
        cpj_fail(n, an, 3);
    }
    // in place, and a flipped tag bit must fail
    let i = 0;
    while i < n fuel CPJ_BUF {
        store8(a + i, load8(pt + i));
        i = i + 1;
    }
    cp_seal(key, nonce, aad, an, a, n, a, ta);
    if cpj_same(a, b, n) == 0 || cpj_same(ta, tb, 16) == 0 {
        cpj_fail(n, an, 6);
    }
    cp_open(key, nonce, aad, an, a, n, ta, a);
    if cpj_same(a, pt, n) == 0 {
        cpj_fail(n, an, 4);
    }
    store8(tb, load8(tb) ^ 1);
    if cp_open(key, nonce, aad, an, b, n, tb, o) != CP_FAIL {
        cpj_fail(n, an, 5);
    }
    return 0;
}

// ChaCha20 alone from block counter 2^32 - 7 (the counter wraps to 0
// inside a 16-block group), generated against tl0.
fn cpj_wrap() -> u64 {
    let n = 5000;
    let key = rt_alloc(32);
    let nonce = rt_alloc(12);
    let pt = rt_alloc(n);
    let a = rt_alloc(n);
    let b = rt_alloc(n);
    cpj_fill(key, 32);
    cpj_fill(nonce, 12);
    cpj_fill(pt, n);
    cpj_jit();
    cp_chacha20(key, nonce, 4294967289, pt, n, a);
    cp_use_generic();
    cp_chacha20(key, nonce, 4294967289, pt, n, b);
    if cpj_same(a, b, n) == 0 {
        cpj_fail(n, 0, 7);
    }
    return 0;
}

// The largest Poly1305 inputs: key and aad all ones (r at its clamp, every
// aad block 2^128 - 1) and a plaintext that seals to all-ones ciphertext,
// generated against tl0.
@span(key, 32, nonce, 12, aad, an, pt, n, a, n, b, n, ta, 16, tb, 16)
fn cpj_maxcase(key: u64, nonce: u64, aad: u64, an: u64, pt: u64, n: u64, a: u64, b: u64, ta: u64, tb: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        store8(key + i, 255);
        i = i + 1;
    }
    cpj_fill(nonce, 12);
    i = 0;
    while i < an fuel 1088 {
        store8(aad + i, 255);
        i = i + 1;
    }
    i = 0;
    while i < n fuel CPJ_BUF {
        store8(pt + i, 0);
        i = i + 1;
    }
    cp_use_generic();
    cp_chacha20(key, nonce, 1, pt, n, pt);
    i = 0;
    while i < n fuel CPJ_BUF {
        store8(pt + i, load8(pt + i) ^ 255);
        i = i + 1;
    }
    cp_seal(key, nonce, aad, an, pt, n, b, tb);
    cpj_jit();
    cp_seal(key, nonce, aad, an, pt, n, a, ta);
    if cpj_same(a, b, n) == 0 || cpj_same(ta, tb, 16) == 0 || load8(a) != 255 {
        cpj_fail(n, an, 8);
    }
    return 0;
}

fn cpj_cross() -> u64 {
    let mode = cp_use_jit();
    let key = rt_alloc(32);
    let nonce = rt_alloc(12);
    let aad = rt_alloc(1088);
    let pt = rt_alloc(CPJ_BUF);
    let a = rt_alloc(CPJ_BUF);
    let b = rt_alloc(CPJ_BUF);
    let o = rt_alloc(CPJ_BUF);
    let ta = rt_alloc(16);
    let tb = rt_alloc(16);
    cpj_x = 0x9e3779b97f4a7c15;
    let cases = 0;
    let n = 0;
    while n <= CPJ_MAX fuel 1101 {
        let j = 0;
        while j < 4 fuel 4 {
            let an = 0;
            if j == 1 {
                an = 5;
            }
            if j == 2 {
                an = 16;
            }
            if j == 3 {
                an = 33;
            }
            cpj_case(key, nonce, aad, an, pt, n, a, b, o, ta, tb);
            cases = wadd(cases, 1);
            j = j + 1;
        }
        n = n + 1;
    }
    let s = 0;
    while s < CPJ_NS fuel CPJ_NS {
        let m = 0;
        if s < 30 {
            m = cpj_fixed_at(s);
        } else {
            if s < 90 {
                // 16 k +- 1
                m = wsub(16 * (1 + cpj_rand() % 4370) + 1, 2 * (s & 1));
            } else {
                m = cpj_rand() % (CPJ_BIG + 1);
            }
        }
        let an = 0;
        let q = s & 3;
        if q == 1 {
            an = 13;
        }
        if q == 2 {
            an = 600;
        }
        if q == 3 {
            an = 1029;
        }
        // m <= CPJ_BIG already: the modulus states it
        m = m % (CPJ_BIG + 1);
        cpj_case(key, nonce, aad, an, pt, m, a, b, o, ta, tb);
        cases = wadd(cases, 1);
        s = s + 1;
    }
    cpj_maxcase(key, nonce, aad, 1029, pt, CPJ_BIG, a, b, ta, tb);
    cpj_maxcase(key, nonce, aad, 0, pt, 4096, a, b, ta, tb);
    cpj_maxcase(key, nonce, aad, 600, pt, 513, a, b, ta, tb);
    cases = wadd(cases, 3);
    cpj_wrap();
    vf_puts(bufaddr(cpj_m_mode), 32);
    put_num(mode);
    put(',');
    put(' ');
    let e = 21;
    while e > 0 && cpj_m_vn[21 * (cpj_v & 3) + e - 1] == ' ' fuel 21 {
        e = e - 1;
    }
    let i = 0;
    while i < e fuel 21 {
        put(cpj_m_vn[21 * (cpj_v & 3) + i]);
        i = i + 1;
    }
    put(',');
    put(' ');
    put_num(cases);
    vf_puts(bufaddr(cpj_m_ok), 48);
    put(10);
    flush();
    return 0;
}

fn main() -> u64 {
    if argc() >= 2 {
        let v = 0;
        while v < 4 fuel 4 {
            cpj_v = v;
            cpj_cross();
            v = v + 1;
        }
        return 0;
    }
    cp_use_jit();
    return chacha20poly1305_drv_main();
}
