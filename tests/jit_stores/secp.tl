// tests/jit_stores driver: crypto/secp256k1_jit.tl's generated code, its
// mulx/adx page, its plain mul page (kj_adx_off) and the AVX-512 IFMA
// routines (kv_build); "R LO HI NAME" for the blocks the code addresses by
// their fixed addresses (k6v, k6n, ec_naf), one "E ADDR NAME" per call2
// entry, then "W" (check.py, run.sh).

var js_nm: [u8; 256] = "dbl madd jadd mul sqrn binv rtab rtab2 shamir ifma vsqrt vninv0 vninv1 vzinv0 vzinv1 k6v k6n ec_naf \0";

fn js_word(k: u64) -> u64 {
    let i = 0;
    let n = 0;
    while n < k && i < 256 fuel 256 {
        if js_nm[i] == ' ' {
            n = n + 1;
        }
        i = i + 1;
    }
    while i < 256 && js_nm[i] != ' ' && js_nm[i] != 0 fuel 256 {
        put(js_nm[i]);
        i = i + 1;
    }
    return 0;
}

fn js_e(a: u64, k: u64, v: u64) -> u64 {
    if a == 0 {
        return 0;
    }
    put('E');
    put(' ');
    put_num(a);
    put(' ');
    js_word(k);
    put('.');
    put_num(v);
    put(10);
    return 0;
}

fn js_r(a: u64, n: u64, k: u64) -> u64 {
    if a == 0 {
        return 0;
    }
    put('R');
    put(' ');
    put_num(a);
    put(' ');
    put_num(wadd(a, n));
    put(' ');
    js_word(k);
    put(10);
    return 0;
}

fn js_all(v: u64) -> u64 {
    js_e(k6j_dbl, 0, v);
    js_e(k6j_madd, 1, v);
    js_e(k6j_jadd, 2, v);
    js_e(k6j_mul, 3, v);
    js_e(k6j_sqrn, 4, v);
    js_e(k6j_binv, 5, v);
    js_e(k6j_rtab, 6, v);
    js_e(k6j_rtab2, 7, v);
    js_e(k6j_shamir, 8, v);
    js_e(k6j_ifma, 9, v);
    js_e(k6j_vsqrt, 10, v);
    js_e(k6j_vninv0, 11, v);
    js_e(k6j_vninv1, 12, v);
    js_e(k6j_vzinv0, 13, v);
    js_e(k6j_vzinv1, 14, v);
    return 0;
}

fn main() -> u64 {
    secp256k1_use_jit();
    js_r(k6j_vbase, 8 * K6_WORDS, 15);
    js_r(k6j_nbase, 8 * K6N_WORDS, 16);
    js_r(k6j_naf, 8 * 1056, 17);
    js_all(kj_adx_ok);
    kj_adx_off = 1;
    kj_page = 0;
    secp256k1_use_jit();
    js_all(kj_adx_ok);
    put('W');
    put(10);
    flush();
    read_all();
    return 0;
}
