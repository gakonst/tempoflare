// tests/jit_stores driver: builds the generated code of x86_jit.tl's hash
// pages (keccak scalar, AVX-512 and 8-way, sha256 plain and SHA-NI), the
// CPUID and XGETBV probes and chacha_jit.tl's ChaCha20 and Poly1305 (four-
// and 16-block ChaCha20, scalar and IFMA Poly1305), prints
// one "E ADDR NAME" line per call2 entry (decimal address), then "W", and
// waits for stdin to close while check.py reads the pages from
// /proc/PID/mem (tests/jit_stores/run.sh).

var js_nm: [u8; 160] = "keccak_f keccak_avx keccak_8way sha256_shani sha256_x86 cpuid_probe xgetbv_probe chacha_cc chacha_py chacha_cc16 chacha_pz \0";

// The k-th space-separated word of js_nm.
fn js_word(k: u64) -> u64 {
    let i = 0;
    let n = 0;
    while n < k && i < 160 fuel 160 {
        if js_nm[i] == ' ' {
            n = n + 1;
        }
        i = i + 1;
    }
    while i < 160 && js_nm[i] != ' ' && js_nm[i] != 0 fuel 160 {
        put(js_nm[i]);
        i = i + 1;
    }
    return 0;
}

fn js_e(a: u64, k: u64) -> u64 {
    if a == 0 {
        return 0;
    }
    put('E');
    put(' ');
    put_num(a);
    put(' ');
    js_word(k);
    put(10);
    return 0;
}

fn main() -> u64 {
    keccak_use_jit();
    js_e(k_jit_fn, 0);
    js_e(k_jit_avx, 1);
    js_e(k_jit8, 2);
    sha256_use_shani();
    js_e(s2_jit_fn, 3);
    sha256_use_x86();
    js_e(s2_jit_fn, 4);
    js_e(xjn_probe_build(), 5);
    js_e(xjk_xgetbv_build(), 6);
    cp_use_jit();
    js_e(cp_jit_cc, 7);
    js_e(cp_jit_py, 8);
    js_e(cp_jit_cc16, 9);
    js_e(cp_jit_pz, 10);
    put('W');
    put(10);
    flush();
    read_all();
    return 0;
}
