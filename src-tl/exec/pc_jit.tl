// Generated x86-64 code for the hash precompiles (and, through
// crypto/secp256k1_jit.tl and crypto/bn254_jit.tl, for 0x01 and 0x06-0x08
// unless pc_jit_mode is 2). blake2f (0x09) runs on
// crypto/x86_jit.tl's xj_blake2b_build() through crypto/blake2f.tl's
// b2f_jit; sha256 (0x02) runs whole blocks on the SHA extensions when cpuid
// has them (crypto/x86_jit.tl's xjn_sha256_build), else on its
// xj_sha256_build().

@deterministic;

// 0 auto (SHA extensions if present, else the scalar generated code), 1
// scalar generated code only, 2 no generated code (crypto's tl0 keccak,
// sha256 and blake2f rounds). Set before pc_jit_init (pctest's argument).
var pc_jit_mode: u64;
@range(140737488355328) var pcx_st: u64;          // xj_sha256 state: H || W || count (512 bytes)

// One-time setup (exec_init): builds the generated code and probes cpuid.
fn pc_jit_init() -> u64 {
    if pcx_st != 0 {
        return 0;
    }
    pcj_setup();
    if pc_jit_mode == 2 {
        b2f_jit = 0;
        bnj_off = 1;     // 0x06-0x08 on crypto/bn254.tl too
        return 0;
    }
    pcj_build();
    return 0;
}

// pc_h (u32 words) += the n 64-byte blocks at src (pc_jit_mode 0 or 1).
// The state st (pcx_st or xjn_st) is 512 bytes: H at 0, the count at 288.
fn pc_sha_blocks(src: u64, n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    let ni = 0;
    let code = xj_s2_fn;
    if pc_jit_mode == 0 && pcj_have_ni() == 1 {
        ni = 1;
        code = xjn_code;
    }
    let st = pcj_stp(ni);
    let k = 0;
    while k < 8 fuel 8 {
        span_st8(st, 512, 4 * k, pc_h[k] & 255);
        span_st8(st, 512, 4 * k + 1, (pc_h[k] >> 8) & 255);
        span_st8(st, 512, 4 * k + 2, (pc_h[k] >> 16) & 255);
        span_st8(st, 512, 4 * k + 3, (pc_h[k] >> 24) & 255);
        k = k + 1;
    }
    span_st64(st, 64, 36, n);
    pcj_run(code, st, src);
    k = 0;
    while k < 8 fuel 8 {
        pc_h[k] = span_ld8(st, 512, 4 * k) | (span_ld8(st, 512, 4 * k + 1) << 8) | (span_ld8(st, 512, 4 * k + 2) << 16) | (span_ld8(st, 512, 4 * k + 3) << 24);
        k = k + 1;
    }
    return 0;
}

// ---- calls into crypto and generated code ----

fn pcj_setup() -> u64 {
    pcx_st = rt_alloc(512);
    b2f_init();
    bnp_setup();     // crypto/bn254_precompile.tl's scratch (0x06-0x08)
    return 0;
}

// The generated code: blake2f, sha256 (SHA-NI when cpuid has it),
// ecrecover (0x01, and the node's sender recovery through crypto/hooks.tl)
// on crypto/secp256k1_jit.tl's point and field code, and keccak256 (EVM,
// trie, node) and crypto/sha256.tl's sha256_mem (crypto/hash_jit.tl).
fn pcj_build() -> u64 {
    b2f_jit = xj_blake2b_build();
    xj_sha256_build();
    if xjn_have() == 1 {             // probes cpuid once
        xjn_sha256_build();          // the SHA-NI path
    }
    secp256k1_use_jit();
    if pc_jit_mode == 0 {
        hash_use_jit();
    } else {
        keccak_use_jit();
        sha256_use_x86();
    }
    return 0;
}

fn pcj_have_ni() -> u64 {
    return xjn_have();
}

// The sha256 state: xjn_st (ni 1) or pcx_st, each 512 bytes.
@trusted("pcx_st and xjn_st are 0 or the 512-byte blocks pcj_setup and crypto/x86_jit.tl allocate (their only assignments); halts on 0") @span(return, 512) fn pcj_stp(ni: u64) -> u64 {
    let st = pcx_st;
    if ni == 1 {
        st = xjn_st;
    }
    if st == 0 { rt_fatal(SPAN_BAD); return 0; }
    return st;
}

@modifies_assumed("x86_jit.tl's sha256 pages (SHA-NI and plain) store only through their arguments and their own stack (tests/jit_stores)") @trusted("call into generated code: the sha256 block function on the 512-byte state st and the n blocks at src") fn pcj_run(code: u64, st: u64, src: u64) -> u64 {
    call2(code, st, src);
    return 0;
}
