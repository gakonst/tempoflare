// Opt-in SHA-extension dispatch for crypto/sha256.tl (build: ...
// crypto/sha256.tl crypto/x86_jit.tl crypto/sha256_shani.tl YOURS.tl).
//   sha256_use_shani()    1 when cpuid reports SHA, SSSE3 and SSE4.1
//                         (x86_jit.tl's xjn_have): sha256_update and
//                         sha256_final then compress on x86_jit.tl's
//                         generated SHA-NI code (xjn_sha256_build); else 0
//                         and sha256.tl keeps its tl0 rounds
//   sha256_use_x86()      x86_jit.tl's plain x86-64 rounds (no SHA
//                         extensions, about 3x the tl0 rounds); returns 1
//   sha256_use_jit()      SHA-NI when cpuid has it (returns 2), else
//                         sha256_use_x86 (returns 1)
//   sha256_use_generic()  back to the tl0 rounds; returns 0
// Both paths are constant time and give the same digests (checked by
// tests/crypto/sha256/run.sh in both modes and tests/crypto/x86/run.sh).
// ct_sha256_block() (s2blk into s2h) always runs the tl0 rounds.

@total
fn sha256_use_shani() -> u64 {
    // wasm: no generated code, the tl0 path (tl0c/parse.tl TL_WASM)
    if TL_WASM != 0 {
        return sha256_use_generic();
    }
    if xjn_have() != 1 {
        s2_jit_fn = 0;
        return 0;
    }
    s2_jit_fn = xjn_sha256_build();
    s2_jit_st = xjn_st;
    return 1;
}

// x86_jit.tl's plain x86-64 sha256 (xj_sha256_build: general registers,
// no SHA extensions; same H / count layout at st); returns 1.
var s2_x86_st: u64;

@trusted("JIT code emission (x86_jit.tl's xj_sha256_build) and its 512-byte state, allocated once; arena_alloc halts when the arena is full")
fn sha256_use_x86() -> u64 {
    // wasm: no generated code, the tl0 path (tl0c/parse.tl TL_WASM)
    if TL_WASM != 0 {
        return sha256_use_generic();
    }
    if s2_x86_st == 0 {
        s2_x86_st = arena_alloc(512);
    }
    s2_jit_st = s2_x86_st;
    s2_jit_fn = xj_sha256_build();
    return 1;
}

// The fastest generated code the CPU runs: SHA-NI (returns 2), else the
// plain x86-64 rounds (returns 1).
fn sha256_use_jit() -> u64 {
    if sha256_use_shani() == 1 {
        return 2;
    }
    return sha256_use_x86();
}

@total fn sha256_use_generic() -> u64 {
    s2_jit_fn = 0;
    return 0;
}
