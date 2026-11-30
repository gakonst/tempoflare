// Start-up switch for the generated hash code (build: ... crypto/keccak.tl
// crypto/keccak_f.tl crypto/sha256.tl crypto/x86_jit.tl crypto/keccak_jit.tl
// x86dec.tl crypto/jit_bound.tl crypto/sha256_shani.tl crypto/hash_jit.tl
// YOURS.tl). Programs that hash a
// lot (tl-exec's exec_init through pc_jit_init, the node drivers) call
// hash_use_jit() once at start-up.
//   hash_use_jit()       keccak256 / keccak_permute on x86_jit.tl's
//                        keccak-f[1600] (AVX-512 when cpuid has it, else
//                        plain x86-64, which every CPU the compiler targets
//                        runs) and sha256 on SHA-NI when
//                        cpuid has it, else on x86_jit.tl's plain x86-64
//                        rounds; returns 3 (SHA-NI) or 2 (plain sha256)
//   hash_use_generic()   back to the tl0 code for both; returns 0
// The digests are the same either way (tests/crypto/keccak, sha256 and x86
// run every frozen vector on both paths).

fn hash_use_jit() -> u64 {
    // wasm: no generated code, the tl0 path (tl0c/parse.tl TL_WASM)
    if TL_WASM != 0 {
        return hash_use_generic();
    }
    keccak_use_jit();
    // and x86_jit.tl's byte copy (xj_copy), for the node's large copies
    xj_copy_build();
    return 1 + sha256_use_jit();
}

@total fn hash_use_generic() -> u64 {
    keccak_use_generic();
    sha256_use_generic();
    return 0;
}
