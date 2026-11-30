// Prints its pid, then the address of each function x86_jit.tl builds here
// (blake2b, sha256, keccak), one "<k> <address>" line each, in decimal:
// tests/crypto/x86/run.sh checks that the perf map (crypto/jit_map.tl) it
// writes with TL_PERFMAP=1 has a line naming word k of xj_jm_names whose
// range covers the address, and none without.

fn jmc_line(k: u64, f: u64) -> u64 {
    put_num(k);
    put(' ');
    put_num(f);
    put(10);
    return 0;
}

fn main() -> u64 {
    put_num(syscall6(39, 0, 0, 0, 0, 0, 0));
    put(10);
    jmc_line(0, xj_blake2b_build());
    jmc_line(1, xj_sha256_build());
    jmc_line(4, xj_keccak_build());
    flush();
    return 0;
}
