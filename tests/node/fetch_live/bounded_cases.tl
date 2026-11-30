// Native edge fixture for the real bounded I/O/env/cache/proof helpers.
// No network, processes or compiler adapters. run.sh builds/executes it.
// Legacy token/trim wrapper cases 26-30 run in write_retry.tl; this main
// stays @total and calls only checked/inferred-safe helpers.
var ff_pipefd: [u8; 8];
var ff_out: [u8; 128];
var ff_scan: [u8; 24];
var ff_many_env: [u8; 8193];
var ff_long_hash: [u8; 131];
var ff_env: [u8; 9] = "A=1|B=2|";
var ff_hash: [u8; 4] = "abc";
var ff_null: [u8; 10] = "/dev/null";
var ff_zero: [u8; 10] = "/dev/zero";
var ff_log: [u8; 44] = "proof_miss {\"a\":1}\nxproof_miss keep\npartial";
var ff_norm: [u8; 26] = "{\"a\":1}\nxproof_miss keep\n";
var ff_select: [u8; 17] = "keep\nskip\nkeep2\n";
var ff_want: [u8; 12] = "keep\nkeep2\n";
var ff_match: [u8; 5] = "keep";
var ff_partial: [u8; 5] = "tail";

@total fn ff_begin() -> u64 { return syscall6(293, bufaddr(ff_pipefd), 524288, 0, 0, 0, 0); }
@total fn ff_readfd() -> u64 { return load64(bufaddr(ff_pipefd)) & 4294967295; }
@total fn ff_writefd() -> u64 { return load64(bufaddr(ff_pipefd)) >> 32; }
@total fn ff_end() -> u64 {
    sys_close(ff_writefd());
    let n = syscall6(0, ff_readfd(), bufaddr(ff_out), 128, 0, 0, 0);
    sys_close(ff_readfd()); return n;
}
@total fn main() -> u64 {
    ff_env[3] = 0; ff_env[7] = 0;
    if fl_env_parse(ff_env, 8) != 0 || fl_ec != 2 { return 1; }
    if fl_env[0] != bufaddr(ff_env) || fl_env[1] != bufaddr(ff_env) + 4 || fl_env[2] != 0 { return 2; }
    if fl_env_parse(ff_env, 7) != 71 { return 3; }
    if fl_env_parse(ff_many_env, 8193) != 70 { return 4; }
    if fl_env_parse(ff_env, 0) != 0 || fl_ec != 0 || fl_env[0] != 0 { return 5; }
    if fl_remember(1, ff_hash, 3) != 0 || fl_seen(1) == 0 { return 6; }
    if fl_remember(1102, ff_hash, 3) != 0 || fl_seen(1) != 0 || fl_seen(1102) == 0 { return 7; }
    if fl_seen_hash[132] != 'a' || fl_seen_hash[135] != 0 { return 8; }
    if fl_remember(1, ff_hash, 3) != 0 || fl_seen(1102) != 0 { return 9; }
    if fl_remember(5, ff_long_hash, 131) != 1 { return 10; }
    if fl_read(ff_null, ff_out, 128) != 0 || ff_out[0] != 0 { return 11; }
    if fl_read(ff_zero, ff_out, 4) != U64_ALL || ff_out[3] != 0 { return 12; }
    if fl_read(ff_null, ff_out, 1) != 0 || ff_out[0] != 0 { return 13; }
    if fl_write(U64_ALL, ff_hash, 3) != 1 || fl_write(U64_ALL, ff_hash, 0) != 0 { return 14; }
    if flb_proof_tail(ff_log, 43, 1, ff_scan) != 0 { return 15; }
    if load64(bufaddr(ff_scan)) != 2 || load64(bufaddr(ff_scan) + 8) != 19 || load64(bufaddr(ff_scan) + 16) != 36 { return 16; }
    if ff_begin() != 0 { return 17; }
    if fl_proof_normalize(ff_writefd(), ff_log, 43, 0, 36) != 0 { return 18; }
    if ff_end() != 25 || flb_eq(ff_out, ff_norm, 25) != 1 { return 19; }
    if ff_begin() != 0 { return 20; }
    if fl_proof_select(ff_writefd(), ff_select, 16, ff_match, 4) != 0 { return 21; }
    if ff_end() != 11 || flb_eq(ff_out, ff_want, 11) != 1 { return 22; }
    if fl_proof_normalize(U64_ALL, ff_partial, 4, 0, 4) != 1 { return 23; }
    if fl_proof_select(U64_ALL, ff_partial, 4, ff_match, 4) != 1 { return 24; }
    if flb_copy_bytes(ff_out, ff_hash, 3) != 0 || flb_eq(ff_out, ff_hash, 3) != 1 { return 25; }
    // Distinguish exact residue collision (above) from b-1100 eviction.
    if fl_remember(1101, ff_hash, 3) != 0 || fl_seen(1) != 0 || fl_seen(1101) == 0 { return 31; }
    return 0;
}
