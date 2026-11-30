// Actual TL edge tests, not a Python reimplementation of the new kernels.
var mfe_data: [u8; 24];
var mfe_lfs: [u8; 4] = "\n\n\n";
var mfe_many: [u8; 65536];
var mfe_out: [u8; 65537];
var mfe_tokens: [u8; 12] = ", \ta,,b\nc";
var mfe_g: [u8; 2] = "G";
var mfe_tail: [u8; 11] = " gone\nG\nX\n";
var mfe_kept: [u8; 6] = "G\nX\n";
var mfe_pool: [u8; 4096];
var mfe_key: [u8; 2] = "K";
var mfe_value: [u8; 4] = "abc";
var mfe_other: [u8; 2] = "Z";
var mfe_fallback: [u8; 2] = "f";
var mfe_num: [u8; 21] = "18446744073709551615";
var mfe_join: [u8; 5] = "Kabc";
var mfe_env: [u8; 8];
@total fn main() -> u64 {
    if mf_token_start(bufaddr(mfe_tokens), 9, 0) != 3 { return 1; }
    if mf_token_end(bufaddr(mfe_tokens), 9, 3) != 4 { return 2; }
    if mf_token_start(bufaddr(mfe_tokens), 9, 4) != 6 { return 3; }
    if mf_token_start(bufaddr(mfe_tokens), 9, 12) != 12 { return 4; }
    if mf_snapshot_next(bufaddr(mfe_data), 0) != U64_ALL { return 5; }
    if mf_snapshot_next(bufaddr(mfe_data), 23) != U64_ALL { return 6; }
    if mf_snapshot_next(bufaddr(mfe_data), 24) != 1 { return 7; }
    mfe_data[16] = 41;
    if mf_snapshot_next(bufaddr(mfe_data), 24) != 42 { return 8; }
    mfe_data[16] = 255; mfe_data[17] = 255; mfe_data[18] = 255;
    mfe_data[19] = 255; mfe_data[20] = 255; mfe_data[21] = 255;
    mfe_data[22] = 255; mfe_data[23] = 127;
    if mf_snapshot_next(bufaddr(mfe_data), 24) != U64_ALL { return 9; }
    mfe_data[16] = 254;
    if mf_snapshot_next(bufaddr(mfe_data), 24) != 9223372036854775807 { return 10; }
    mf_filter_state = 0;
    if mf_genesis_chunk(bufaddr(mfe_g), 1, bufaddr(mfe_out), 65537) != 0 { return 11; }
    if mf_filter_state != 1 { return 12; }
    if mf_genesis_chunk(bufaddr(mfe_tail), 10, bufaddr(mfe_out), 65537) != 4 { return 13; }
    if flb_eq(bufaddr(mfe_out), bufaddr(mfe_kept), 4) == 0 { return 14; }
    if mf_filter_state != 0 { return 15; }
    if mf_trim(bufaddr(mfe_kept), 4) != 3 { return 16; }
    if mf_after(9, 1) != 1 { return 17; }
    if mf_after(7, 0) != 2 { return 18; }
    if mf_after(0, 1) != 3 { return 19; }
    if mf_after(0, 0) != 4 { return 20; }
    if mf_trim(bufaddr(mfe_lfs), 0) != 0 { return 21; }
    if mf_trim(bufaddr(mfe_lfs), 3) != 0 { return 22; }
    if mf_trim(bufaddr(mfe_tokens), 9) != 9 { return 23; }
    if mf_trim(bufaddr(mfe_many), 65536) != 65536 { return 24; }
    // Actual finite TL assertions for the inherited environment repair.
    mfe_env[0] = 'A'; mfe_env[1] = '='; mfe_env[2] = 'x'; mfe_env[3] = 0;
    mfe_env[4] = 'B'; mfe_env[5] = '='; mfe_env[6] = 0; mfe_env[7] = 'z';
    if mf_env_decode(bufaddr(mfe_env), 7) != 0 { return 25; }
    if mf_ec != 2 { return 26; }
    if mf_env[2] != 0 { return 27; }
    if mf_env_index(bufaddr(mfe_env), 7, bufaddr(mfe_key), 1) != 8192 { return 28; }
    mfe_env[0] = 'K';
    if mf_env_index(bufaddr(mfe_env), 7, bufaddr(mfe_key), 1) != 0 { return 29; }
    if mf_env_decode(bufaddr(mfe_env), 8) != 74 { return 30; }
    if mf_env_decode(bufaddr(mfe_env), 0) != 0 { return 31; }
    if mf_ec != 0 || mf_env[0] != 0 { return 32; }
    mf_args(bufaddr(mfe_key));
    if mf_ac != 2 || mf_av[1] != bufaddr(mfe_key) || mf_av[2] != 0 { return 33; }
    mf_arg(bufaddr(mfe_value));
    if mf_ac != 3 || mf_av[2] != bufaddr(mfe_value) || mf_av[3] != 0 { return 34; }
    // Owned arena operations: exact data, NUL, consumed bytes, replacements,
    // absent vs empty environment values, and assignment export semantics.
    mf_used = 0; mf_ec = 0; mf_env[0] = 0;
    let pool = bufaddr(mfe_pool);
    let p = mf_owned_copy(pool, 4096, bufaddr(mfe_value), 3);
    if p != pool || mf_used != 4 { return 35; }
    if flb_eq(flb_prefix(pool, 4096, 3), bufaddr(mfe_value), 3) == 0 { return 36; }
    if mf_owned_len(pool, 4096, p) != 3 { return 37; }
    p = mf_owned_cat(pool, 4096, bufaddr(mfe_key), 1, bufaddr(mfe_value), 3);
    if mf_owned_len(pool, 4096, p) != 4 || mf_used != 9 { return 38; }
    // p was returned as a raw value, so re-establish the actual owned span.
    if p < pool { return 62; }
    let offset = p - pool;
    if offset > 4092 { return 39; }
    if flb_eq(flb_prefix(pool + offset, 4096 - offset, 4), bufaddr(mfe_join), 4) == 0 { return 40; }
    p = mf_owned_dec(pool, 4096, U64_ALL);
    if p < pool { return 63; }
    offset = p - pool;
    if offset > 4076 { return 41; }
    if flb_eq(flb_prefix(pool + offset, 4096 - offset, 20), bufaddr(mfe_num), 20) == 0 { return 42; }
    if mf_owned_len(pool, 4096, p) != 20 || mf_used != 41 { return 43; }
    if mf_owned_get(pool, 4096, bufaddr(mfe_key), 1) != 0 { return 44; }
    if mf_owned_default(pool, 4096, bufaddr(mfe_key), 1, bufaddr(mfe_fallback)) != bufaddr(mfe_fallback) { return 45; }
    if mf_owned_set(pool, 4096, bufaddr(mfe_key), 1, bufaddr(mfe_value), 3) != 0 { return 46; }
    if mf_ec != 1 || mf_env[1] != 0 || mf_used != 47 { return 47; }
    p = mf_owned_get(pool, 4096, bufaddr(mfe_key), 1);
    if mf_owned_len(pool, 4096, p) != 3 { return 48; }
    if mf_owned_default(pool, 4096, bufaddr(mfe_key), 1, 0) != p { return 49; }
    if mf_owned_set(pool, 4096, bufaddr(mfe_key), 1, bufaddr(mfe_value), 0) != 0 { return 50; }
    if mf_ec != 1 || mf_used != 50 { return 51; }
    p = mf_owned_get(pool, 4096, bufaddr(mfe_key), 1);
    if p == 0 || mf_owned_len(pool, 4096, p) != 0 { return 52; }
    if mf_owned_default(pool, 4096, bufaddr(mfe_key), 1, bufaddr(mfe_fallback)) != bufaddr(mfe_fallback) { return 53; }
    if mf_owned_assign(pool, 4096, bufaddr(mfe_other), 1, bufaddr(mfe_value), 3) != bufaddr(mfe_value) { return 54; }
    if mf_ec != 1 || mf_used != 50 { return 55; }
    if mf_owned_assign(pool, 4096, bufaddr(mfe_key), 1, bufaddr(mfe_value), 3) != bufaddr(mfe_value) { return 56; }
    if mf_ec != 1 || mf_used != 56 { return 57; }
    if mf_owned_len(pool, 4096, mf_owned_get(pool, 4096, bufaddr(mfe_key), 1)) != 3 { return 58; }
    // Full table still permits replacement, never a new appended entry.
    mf_ec = 8192;
    if mf_env_install(0, pool) != 0 || mf_ec != 8192 || mf_env[8192] != 0 { return 59; }
    mf_ec = 0; mf_env[0] = 0;
    mf_used = 4096;
    if mf_owned_alloc(pool, 4096, 0) != pool + 4096 { return 60; }
    if mf_used != 4096 { return 61; }
    return 0;
}
