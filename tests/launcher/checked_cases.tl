@legacy;
// STATIC-AUTHORED, UNEXECUTED. Real production leaves, no syscall mocks.
// All key bytes are synthetic test values, never credentials or log output.
var ck_out: [u8; 128];
var ck_num: [u8; 8];
var ck_max: [u8; 21] = "18446744073709551615";
var ck_over: [u8; 21] = "18446744073709551616";
var ck_hex: [u8; 4] = "0x1";
var ck_a: [u8; 3] = "ab";
var ck_b: [u8; 3] = "cd";
var ck_join: [u8; 5] = "abcd";
var ck_env: [u8; 6] = "KEY=x";
var ck_key: [u8; 4] = "KEY";
var ck_nonul: [u8; 2];
var ck_cache_a: [u8; 17] = "B 2 a\nR a\nB 9";
var ck_cache_b: [u8; 12] = " b\nB 0 c\n";
var ck_cache_near: [u8; 32] = "B 18446744073709551600\n";
var ck_cache_max: [u8; 32] = "B 18446744073709551615\n";
var ck_plain: [u8; 68] = "0x0000000000000000000000000000000000000000000000000000000000000000\n";
var ck_raw: [u8; 32];
var ck_json_null: [u8; 32] = "{\"result\":null}";
var ck_json_forks: [u8; 128] = "{\"timestamp\":\"0xa\",\"config\":{\"aBlock\":2,\"xTime\":3,\"skip\":4}}";
var ck_forks: [u8; 12] = "10 b2,t3";

fn ck_project(p: u64, n: u64, mode: u64) -> u64 {
    if n >= FL_STR || n >= JS_CAP { return U64_ALL; }
    js_in = rt_mmap(JS_CAP); js_len = n;
    flb_copy(js_in, JS_CAP, p, n); j_in = js_in; j_n = n;
    j_init(); let root = j_parse();
    return vl_json_project(mode, root, bufaddr(ck_out), 128);
}

// Focused reduction fixtures. Native execution remains root-GO only.
var cr_env: [u8; 8];
var cr_tokens: [u8; 32] = ", \ta,,b\rc\n";
var cr_path: [u8; 32] = "/a/b///";
var cr_values: [u8; 32] = ",a,, b,";
var cr_lines: [u8; 32] = "D a\nD  b\n";
var cr_tag: [u8; 4] = "D ";
var cr_interval: [u8; 16];
var cr_pipe: [u8; 8];
var cr_got: [u8; 8];
var cr_many: [u8; 8193];
fn ck_reduction() -> u64 {
    // Actual raw spans preserve empty and duplicate env entries, no logging.
    cr_env[0] = 'A'; cr_env[1] = '='; cr_env[2] = 0; cr_env[3] = 0;
    cr_env[4] = 'A'; cr_env[5] = '='; cr_env[6] = 'b'; cr_env[7] = 0;
    if lp_env_decode(bufaddr(cr_env), 8) != 0 || lp_ec != 3 { return 101; }
    if lp_env[0] != bufaddr(cr_env) || lp_env[1] != bufaddr(cr_env) + 3 || lp_env[2] != bufaddr(cr_env) + 4 || lp_env[3] != 0 { return 102; }
    if lp_env_decode(bufaddr(cr_env), 7) != 1 { return 103; }
    if lp_env_decode(bufaddr(cr_env), 0) != 0 || lp_ec != 0 || lp_env[0] != 0 { return 104; }
    if lp_env_decode(bufaddr(cr_many), 8192) != 0 || lp_ec != 8192 || lp_env[8192] != 0 { return 105; }
    if lp_env_decode(bufaddr(cr_many), 8193) != 1 { return 106; }
    if lp_find_byte(bufaddr(cr_path), 7, 0, '/') != 0 || lp_find_byte(bufaddr(cr_path), 7, 1, '/') != 2 { return 107; }
    if lp_find_byte(bufaddr(cr_path), 7, 99, '/') != 7 || lp_find_byte(bufaddr(cr_path), 0, 0, '/') != 0 { return 108; }
    let end = lp_basename_end(bufaddr(cr_path), 7);
    if end != 4 || lp_after_last(bufaddr(cr_path), end, '/') != 3 { return 109; }
    if lp_basename_end(bufaddr(cr_path), 1) != 1 || lp_basename_end(bufaddr(cr_path), 0) != 0 { return 110; }
    if lp_after_last(bufaddr(cr_path), 0, ':') != 0 || lp_after_last(bufaddr(cr_path), 7, ':') != 0 { return 111; }
    if vl_rpc_token(bufaddr(cr_tokens), 10, 0, bufaddr(cr_interval)) != 4 || load64(bufaddr(cr_interval)) != 3 { return 112; }
    if vl_rpc_token(bufaddr(cr_tokens), 10, 4, bufaddr(cr_interval)) != 9 || load64(bufaddr(cr_interval)) != 6 { return 113; }
    if vl_rpc_token(bufaddr(cr_tokens), 10, 99, bufaddr(cr_interval)) != 10 || load64(bufaddr(cr_interval)) != 10 { return 114; }
    // Comma fields keep whitespace; RPC IFS handling deliberately differs.
    if vl_lines_bytes(bufaddr(ck_out), 128, bufaddr(cr_tag), 2, bufaddr(cr_values), 7) != 9 { return 115; }
    if flb_eq(bufaddr(ck_out), bufaddr(cr_lines), 9) != 1 || ck_out[9] != 0 { return 116; }
    if vl_lines_bytes(bufaddr(ck_out), 9, bufaddr(cr_tag), 2, bufaddr(cr_values), 7) != U64_ALL { return 117; }
    if vl_lines_bytes(bufaddr(ck_out), 0, bufaddr(cr_tag), 2, bufaddr(cr_values), 0) != U64_ALL { return 118; }
    if vl_lines_bytes(bufaddr(ck_out), 1, bufaddr(cr_tag), 2, bufaddr(cr_values), 0) != 0 || ck_out[0] != 0 { return 119; }
    lpa_line[3] = 77;
    if lp_age_prepare(bufaddr(ck_a), 2) != 0 || lpa_line[0] != 'a' || lpa_line[1] != 'b' || lpa_line[2] != 10 || lpa_line[3] != 77 { return 120; }
    if lp_age_erase(2) != 0 || lpa_line[0] != 0 || lpa_line[1] != 0 || lpa_line[2] != 0 || lpa_line[3] != 77 || ck_a[0] != 'a' { return 121; }
    lpa_sent = 0;
    if lp_age_send(0) != 1 || lp_age_send(LP_CAP + 1) != 1 { return 122; }
    lpa_sent = 3;
    if lp_age_send(2) != 1 || lp_age_send(3) != 0 || lpa_sent != 3 { return 123; }
    // Real nonblocking pipe, never a syscall mock. Fill/short-write and PTY
    // cancellation remain covered by the separate unchanged lifecycle gate.
    if syscall6(293, bufaddr(cr_pipe), 2048, 0, 0, 0, 0) != 0 { return 124; }
    let pair = load64(bufaddr(cr_pipe)); let rd = pair & 4294967295; let wr = pair >> 32;
    lpa_master = wr; lpa_sent = 0; lp_age_prepare(bufaddr(ck_a), 2);
    if lp_age_send(3) != 0 || lpa_sent != 3 { return 125; }
    if syscall6(0, rd, bufaddr(cr_got), 3, 0, 0, 0) != 3 || cr_got[0] != 'a' || cr_got[2] != 10 { return 126; }
    if lp_write(wr, bufaddr(ck_a), 2) != 0 { return 127; }
    lpa_master = rd;
    if lp_age_drain() != 0 { return 128; }
    sys_close(rd); sys_close(wr); lpa_master = U64_ALL;
    lp_age_erase(2); lp_env_decode(bufaddr(cr_env), 0);
    return 0;
}

// No registered child: reject before wait4, even for the special wait PIDs.
// The real process/PTY lifetime gate still covers owned children and reaping.
fn ck_registry_bounds() -> u64 {
    lp_status = 77;
    if lp_reap(0, 0) != 2 || lp_status != 125 { return 129; }
    lp_status = 77;
    if lp_reap(U64_ALL, 0) != 2 || lp_status != 125 { return 130; }
    lp_status = 77;
    if lp_reap(42, 0) != 2 || lp_status != 125 { return 131; }
    let i = 0;
    while i < 128 fuel 128 {
        if lp_children[i] != 0 || lp_groups[i] != 0 { return 132; }
        i = i + 1;
    }
    return lp_sleep(0);
}

fn main() -> u64 {
    // Empty -> 0; full-u64 max is valid, not an error sentinel.
    if lp_decimal_bytes(bufaddr(ck_a), 0, bufaddr(ck_num)) != 0 || load64(bufaddr(ck_num)) != 0 { return 1; }
    if lp_decimal_bytes(bufaddr(ck_max), 20, bufaddr(ck_num)) != 0 || load64(bufaddr(ck_num)) != U64_ALL { return 2; }
    if lp_decimal_bytes(bufaddr(ck_over), 20, bufaddr(ck_num)) != 64 { return 3; }
    if lp_decimal_bytes(bufaddr(ck_hex), 3, bufaddr(ck_num)) != 64 { return 4; }
    if lp_decimal_bytes(bufaddr(ck_a), 2, bufaddr(ck_num)) != 64 { return 5; }
    if flb_fmt(bufaddr(ck_out), 128, U64_ALL, 10) != 0 || flb_eq(bufaddr(ck_out), bufaddr(ck_max), 20) != 1 { return 6; }
    if ck_out[20] != 0 { return 7; }
    if vl_append(bufaddr(ck_out), 5, 0, bufaddr(ck_a), 2) != 2 { return 8; }
    if vl_append(bufaddr(ck_out), 5, 2, bufaddr(ck_b), 2) != 4 || flb_eq(bufaddr(ck_out), bufaddr(ck_join), 4) != 1 { return 9; }
    if ck_out[4] != 0 || vl_append(bufaddr(ck_out), 4, 2, bufaddr(ck_b), 2) != U64_ALL { return 10; }
    if vl_append(bufaddr(ck_out), 0, 0, bufaddr(ck_a), 0) != U64_ALL { return 11; }
    ck_nonul[0] = 'a'; ck_nonul[1] = 'b';
    if vl_cstrn(bufaddr(ck_nonul), 2) != U64_ALL || vl_cstrn(bufaddr(ck_out), 5) != 4 { return 12; }
    if flb_env_match(bufaddr(ck_env), 5, bufaddr(ck_key), 3) != 1 || flb_env_match(bufaddr(ck_key), 3, bufaddr(ck_key), 3) != 0 { return 13; }
    // Scanner state persists across real chunk boundaries; last zero wins.
    vl_cached_state = 0; vl_cached_value = 0; vl_cached_last = 0;
    vl_cache_chunk(bufaddr(ck_cache_a), 13);
    if vl_cached_last != 2 || vl_cached_value != 9 { return 14; }
    vl_cache_chunk(bufaddr(ck_cache_b), 9);
    if vl_cached_last != 0 || vl_cached_state != 0 { return 15; }
    vl_cached_state = 0; vl_cached_value = 0; vl_cached_last = 0;
    vl_cache_chunk(bufaddr(ck_cache_max), 23);
    // Preserve original strict < threshold: this cache grammar truncates
    // the final digit, unlike the separate full-u64 environment parser.
    if vl_cached_last != 1844674407370955161 { return 16; }
    // Intentional bugfix, NOT all-input overflow parity: the old expression
    // value*10+c-'0' SIGILLs here; grouped digit arithmetic accepts the value.
    vl_cached_state = 0; vl_cached_value = 0; vl_cached_last = 0;
    vl_cache_chunk(bufaddr(ck_cache_near), 23);
    if vl_cached_last != 18446744073709551600 { return 16; }
    if vl_key_plain(bufaddr(ck_plain), 67, bufaddr(ck_out), 128) != 0 || ck_out[64] != 0 { return 17; }
    let i = 0;
    while i < 67 fuel 67 { if ck_plain[i] != 0 { return 18; } i = i + 1; }
    i = 0;
    while i < 32 fuel 32 { ck_raw[i] = i; i = i + 1; }
    if vl_key_hex(bufaddr(ck_raw), bufaddr(ck_out), 128) != 0 || ck_out[64] != 0 { return 19; }
    if ck_out[0] != '0' || ck_out[1] != '0' || ck_out[62] != '1' || ck_out[63] != 'f' { return 20; }
    i = 0;
    while i < 32 fuel 32 { if ck_raw[i] != 0 { return 21; } i = i + 1; }
    vl_zero(bufaddr(ck_out), 128); i = 0;
    while i < 128 fuel 128 { if ck_out[i] != 0 { return 22; } i = i + 1; }
    if ck_project(bufaddr(ck_json_null), vl_cstrn(bufaddr(ck_json_null), 32), 0) != 1 || ck_out[0] != '0' { return 23; }
    if ck_project(bufaddr(ck_json_forks), vl_cstrn(bufaddr(ck_json_forks), 128), 1) != 8 { return 24; }
    if flb_eq(bufaddr(ck_out), bufaddr(ck_forks), 8) != 1 || ck_out[8] != 0 { return 25; }
    let reduced = ck_reduction();
    if reduced != 0 { return reduced; }
    let registry = ck_registry_bounds();
    if registry != 0 { return registry; }
    return 0;
}
