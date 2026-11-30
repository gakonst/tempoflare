// Native kernel edge cases. Built/run by run.sh; no external helpers.
var fb_out: [u8; 32];
var fb_max: [u8; 20] = "9223372036854775807";
var fb_big: [u8; 20] = "9223372036854775808";
var fb_over: [u8; 21] = "18446744073709551616";
var fb_dec: [u8; 21] = "18446744073709551615";
var fb_hex: [u8; 17] = "ffffffffffffffff";
var fb_prefix: [u8; 4] = "0xF";
var fb_bad: [u8; 4] = "0xG";
var fb_a: [u8; 3] = "ab";
var fb_b: [u8; 3] = "cd";
var fb_join: [u8; 5] = "abcd";
var fb_line: [u8; 7] = "ab cd\n";
var fb_key: [u8; 4] = "KEY";
var fb_env: [u8; 6] = "KEY=x";

fn main() -> u64 {
    if flb_num(fb_max, 19) != 9223372036854775807 { return 1; }
    if flb_num(fb_big, 19) != U64_ALL { return 2; }
    if flb_num(fb_over, 20) != U64_ALL { return 3; }
    if flb_num(fb_prefix, 3) != 15 { return 4; }
    if flb_num(fb_bad, 3) != U64_ALL { return 5; }
    if flb_num(fb_a, 0) != U64_ALL { return 6; }
    if flb_fmt(fb_out, 32, U64_ALL, 10) != 0 { return 7; }
    if flb_eq(fb_out, fb_dec, 20) != 1 || fb_out[20] != 0 { return 8; }
    if flb_fmt(fb_out, 32, U64_ALL, 16) != 0 { return 9; }
    if flb_eq(fb_out, fb_hex, 16) != 1 || fb_out[16] != 0 { return 10; }
    if flb_fmt(fb_out, 32, 0, 10) != 0 || fb_out[0] != '0' || fb_out[1] != 0 { return 11; }
    flb_copy(fb_out, 32, fb_a, 2);
    if flb_eq(fb_out, fb_a, 2) != 1 || fb_out[2] != 0 { return 12; }
    if flb_cat(fb_out, 32, fb_a, 2, fb_b, 2) != 0 { return 13; }
    if flb_eq(fb_out, fb_join, 4) != 1 || fb_out[4] != 0 { return 14; }
    if flb_env_match(fb_env, 5, fb_key, 3) != 1 { return 15; }
    if flb_env_match(fb_key, 3, fb_key, 3) != 0 { return 16; }
    if flb_token_end(fb_line, 6, 0) != 2 || flb_token_end(fb_line, 6, 3) != 5 { return 17; }
    if flb_trim_end(fb_line, 6) != 5 || flb_trim_end(fb_line, 0) != 0 { return 18; }
    if flb_has(fb_line, 6, fb_b, 2) != 1 { return 19; }
    if flb_has(fb_line, 6, fb_key, 3) != 0 || flb_has(fb_line, 6, fb_key, 0) != 1 { return 20; }
    if flb_match_at(fb_line, 6, 5, fb_b, 2) != 0 { return 21; }
    let p = flb_alloc_at(fb_out, 32, 4, 8);
    store8(p, 42);
    if fb_out[4] != 42 { return 22; }
    return 0;
}
