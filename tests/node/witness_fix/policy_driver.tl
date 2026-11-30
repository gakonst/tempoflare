// Authored finite assertions ONLY; has NOT been built, checked or run.
var wp_env: [u8; 36] = "EPOCH=2|EPOCH=|PROOF_BATCH=3|X=||";
var wp_table: [u8; 288];
var wp_defaults: [u8; 16];
var wp_word: [u8; 6] = "0xAbF";
var wp_slot: [u8; 65] = "00000000000000000000000000000000000000000000000000000000000000ff";
var wp_key: [u8; 32];
var wp_out: [u8; 64];
var wp_prefix: [u8; 4] = "00f";
var wp_summary: [u8; 62] = "state blocks=2 matched=1 bad=0 unavailable=1 no_header=0\n";
var wp_record: [u8; 152];
var wp_values: [u8; 40];
var wp_need_addr: [u8; 43] = "0x1111111111111111111111111111111111111111";
var wp_need_one: [u8; 2] = "f";
var wp_need_two: [u8; 3] = "00";
var wp_need_item: [u8; 136];
var wp_need_table: [u8; 272];
fn main() -> u64 {
    let i = 0;
    while i < 33 fuel 33 {
        if load8(bufaddr(wp_env) + i) == '|' { store8(bufaddr(wp_env) + i, 0); }
        i = i + 1;
    }
    let d = bufaddr(wp_defaults);
    store64(d, 21600); store64(d + 8, 40);
    // 33 bytes: exact embedded-NUL raw env bytes, excluding literal terminator.
    if wfp_environment(bufaddr(wp_env), 33, bufaddr(wp_table), 288, d) != 0 { return 1; }
    if load64(d) != 2 || load64(d + 8) != 3 { return 2; }
    if load64(bufaddr(wp_table) + 40) != 0 { return 3; }
    if wfp_environment(bufaddr(wp_env), 33, bufaddr(wp_table), 8, d) != 1 { return 4; }
    if wfp_word(bufaddr(wp_word), 5, bufaddr(wp_out)) != 0 { return 5; }
    if load8(bufaddr(wp_out) + 61) != 'a' || load8(bufaddr(wp_out) + 63) != 'f' { return 6; }
    if wfp_word(bufaddr(wp_word), 2, bufaddr(wp_out)) != 1 { return 7; }
    if wfp_compare(bufaddr(wp_out), 64, bufaddr(wp_out), 64) != 0 { return 8; }
    if wfp_key(bufaddr(wp_slot), 64, bufaddr(wp_key)) != 0 || load8(bufaddr(wp_key) + 31) != 255 { return 9; }
    if wfp_key(bufaddr(wp_slot), 63, bufaddr(wp_key)) != 1 { return 10; }
    if wfp_prefix(bufaddr(wp_key), bufaddr(wp_prefix), 2) != 0 { return 11; }
    if wfp_prefix(bufaddr(wp_key), bufaddr(wp_prefix), 3) != 1 { return 12; }
    if wfp_summary(bufaddr(wp_summary), 57, bufaddr(wp_record), bufaddr(wp_values)) != 0 { return 13; }
    if load64(bufaddr(wp_values)) != 2 || load64(bufaddr(wp_values) + 24) != 1 { return 14; }
    let item = bufaddr(wp_need_item); let table = bufaddr(wp_need_table);
    if wfp_need_record(item, 2, bufaddr(wp_need_addr), 42, bufaddr(wp_need_one), 1) != 0 { return 15; }
    if wfp_need_add(table, 272, 0, item) != 0 { return 16; }
    if wfp_need_add(table, 272, 1, item) != 0 { return 17; }
    if wfp_need_record(item, 1, bufaddr(wp_need_addr), 42, bufaddr(wp_need_two), 2) != 0 || wfp_need_add(table, 272, 1, item) != 1 { return 18; }
    if wfp_need_sort(table, 272, 2) != 0 || load64(table) != 2 { return 19; }
    if wfp_need_record(item, 1, bufaddr(wp_need_addr), 42, bufaddr(wp_need_one), 1) != 0 || wfp_need_add(table, 272, 2, item) != U64_ALL { return 20; }
    if wfp_need_add(table, 272, 2, table) != 0 { return 21; }
    if wfp_need_add(table, 272, 1, item) != 1 { return 22; }
    if wfp_need_sort(table, 272, 2) != 0 || load64(table) != 1 || load64(table + 136) != 2 { return 23; }
    if wfp_need_record(item, U64_ALL, bufaddr(wp_need_addr), 42, bufaddr(wp_slot), 64) != 0 || load8(item + 128) != 0 { return 24; }
    if wfp_need_record(item, 1, bufaddr(wp_need_addr), 42, bufaddr(wp_slot), 0) != 1 { return 25; }
    if wfp_need_sort(table, 271, 2) != 1 { return 26; }
    return 0;
}
@legacy;
