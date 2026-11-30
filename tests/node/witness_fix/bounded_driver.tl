// Finite native regression driver, not a proof of the legacy boundary.
var wb_max: [u8; 21] = "18446744073709551615";
var wb_over: [u8; 21] = "18446744073709551616";
var wb_hex: [u8; 5] = "AF09";
var wb_bad: [u8; 5] = "AF0z";
var wb_ones: [u8; 65] = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
var wb_carry: [u8; 65] = "00000000000000000000000000000000000000000000000000000000ffffffff";
var wb_count: [u8; 65] = "0000000000000000000000000000000000000000000000000000000000004000";
var wb_addr: [u8; 43] = "0xABCDEF0123456789ABCDEF0123456789ABCDEF01";
var wb_line: [u8; 11] = "B 2\nR end\n";
var wb_nul: [u8; 3];
var wb_out: [u8; 152];
var wb_value: [u8; 8];
var wb_scratch: [u8; 64];
fn main() -> u64 {
    let p = bufaddr(wb_value);
    if wfb_decimal(bufaddr(wb_max), 20, p) != 0 || load64(p) != U64_ALL { return 1; }
    if wfb_decimal(bufaddr(wb_over), 20, p) != 1 || load64(p) != U64_ALL { return 2; }
    if wfb_decimal(bufaddr(wb_max), 0, p) != 1 { return 3; }
    let s = bufaddr(wb_scratch);
    if wfb_format(s, 64, U64_ALL, 2) != 64 || load8(s) != '1' || load8(s + 63) != '1' { return 4; }
    if wfb_format(s, 64, U64_ALL, 16) != 16 || load8(s + 15) != 'f' { return 5; }
    if wfb_format(s, 64, 0, 10) != 1 || load8(s) != '0' { return 6; }
    if wfb_format(s, 63, 1, 10) != U64_ALL { return 7; }
    if wfb_hex(bufaddr(wb_hex), 4) != 0 || load8(bufaddr(wb_hex)) != 'a' { return 8; }
    if wfb_hex(bufaddr(wb_bad), 4) != 1 || load8(bufaddr(wb_bad)) != 'A' { return 9; }
    if wfb_increment(bufaddr(wb_ones)) != 1 || load8(bufaddr(wb_ones) + 63) != 'f' { return 10; }
    if wfb_increment(bufaddr(wb_carry)) != 0 || load8(bufaddr(wb_carry) + 55) != '1' || load8(bufaddr(wb_carry) + 63) != '0' { return 11; }
    if wfb_count(bufaddr(wb_count)) != 16384 { return 12; }
    store8(bufaddr(wb_count) + 63, '1');
    if wfb_count(bufaddr(wb_count)) != U64_ALL { return 13; }
    if wfb_address(bufaddr(wb_addr), 42) != 0 || load8(bufaddr(wb_addr) + 2) != 'a' { return 14; }
    if wfb_address(bufaddr(wb_addr), 41) != 1 { return 15; }
    let o = bufaddr(wb_out);
    if wfb_line(bufaddr(wb_line), 10, 0, o) != 4 || load64(o + 16) != 2 || load64(o + 40) != 2 { return 16; }
    if wfb_line(bufaddr(wb_line), 10, 4, o) != 10 || load64(o) != 4 { return 17; }
    if wfb_line(bufaddr(wb_line), 10, 10, o) != U64_ALL { return 18; }
    if wfb_line(bufaddr(wb_nul), 1, 0, o) != U64_ALL { return 19; }
    store8(s, 99);
    if wfb_append(s, 64, 64, bufaddr(wb_hex), 1) != U64_ALL || load8(s) != 99 { return 20; }
    if wfb_append(s, 64, 0, bufaddr(wb_hex), 4) != 4 || load8(s) != 'a' { return 21; }
    if wfb_equal(s, bufaddr(wb_hex), 4) != 1 { return 22; }
    return 0;
}
@legacy;
