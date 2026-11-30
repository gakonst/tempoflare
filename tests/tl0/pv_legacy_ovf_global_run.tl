// expect: exit 5
// As pv_legacy_ovf_run, with the global's bound from a call's result:
// v1 + g1 needs room for 255 (g1 = f2(), a byte), main passes
// v1 = 2^64 - 1 while g1 is still 0, so the sum keeps its carry check and
// does not wrap. (Reduced from fuzz_tlc stress seed 1474625714.)
var g1: u64;
var gb: [u8; 8];
fn f2() -> u64 {
    return gb[4];
}
fn f3(v0: u64, v1: u64) -> u64 {
    let v2 = (v1 + g1) / neg(v1);
    g1 = f2();
    return 5 + (v2 & v0);
}
fn main() -> u64 {
    return f3(0, 18446744073709551615);
}
@legacy;
