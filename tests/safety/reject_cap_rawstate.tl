// @effect: a precompile reads storage without charging gas (#670's class,
// node side): node/handler.tl's raw readers carry @effect(rawstate), so a
// precompile function that calls one must be granted (the audit list:
// np_sload, np_sstore and four audited reads); a new uncharged read is
// error 90 at its call.
// Expected: tl0c: error 90 line 27
var gas: u64;
var mem: [u64; 4];
@effect(rawstate) fn hd_sload(k: u64) -> u64 {
    if k >= 4 {
        return 0;
    }
    return mem[k];
}
@grant(rawstate) fn np_sload(k: u64) -> u64 {
    if gas < 2100 {
        return 0;
    }
    gas = gas - 2100;
    return hd_sload(k);
}
fn counter_ok(id: u64) -> u64 {
    return id < np_sload(1);
}
fn counter_skip(id: u64) -> u64 {
    // the bug: the counter read without its SLOAD charge
    return id < hd_sload(1);
}
fn main() -> u64 {
    gas = 5000;
    return counter_ok(2) + counter_skip(2);
}
@legacy;
