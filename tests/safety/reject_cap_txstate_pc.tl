// @effect(txstate): the transaction handler's phase functions (hd_aa,
// tempo_tx_pre, hd_fee_pre, hd_fee_post, hd_ka_apply) hold @grant(txstate),
// not @grant(rawstate). Their state accesses go through accessors that hold
// the rawstate grant and carry @effect(txstate), so a raw read added to a
// phase function is error 90 (src-tl/node/handler.tl's txstate section).
// Expected: tl0c: error 90 line 28
var mem: [u64; 4];
@effect(rawstate) fn hd_sload(k: u64) -> u64 {
    if k >= 4 {
        return 0;
    }
    return mem[k];
}
@grant(rawstate) @effect(txstate) fn hd_tx_sload(k: u64) -> u64 {
    return hd_sload(k);
}
@grant(txstate) fn hd_aa(n: u64) -> u64 {
    if hd_tx_sload(0) != n {
        return 18;
    }
    return 0;
}
@grant(txstate) fn hd_fee_post(n: u64) -> u64 {
    return hd_tx_sload(1);
}
fn pc_read(n: u64) -> u64 {
    // the bug: a precompile using the handler's txstate accessor
    return hd_tx_sload(n);
}
fn main() -> u64 {
    return hd_aa(0) + hd_fee_post(0) + pc_read(3);
}
@legacy;
