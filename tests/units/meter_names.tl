// tlc meter0's domain-name rule (148, tl0c/units.tl un_meter0): domain
// names without a unit print V lines; escapes and units count.
unit Gas;
var gas_used: Gas;
var tx_nonce: u64;
var mp_hash: [u8; 32];
var blk_ts: [u64; 4];
var parent_root: u64;
unitless parent_root "a pointer the trie fills, typed at its accessors";
fn hd_gas(len: u64, off: u64, bn: u64, view: u64, count: u64) -> u64 {
    return len + off + bn + view + count;
}
fn hd_root(out: u64) -> u64 {
    return out;
}
fn rx_len(p: u64) -> Gas {
    return p;
}
unitless hd_gas.view "a fixture";
fn main() -> u64 {
    return 0;
}
@legacy;
