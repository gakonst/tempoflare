// Runs: exit 0. The fixed shape of #49: the struct store goes through
// np_group_store, which loads the group (one SLOAD) before the SSTORE; a
// plain key still stores directly.
unit Slot;
unit Packed;
var mem: [u64; 8];
var loads: u64;
fn np_sload(a20: u64, k32: u64) -> u64 {
    loads = loads + 1;
    return mem[k32 & 7];
}
fn np_sstore(a20: u64, k32: Slot, v32: u64) -> u64 {
    mem[k32 & 7] = v32;
    return 0;
}
fn np_group_store(a20: u64, k32: Packed, v32: u64) -> u64 {
    let g = np_sload(a20, k32);
    let k: u64 = k32;
    return np_sstore(a20, k, v32);
}
fn kc_w(n: u64) -> u64 {
    return n;
}
fn kc_put_limit(v: u64) -> u64 {
    let ls1: Packed = kc_w(3);
    return np_group_store(9, ls1, v);
}
fn main() -> u64 {
    let r = kc_put_limit(5);
    let s = np_sstore(9, kc_w(4), 6);
    if r != 0 || s != 0 || loads != 1 || mem[3] != 5 || mem[4] != 6 {
        return 1;
    }
    return 0;
}
@legacy;
