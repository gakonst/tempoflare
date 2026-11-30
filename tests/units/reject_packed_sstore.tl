// tl0c: error 112 line 28. #49: the keychain's spending-limit struct
// store wrote its first word without the pre-T4 group load (an SLOAD the
// reference charges). A struct's first word has a Packed key, which
// np_sstore (a Slot) refuses: it is written only through np_group_store.
// Shape of src-tl/node/pc_kc.tl kc_put_group and pc_sys.tl.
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
    return np_sstore(9, ls1, v);
}
fn main() -> u64 {
    return kc_put_limit(5);
}
@legacy;
