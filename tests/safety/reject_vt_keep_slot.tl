// The voter's slot store (node/voter.tl vt_keep_slot) indexes vt_raw and
// vt_cap by the slot s and grows a slot to n + 64 bytes. It checks only
// because it halts on s >= VT_N and on n > VT_NONE - 64 first; without
// those guards the index and the addition are unproven.
// Expected: tl0c: error 65 line 28 (the vt_cap[s] read in keep_bad)
const VT_N = 256;
const VT_NONE = 0xffffffffffffffff;
var vt_cap: [u64; VT_N];
var in_s: u64;
var in_n: u64;

fn halt() -> u64 {
    return 0;
}

fn keep(s: u64, n: u64) -> u64 {
    if s >= VT_N || n > VT_NONE - 64 {
        halt();
        return 0;
    }
    if vt_cap[s] < n {
        vt_cap[s] = n + 64;
    }
    return vt_cap[s];
}

fn keep_bad(s: u64, n: u64) -> u64 {
    if vt_cap[s] < n {
        vt_cap[s] = n + 64;
    }
    return vt_cap[s];
}

fn main() -> u64 {
    let a = keep(in_s, in_n);
    return a + keep_bad(in_s, in_n);
}
