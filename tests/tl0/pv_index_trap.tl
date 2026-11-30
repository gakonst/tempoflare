// expect: trap
// An index proven only by its function's @pre (i < 16), which an
// unchecked caller passes past: the @pre is checked on entry (tl0c/safety.tl
// sf_pv_ck, gen.tl t0_pre_entry), so the call traps rather than read past
// the array.
var a: [u64; 16];

@pre(i < 16) fn get(i: u64) -> u64 {
    return a[i];
}

@trusted("test: an unchecked caller passing past get's @pre") fn main() -> u64 {
    return get(argc() + 99);
}
