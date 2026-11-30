// expect: trap
// A @pre sum the checker proves (x < 100) in a function an unchecked
// caller reaches (this file is @legacy): the caller need not meet the @pre,
// so the function checks it on entry (tl0c/safety.tl sf_pv_ck, gen.tl
// t0_pre_entry) and the call traps there instead of the sum wrapping.
@pre(x < 100) fn bump(x: u64) -> u64 {
    return x + 18446744073709551515;
}

fn main() -> u64 {
    return bump(argc() + 999);
}
@legacy;
