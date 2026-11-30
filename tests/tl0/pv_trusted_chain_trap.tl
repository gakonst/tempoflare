// expect: trap
// As pv_trusted_infer_trap, two calls further: tr's assumed @pre reaches
// pass_on (checked, open: tr calls it) and from there add_k, whose only
// caller is checked. add_k's join holds only what tr assumed, so its sum
// keeps its carry check and traps.
@pre(x < 10) @trusted("test: a contract its unchecked caller need not meet") fn tr(x: u64) -> u64 {
    return pass_on(x);
}

fn pass_on(y: u64) -> u64 {
    return add_k(y);
}

fn add_k(z: u64) -> u64 {
    return z + 18446744073709551606;
}

@trusted("test: an unchecked caller passing past tr's @pre") fn main() -> u64 {
    return tr(argc() + 99);
}
