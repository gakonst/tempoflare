// expect: trap
// tr's return interval (x < 10 by its assumed @pre) is a summary its
// callers take; main passes it past the @pre, so the summary must not
// prove add_k's sum: it keeps its carry check and traps.
@pre(x < 10) @trusted("test: a contract its unchecked caller need not meet") fn tr(x: u64) -> u64 {
    return x;
}

fn add_k(y: u64) -> u64 {
    return y + 18446744073709551606;
}

@trusted("test: an unchecked caller passing past tr's @pre") fn main() -> u64 {
    return add_k(tr(argc() + 99));
}
