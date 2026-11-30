// expect: trap
// As pv_trusted_span_trap, one call further: outer's span (unmet by its
// @trusted caller) proves inner's at its only, checked, call. inner's
// region facts rest on it, so its p + i keeps its carry check and traps.
@span(p, n) fn inner(p: u64, n: u64, i: u64) -> u64 {
    if i < n {
        return p + i;
    }
    return 0;
}

@span(p, n) fn outer(p: u64, n: u64) -> u64 {
    return inner(p, n, n / 2);
}

@trusted("test: an unchecked caller passing past outer's @span") fn main() -> u64 {
    return outer(18446744073709551599 + argc(), 100) & 1;
}
