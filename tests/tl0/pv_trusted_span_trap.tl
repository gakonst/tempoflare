// expect: trap
// A @span contract an unchecked caller does not meet: main (@trusted)
// passes a base 16 bytes below 2^64 as 100 mapped bytes. at's p + i is
// proven only by that span (tl0c/safety.tl sf_pv_taint: a region contract
// some call did not prove backs no sum), so it keeps its carry check and
// traps instead of wrapping.
@span(p, n) fn at(p: u64, n: u64, i: u64) -> u64 {
    if i < n {
        return p + i;
    }
    return 0;
}

@trusted("test: an unchecked caller passing past at's @span") fn main() -> u64 {
    return at(18446744073709551599 + argc(), 100, 50) & 1;
}
