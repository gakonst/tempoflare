// expect: trap
// tr stores its parameter (x < 10 by its assumed @pre) to a global; the
// range tl0c infers for the global must not take it, so bump's sum of
// the global keeps its carry check and traps.
var g: u64;

@pre(x < 10) @trusted("test: a contract its unchecked caller need not meet") fn tr(x: u64) -> u64 {
    g = x;
    return 0;
}

fn bump() -> u64 {
    return g + 18446744073709551606;
}

@trusted("test: an unchecked caller passing past tr's @pre") fn main() -> u64 {
    tr(argc() + 99);
    return bump();
}
