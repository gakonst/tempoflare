// expect: trap
// A @trusted caller's walk assumes its own @pre (x < 10), which its
// caller (main, also @trusted) need not meet. The interval it passes on
// (the join tl0c/infer.tl gives add_k's parameter) must not count as
// proven: add_k's sum keeps its carry check, and argc() + 99 traps.
@pre(x < 10) @trusted("test: a contract its unchecked caller need not meet") fn tr(x: u64) -> u64 {
    return add_k(x);
}

fn add_k(y: u64) -> u64 {
    return y + 18446744073709551606;
}

@trusted("test: an unchecked caller passing past tr's @pre") fn main() -> u64 {
    return tr(argc() + 99);
}
