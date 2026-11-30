// @pre(x <= z) between two parameters holds at a call only when the
// caller knows the relation; a rule mutation took any two locals as related.
// Expected: tl0c: error 72 line 9
@pre(x <= z) fn h(x: u64, z: u64) -> u64 {
    return z - x;
}

fn f(a: u64, b: u64) -> u64 {
    return h(a, b); // <- error
}

@trusted("an unchecked caller") fn main() -> u64 {
    return f(5, 3);
}
