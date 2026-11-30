// tl0c: error 193 line 14.
// Two parameters of the caller: nothing says they are disjoint: 193.
// d gets a + its own value: with a unique, the generated code keeps a's
// words in registers across the stores to d.
@span(d, 32, a, 32) @mode(a: unique) fn addto(d: u64, a: u64) -> u64 {
    store64(d, load64(d) + load64(a));
    store64(d + 8, load64(d + 8) + load64(a) + load64(a + 8));
    store64(d + 16, load64(d + 16) + load64(a + 8) + load64(a + 16));
    store64(d + 24, load64(d + 24) + load64(a + 16) + load64(a + 24));
    return 0;
}

fn both(p: u64, q: u64) -> u64 {
    addto(p, q);
    return 0;
}

fn main() -> u64 {
    return 0;
}
@legacy;
