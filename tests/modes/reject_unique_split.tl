// tl0c: error 193 line 23.
// A split whose left part's length is not the right part's offset: 193.
// d gets a + its own value: with a unique, the generated code keeps a's
// words in registers across the stores to d.
@span(d, 32, a, 32) @mode(a: unique) fn addto(d: u64, a: u64) -> u64 {
    store64(d, load64(d) + load64(a));
    store64(d + 8, load64(d + 8) + load64(a) + load64(a + 8));
    store64(d + 16, load64(d + 16) + load64(a + 8) + load64(a + 16));
    store64(d + 24, load64(d + 24) + load64(a + 16) + load64(a + 24));
    return 0;
}

@span(d, n, a, m) @mode(a: unique) fn addn(d: u64, n: u64, a: u64, m: u64) -> u64 {
    return 0;
}

// The left part is k bytes, the right one starts at j: 193.
@span(p, n) fn split(p: u64, n: u64, k: u64, j: u64) -> u64 {
    if k > n || j > n {
        return 0;
    }
    let m = n - j;
    addn(p, k, p + j, m);
    return 0;
}

fn main() -> u64 {
    return 0;
}
@legacy;
