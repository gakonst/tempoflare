// Runs: exit 0
// Uniqueness: a unique span argument overlaps no other span argument of
// the call: distinct global arrays, a fresh allocation, disjoint offsets
// of one allocation, the caller's own unique parameter.
// d gets a + its own value: with a unique, the generated code keeps a's
// words in registers across the stores to d.
@span(d, 32, a, 32) @mode(a: unique) fn addto(d: u64, a: u64) -> u64 {
    store64(d, load64(d) + load64(a));
    store64(d + 8, load64(d + 8) + load64(a) + load64(a + 8));
    store64(d + 16, load64(d + 16) + load64(a + 8) + load64(a + 16));
    store64(d + 24, load64(d + 24) + load64(a + 16) + load64(a + 24));
    return 0;
}

var x: [u64; 4];
var y: [u64; 4];

@span(p, 64, q, 32) @mode(p: unique) fn halves(p: u64, q: u64) -> u64 {
    addto(q, p);
    return 0;
}

// d's first n bytes (whole words) get a's.
@span(d, n, a, m) @mode(a: unique) fn addn(d: u64, n: u64, a: u64, m: u64) -> u64 {
    let i = 0;
    while i + 8 <= n && i + 8 <= m fuel 4096 {
        store64(d + i, load64(d + i) + load64(a + i));
        i = i + 8;
    }
    return 0;
}

// split_at: [p, p + k) and [p + k, p + k + m) are disjoint.
@span(p, n) fn split(p: u64, n: u64, k: u64) -> u64 {
    if k > n {
        return 0;
    }
    let m = n - k;
    addn(p, k, p + k, m);
    return 0;
}

fn main() -> u64 {
    x[0] = 1;
    y[0] = 2;
    y[1] = 3;
    addto(x, y);
    let b = arena_alloc(64);
    store64(b + 32, 5);
    addto(b, b + 32);
    addto(b + 32, x);
    addto(x, b);
    let c = arena_alloc(32);
    halves(b, c);
    split(b, 64, 32);
    if x[0] != 8 || x[1] != 15 || x[2] != 8 || load64(b) != 13 || load64(b + 24) != 3 {
        return 1;
    }
    return 0;
}
@legacy;
