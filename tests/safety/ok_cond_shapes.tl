// Condition shapes the checker proves, each a rule that a mutation once
// weakened without the suite noticing: a parenthesized comparison, a
// parenthesized conjunct before &&, !(x >= 8), a number on the left (3 < x)
// and @range(7) globals (a scalar and an array's elements) indexing an
// 8-element array. Runs: exit 0.
@range(7) var g: u64;
@range(7) var ga: [u64; 2];
var a: [u64; 8];

fn f(x: u64, y: u64) -> u64 {
    if (x < 8) {
        a[x] = 1;
    }
    if (y > 0) && x < 8 {
        a[x] = 2;
    }
    if !(x >= 8) {
        a[x] = 3;
    }
    if 3 < x {
        return (x - 4) ^ a[g];
    }
    return a[g] ^ a[ga[x & 1]];
}

fn main() -> u64 {
    g = 7;
    return f(1, 2) & 0;
}
