// expect: exit 42
// @insns and @cost take a linear form in the function's parameters
// (tl0c/cost.tl): a loop bounded by a parameter counts its body times it,
// each call substitutes its argument, and a stated form is checked
// coefficient by coefficient (terms in any order, a bare p meaning 1 * p).
var buf: [u64; 64];

@pre(n <= 64)
@insns(40 + 12 * n)
fn copy(n: u64) -> u64 {
    let i = 0;
    let s = 0;
    while i < n fuel 64 {
        s = wadd(s, buf[i]);
        i = i + 1;
    }
    return s;
}

@cost(n + 4, "aara: one store per word")
fn fill(n: u64) -> u64 {
    return n;
}

@pre(n <= 64 && m <= 64)
@insns(m * 15 + 30 * n + 100)
fn total(n: u64, m: u64) -> u64 {
    return wadd(wadd(copy(n), copy(m)), wadd(copy(n), fill(n)));
}

@insns(1200)
fn two() -> u64 {
    return wadd(copy(20), copy(3));
}

fn main() -> u64 {
    buf[0] = 30;
    buf[1] = 12;
    if total(2, 1) != 116 {
        return 1;
    }
    if two() != 84 {
        return 2;
    }
    return 42;
}
