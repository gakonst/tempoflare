// @insns(30) on a loop of 16 iterations of an inlined multiply-add: the
// bound (its body times 16) is far above it, so build0 stops with 136 after
// a line on stderr naming the bound, the budget and the largest
// contributors (the loop), and check0 reports the same.
@total fn mix(x: u64) -> u64 {
    if x > 100000 {
        return 0;
    }
    return x * 3 + 1;
}

@insns(30)
fn many(x: u64) -> u64 {
    let i = 0;
    let s = x;
    while i < 16 fuel 16 {
        s = wadd(s, mix(i));
        i = i + 1;
    }
    return s;
}

fn main() -> u64 {
    return many(1);
}
