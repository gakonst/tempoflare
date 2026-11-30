// expect: error error 136
// More instructions than @insns allows on the longest path: 136, after a
// line naming the bound, the budget and the largest contributors.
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
