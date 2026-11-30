// expect: error error 137
// A caller's size passed at a lower position of the callee than its own
// (count's n is first, pair's second) keeps its coefficient: pair's bound
// is linear in n, which nothing bounds, so its constant budget is 137 (the
// walk once cleared that coefficient at the callee's second position and
// took pair's constant as its bound). count comes after pair, so the call
// is not inlined.
@insns(60)
@trusted("count over its second argument")
fn pair(a: u64, n: u64) -> u64 {
    return wadd(a, count(n));
}

@insns(40 + 12 * n)
@trusted("counts to n: traps past its fuel")
fn count(n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel 1048576 {
        s = wadd(s, 1);
        i = i + 1;
    }
    return s;
}

fn main() -> u64 {
    return pair(1, 3) & 1;
}
