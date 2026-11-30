// expect: error error 137
// A binary recursion 70 deep: B (1 + 2 + ... + 2^70) is past 2^62, so
// it has no bound: 137, "unbounded recursion through tree fan-out 2 over
// depth 70" (tl0c/cost.tl IC_WFAN).
@insns(1000000)
@rec(70) fn tree(d: u64) -> u64 {
    if d == 0 {
        return 1;
    }
    return wadd(tree(d - 1), tree(d - 1));
}

fn main() -> u64 {
    return tree(3) & 0;
}
