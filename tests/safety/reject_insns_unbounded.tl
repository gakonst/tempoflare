// A budget over a loop whose only bound is its fuel: scan's trip count is
// whatever its caller passes, and fuel is a safety stop, not a cost, so
// walk has no instruction bound: 137 (prove the count, or give scan a
// @cost; ok_insns_cost.tl).
@trusted("scans n words: the caller keeps n in its table")
fn scan(n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1048576 {
        i = i + 1;
    }
    return i;
}

@insns(100000)
fn walk(n: u64) -> u64 {
    return scan(n);
}

fn main() -> u64 {
    return walk(argc());
}
