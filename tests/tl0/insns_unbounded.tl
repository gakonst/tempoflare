// expect: error error 137
// A loop whose only bound is its fuel has no instruction bound: fuel is a
// safety stop, not a cost. A budget over it is 137 (prove the trip count,
// or price the callee with @cost).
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
