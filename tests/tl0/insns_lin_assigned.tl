// expect: error error 137
// A parameter the body assigns is no size: the loop's trip bound is its
// value after n = n * 2, not on entry, so the loop keeps no bound (137).
@trusted("scans 2n words: the caller keeps 2n in its table")
fn scan(n: u64) -> u64 {
    n = n * 2;
    let i = 0;
    while i < n fuel 1048576 {
        i = i + 1;
    }
    return i;
}

@insns(1000)
fn walk() -> u64 {
    return scan(3);
}

fn main() -> u64 {
    return walk();
}
