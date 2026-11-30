// x + c <= n bounds a loop only when its body steps x once per iteration,
// ahead of any continue: scan steps i twice (by 8, and by 1 on a match, as
// a word-then-byte compare loop may), so the loop has only its fuel, which
// is a safety stop, not a cost, and walk has no bound: 137.
@trusted("scans n bytes at p: the caller keeps them mapped")
fn scan(p: u64, n: u64) -> u64 {
    let i = 0;
    let s = 0;
    while i + 8 <= n fuel 1048576 {
        s = wadd(s, load8(p + i));
        i = i + 8;
        if s > 100 {
            i = i + 1;
        }
    }
    return s;
}

@insns(100000)
fn walk(p: u64) -> u64 {
    return scan(p, 64);
}

fn main() -> u64 {
    return walk(argc());
}
