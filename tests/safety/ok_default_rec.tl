// The fix of reject_default_rec.tl (#133): the walk carries its remaining
// depth (@rec(256), dropping by one per call), as the fixed parser caps a
// tree's depth at MAX_EDEPTH, so the depth guard is proven and the file
// compiles with checks on by default. Runs: exit 1.
var kid: [u64; 256];

@rec(256) fn walk(d: u64, e: u64) -> u64 {
    if d == 0 || e == 0 || e >= 256 {
        return 0;
    }
    let r = walk(d - 1, kid[e]);
    if r < 1000 {
        return r + 1;
    }
    return r;
}

fn main() -> u64 {
    return walk(256, 1);
}
