// expect: error error 137
// A @rec depth bounds the activations, not what each one runs: B, one
// activation's own instructions, is one number for every depth. walk
// passes its n along to scan, whose bound is linear in n (n trips), and
// nothing bounds n, so walk has no bound: 137, "unbounded size n of scan
// line 22" (a fuel-only loop in a member is "unbounded loop line L" the
// same way).
@trusted("scans n words: the caller keeps n in its table")
fn scan(n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1048576 {
        i = i + 1;
    }
    return i;
}

@insns(100000)
@rec(8) fn walk(d: u64, n: u64) -> u64 {
    if d == 0 {
        return 0;
    }
    return wadd(walk(d - 1, n), scan(n));
}

fn main() -> u64 {
    return walk(8, argc()) & 0;
}
