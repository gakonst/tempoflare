// The fix for reject_insns_unbounded.tl: scan's calls are priced by an
// assumed @cost (counted by the scorecard's cost_assumed ratchet), so
// walk's bound is its own code plus 64.
// Runs: exit 1.
@cost(64, "the caller passes at most 16 words (its table's width)")
@trusted("scans n words: the caller keeps n in its table")
fn scan(n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1048576 {
        i = i + 1;
    }
    return i;
}

@insns(200)
fn walk(n: u64) -> u64 {
    return scan(n);
}

fn main() -> u64 {
    return walk(argc());
}
