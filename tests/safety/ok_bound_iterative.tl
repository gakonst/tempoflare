// The fix of reject_bound_recursive.tl: one loop of at most 2 * MAX_REORG
// parent steps (a reorg deeper than MAX_REORG is refused with NONE), so
// @bound holds.
// Runs: exit 1 (the common ancestor of 3 and 5 is block 1).
const N = 64;
const MAX_REORG = 32;
const STEPS = 2 * MAX_REORG;
const NONE = 18446744073709551615;
var parent: [u64; N];
var height: [u64; N];

@run @bound(2000) fn ancestor(a: u64, b: u64) -> u64 {
    let i = 0;
    while i < STEPS fuel STEPS {
        if a == b {
            return a;
        }
        if height[a] > height[b] {
            a = parent[a];
        } else {
            b = parent[b];
        }
        i = i + 1;
    }
    return NONE;
}

fn main() -> u64 {
    // 0 <- 1 <- 2 <- 3 and 1 <- 4 <- 5
    parent[1] = 0; parent[2] = 1; parent[3] = 2; parent[4] = 1; parent[5] = 4;
    height[1] = 1; height[2] = 2; height[3] = 3; height[4] = 2; height[5] = 3;
    return ancestor(3, 5);
}
@legacy;
