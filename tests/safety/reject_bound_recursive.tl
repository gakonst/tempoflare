// Past bug class: recursion under a step budget. Finding the common
// ancestor of two forks walked parent links recursively, so a long fork made
// fork choice take unbounded time (and stack).
// Expected: tl0c: error 63 line 10 (a @bound fn that is recursive)
const N = 64;
var parent: [u64; N];
var height: [u64; N];

// The common ancestor of blocks a and b.
@bound(10000) fn ancestor(a: u64, b: u64) -> u64 { // <- error
    if a == b {
        return a;
    }
    if height[a] > height[b] {
        return ancestor(parent[a], b);
    }
    return ancestor(a, parent[b]);
}

fn main() -> u64 {
    // 0 <- 1 <- 2 <- 3 and 1 <- 4 <- 5
    parent[1] = 0; parent[2] = 1; parent[3] = 2; parent[4] = 1; parent[5] = 4;
    height[1] = 1; height[2] = 2; height[3] = 3; height[4] = 2; height[5] = 3;
    return ancestor(3, 5);
}
@legacy;
