// The fix of reject_total_recursive.tl: at most MAX_DEPTH child steps in
// one loop; a deeper path or a cycle is NONE, so leaf is total and bounded.
// Runs: exit 3 (the leaf below 1 is 3; the cycle 5 -> 6 -> 5 is refused).
const N = 64;
const MAX_DEPTH = 32;
const NONE = 18446744073709551615;
var child: [u64; N];

@consensus @bound(500) fn leaf(node: u64) -> u64 {
    let d = 0;
    while d < MAX_DEPTH fuel MAX_DEPTH {
        if node >= N {
            return NONE;
        }
        let c = child[node];
        if c == 0 {
            return node;
        }
        node = c;
        d = d + 1;
    }
    return NONE;
}

fn main() -> u64 {
    child[1] = 2;
    child[2] = 3;
    child[5] = 6;
    child[6] = 5;
    if leaf(5) != NONE {
        return 99;
    }
    return leaf(1);
}
@legacy;
