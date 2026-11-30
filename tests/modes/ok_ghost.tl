// Runs: exit 0
// Ghosts: cap is a ghost parameter (erased: no register, no slot, no
// argument), m a ghost let (erased: no code). They feed the @pre and other
// ghosts only. tests/modes/ghost_plain.tl is this program without them, and
// both compile to the same bytes (scripts/test.sh compares them).
// d's first n bytes get v; cap bounds n for the proofs only. The plain
// n <= 64 is ghost_plain.tl's @pre: tl0c compiles from what the checker
// proves (a loop's fuel counter, folded guards), so both programs need the
// same constant facts to compile to the same bytes.
@ghost(cap) @pre(n <= cap && n <= 64) fn fill(d: u64, n: u64, v: u64, cap: u64) -> u64 {
    let i = 0;
    while i < n fuel 4096 {
        store8(d + i, v);
        i = i + 1;
    }
    return n;
}

fn main() -> u64 {
    let b = arena_alloc(64);
    let n = 16;
    let m = ghost(n + 48);
    fill(b, n, 7, m);
    fill(b + 16, 8, 1, 64);
    if load8(b + 15) != 7 || load8(b + 16) != 1 {
        return 1;
    }
    return 0;
}
@legacy;
