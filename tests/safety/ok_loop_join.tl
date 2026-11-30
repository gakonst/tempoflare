// The loop join: a local a while body assigns keeps, at the loop head, the
// join of its interval on entry and at the end of the body, widened to
// the type's bounds where it still moves, when the body reaches its end
// inside that join (loops with break or continue keep only the havoc).
// Every function checks.
const N = 16;
var fk: [u64; N];
var fp: [u64; N];
// A free slot, else the least recently polled one: old stays below N.
@total fn alloc() -> u64 {
    let i = 0;
    let old = 0;
    while i < N fuel N {
        if fk[i] == 0 {
            return i;
        }
        if fp[i] < fp[old] {
            old = i;
        }
        i = i + 1;
    }
    fk[old] = 1;
    return old;
}
// Two cursors: j trails i by one or is clamped, so fk[j] is in bounds.
@total fn walk(a: u64) -> u64 {
    let i = 0;
    let j = 0;
    let s = 0;
    while i < N fuel N {
        s = s ^ fk[j];
        j = i;
        i = i + 1;
    }
    return s ^ a;
}
fn main() -> u64 {
    fp[3] = 1;
    let r = alloc();
    return walk(r) & 255;
}
