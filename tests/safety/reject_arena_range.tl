// The same table pointer, but one store puts a loaded word (any u64) in
// it: a later tab + 32 * i could wrap past 2^64 and address anything.
// Expected: tl0c: error 71 line 13
@range(140737488355328) var tab: u64;
@total @pre(i < 1024) fn slot(i: u64) -> u64 {
    return tab + 32 * i;
}
fn main() -> u64 {
    tab = arena_alloc(32 * 1024);
    store64(slot(0), 18446744073709551615);
    let t = load64(slot(0));
    if t != 0 {
        tab = t;
    }
    return 0;
}
@legacy;
