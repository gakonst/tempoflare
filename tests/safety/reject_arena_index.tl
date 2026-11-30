// A slot accessor without a bound on its index: tab + 32 * i can wrap
// past 2^64 (and leave the table), so @total rejects it.
// Expected: tl0c: error 65 line 6
@range(140737488355328) var tab: u64;
@total fn slot(i: u64) -> u64 {
    return tab + 32 * i;
}
fn main() -> u64 {
    tab = arena_alloc(32 * 1024);
    return slot(1) - tab - 32;
}
@legacy;
