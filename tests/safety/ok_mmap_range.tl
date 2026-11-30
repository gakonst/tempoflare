// mmap is hint-less and its runtime stub traps on an error return, so a
// mapping's address is below 2^47 like an arena address: a @range(2^47)
// var can hold one and a slot accessor proves base + 32 * i for a bounded
// index. Runs: exit 0.
@range(140737488355328) var tab: u64;
@total @pre(i < 1024) fn slot(i: u64) -> u64 {
    return tab + 32 * i;
}
fn main() -> u64 {
    tab = mmap(32 * 1024);
    store64(slot(1023), 7);
    return load64(slot(1023)) - 7;
}
@legacy;
