// An arena address is below 2^47 (the arena is one hint-less mmap and
// arena_alloc traps past its end), so a @range(2^47) var can hold one and
// a slot accessor proves base + 32 * i for a bounded index: the state
// table accessors of src-tl/exec (acct_balance, sx_ent, tz_f, ...).
// Runs: exit 0.
@range(140737488355328) var tab: u64;
@total @pre(i < 1024) fn slot(i: u64) -> u64 {
    return tab + 32 * i;
}
fn main() -> u64 {
    tab = arena_alloc(32 * 1024);
    store64(slot(1023), 7);
    return load64(slot(1023)) - 7;
}
@legacy;
