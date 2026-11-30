// madvise with a hint that keeps memory's contents (here MADV_HUGEPAGE and
// MADV_POPULATE_WRITE) changes only speed: no violation.
@deterministic;
fn warm(p: u64, n: u64) -> u64 {
    syscall6(28, p, n, 14, 0, 0, 0);
    syscall6(28, p, n, 23, 0, 0, 0);
    return 0;
}
fn main() -> u64 { return warm(arena_alloc(4096), 4096); }
@legacy;
