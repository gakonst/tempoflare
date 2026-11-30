// MADV_DONTNEED (4) zeroes the pages: a read after it differs from one
// before, so it is a syscall like any other: 200.
// Expected: tl0c: error 200 line 6
@deterministic;
fn drop_pages(p: u64, n: u64) -> u64 {
    return syscall6(28, p, n, 4, 0, 0, 0);
}
fn main() -> u64 { return drop_pages(arena_alloc(4096), 4096) & 0; }
@legacy;
