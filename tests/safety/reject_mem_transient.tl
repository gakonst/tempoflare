// tl0c/mem.tl: a mapping counts once, not per call, only when it is
// unmapped in its own block before anything can leave it. scratch returns
// between its mmap and its munmap when k is 3, which leaves the mapping
// mapped: each of main's million calls can keep 4 MiB, far past the
// budget. Expected (check0 and tlc mem0): violation 212 line 11 (the mmap in map)
const PG = 1048576;
@trusted("munmap(2) of the n bytes at p that the caller mapped") fn unmap(p: u64, n: u64) -> u64 {
    return syscall6(11, p, n, 0, 0, 0, 0);
}
@trusted("mmap(2) of n bytes: halts when it fails") fn map(n: u64) -> u64 {
    return mmap(n);
}
fn scratch(k: u64) -> u64 {
    let b = map(4 * PG);
    store64(b, k);
    if k == 3 {
        return 1;
    }
    unmap(b, 4 * PG);
    return 0;
}
@mem_budget(1073741824) fn main() -> u64 {
    let k = 0;
    while k < 1000000 fuel 1000000 {
        scratch(k & 3);
        k = k + 1;
    }
    return 0;
}
@legacy;
