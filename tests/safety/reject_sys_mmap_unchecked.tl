// A read-only file mmap's result is a span only where it is known below
// 2^47: read before the error check, it may be -errno, so the load stays
// a raw site, which a @total function cannot hold.
// Expected: tl0c: error 65 line 7 (the load)
@total fn peek(fd: u64, n: u64) -> u64 {
    let h = syscall6(9, 0, n, 1, 2, fd, 0);
    return load8(h);
}

fn main() -> u64 { return peek(4294967295, 8); }
