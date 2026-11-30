// write(2) of p + i with n - j: n - j bytes from p + i run past p's span
// when i > j, so the typed syscall is not proven.
// Expected: tl0c: error 65 line 7 (the write)
const SYS_WRITE = 1;

@total @span(p, n) fn put(p: u64, n: u64, i: u64, j: u64) -> u64 {
    return syscall6(SYS_WRITE, 1, p + i, n - j, 0, 0, 0);
}

fn main() -> u64 { return 0; }
