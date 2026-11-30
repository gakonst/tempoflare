// A syscall number that is not one known value: close (3) or read (0),
// so the table cannot type its arguments and the site stays raw.
// Expected: tl0c: error 65 line 7 (the syscall6)
var buf: [u8; 16];

@total fn sys(k: u64) -> u64 {
    return syscall6(k & 3, 0, bufaddr(buf), 64, 0, 0, 0);
}

fn main() -> u64 { return sys(3); }
