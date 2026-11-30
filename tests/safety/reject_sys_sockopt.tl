// setsockopt(2) of 17 bytes from a 16-byte value: the kernel would read
// past it, so the typed syscall is not proven.
// Expected: tl0c: error 65 line 7 (the setsockopt)
var tv: [u8; 16];

@total fn opt(fd: u64) -> u64 {
    return syscall6(54, fd, 1, 20, bufaddr(tv), 17, 0); }

fn main() -> u64 { return opt(3); }
