// write(2) of 17 bytes from a 16-byte buffer: the kernel would read past
// it, so the typed syscall is not proven.
// Expected: tl0c: error 65 line 7 (the write)
const SYS_WRITE = 1;
var buf: [u8; 16];

@total fn put() -> u64 { return syscall6(SYS_WRITE, 1, bufaddr(buf), 17, 0, 0, 0); }

fn main() -> u64 { return put(); }
