// clock_gettime(2) into an 8-byte buffer: the kernel writes a 16-byte
// timespec, so the typed syscall is not proven.
// Expected: tl0c: error 65 line 6 (the clock_gettime)
var ts: [u8; 8];

@total fn now() -> u64 { return syscall6(228, 1, bufaddr(ts), 0, 0, 0, 0); }

fn main() -> u64 { return now(); }
