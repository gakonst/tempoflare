// nanosleep(2) with a remainder buffer of 8 bytes: the kernel may write a
// 16-byte timespec there, so the typed syscall is not proven.
// Expected: tl0c: error 65 line 7 (the nanosleep)
var req: [u8; 16];
var rem: [u8; 8];

@total fn nap() -> u64 { return syscall6(35, bufaddr(req), bufaddr(rem), 0, 0, 0, 0); }

fn main() -> u64 { return nap(); }
