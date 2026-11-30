// wait4(2) with a rusage pointer: the kernel writes 144 bytes there that
// the table does not check, so only a zero rusage is proven.
// Expected: tl0c: error 65 line 8 (the wait4)
const SYS_WAIT4 = 61;
var st: [u8; 8];
var ru: [u8; 8];

@total fn reap() -> u64 { return syscall6(SYS_WAIT4, 0, bufaddr(st), 0, bufaddr(ru), 0, 0); }

fn main() -> u64 { return reap(); }
