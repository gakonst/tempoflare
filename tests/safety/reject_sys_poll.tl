// poll(2) of two pollfds (16 bytes) over an 8-byte buffer: the kernel
// would touch past it, so the typed syscall is not proven.
// Expected: tl0c: error 65 line 7 (the poll)
const SYS_POLL = 7;
var fds: [u8; 8];

@total fn wait_fd() -> u64 { return syscall6(SYS_POLL, bufaddr(fds), 2, 0, 0, 0, 0); }

fn main() -> u64 { return wait_fd(); }
