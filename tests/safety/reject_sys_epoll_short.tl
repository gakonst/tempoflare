// epoll_wait writes 12 bytes per event: 2 events need 24 bytes, and ev
// has 16, so the syscall6 stays a raw site in this @total function.
// Expected: tl0c: error 65 line 6 (the epoll_wait)
var ev: [u8; 16];

@total fn wait2(ep: u64) -> u64 { return syscall6(232, ep, bufaddr(ev), 2, 0, 0, 0); }

fn main() -> u64 { return wait2(4294967295); }
