// open(2) reads a path up to its NUL, a length no table entry bounds, so
// its syscall6 stays a raw site, which a @total function cannot hold.
// Expected: tl0c: error 65 line 7 (the open)
const SYS_OPEN = 2;
var path: [u8; 8];

@total fn open_it() -> u64 { return syscall6(SYS_OPEN, bufaddr(path), 0, 0, 0, 0, 0); }

fn main() -> u64 { return open_it(); }
