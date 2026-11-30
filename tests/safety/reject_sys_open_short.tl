// open's path must lie in a region of PATH_MAX (4096) bytes, as far as
// the kernel may read it looking for its NUL: a 16-byte one is short, so
// the syscall6 stays a raw site, which a @total function cannot hold.
// Expected: tl0c: error 65 line 7 (the open)
var name: [u8; 16];

@total fn op() -> u64 { return syscall6(2, bufaddr(name), 0, 0, 0, 0, 0); }

fn main() -> u64 { return op(); }
