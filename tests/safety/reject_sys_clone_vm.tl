// clone with CLONE_VM shares the caller's memory with the child (and with
// a stack address the kernel writes), which no table entry allows, so its
// syscall6 stays a raw site, which a @total function cannot hold.
// Expected: tl0c: error 65 line 7 (the clone)
const CLONE_VM = 256;

@total fn share() -> u64 { return syscall6(56, CLONE_VM | 17, 0, 0, 0, 0, 0); }

fn main() -> u64 { return share(); }
