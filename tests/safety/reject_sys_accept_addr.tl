// accept(2) with an address buffer: the kernel writes the peer's address
// there, which the table does not size, so the typed syscall is not proven.
// Expected: tl0c: error 65 line 7 (the accept)
var sa: [u8; 16];

@total fn acc(fd: u64) -> u64 {
    return syscall6(43, fd, bufaddr(sa), 0, 0, 0, 0); }

fn main() -> u64 { return acc(3); }
