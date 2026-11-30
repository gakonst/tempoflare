// Typed socket syscalls (tl0c/safety.tl sf_sys_ok): socket and listen pass
// no buffer, accept none (a zero address; nonblocking here), bind and connect (fd, a, n) and
// setsockopt (fd, level, opt, v, n) n bytes at a or v, sendto and recvfrom
// as write and read with no address. These @total functions hold no raw
// site. Runs: exit 0.
var sa: [u8; 16];
var one: [u8; 8];
var buf: [u8; 32];

@total fn sock() -> u64 {
    let fd = syscall6(41, 2, 2049, 0, 0, 0, 0);
    one[0] = 1;
    syscall6(54, fd, 1, 2, bufaddr(one), 4, 0);
    sa[0] = 2;
    if syscall6(49, fd, bufaddr(sa), 16, 0, 0, 0) == 0 {
        syscall6(50, fd, 16, 0, 0, 0, 0);
        syscall6(43, fd, 0, 0, 0, 0, 0);
    }
    syscall6(42, fd, bufaddr(sa), 16, 0, 0, 0);
    syscall6(3, fd, 0, 0, 0, 0, 0);
    return 0;
}

@total @span(p, n) fn send_rest(fd: u64, p: u64, n: u64, k: u64) -> u64 {
    if k >= n {
        return 0;
    }
    syscall6(44, fd, p + k, n - k, 16384, 0, 0);
    return syscall6(45, fd, p, n, 64, 0, 0);
}

fn main() -> u64 {
    sock();
    send_rest(4294967295, bufaddr(buf), 32, 8);
    return 0;
}
