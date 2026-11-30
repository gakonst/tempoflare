// Typed syscalls (tl0c/safety.tl sf_sys_ok): a syscall6 whose number is a
// literal or const the table knows is proven when every buffer it hands
// the kernel lies in a region as long as the kernel may touch. close,
// dup2, fork and exit pass none; write(fd, b, n) needs n bytes at b, also
// as the rest of a span (p + k with n - k); pipe2 eight bytes; exit halts
// as asked. These @total functions hold no raw site. Runs: exit 42.
const SYS_WRITE = 1;
const SPAN_MAX = 140737488355328;
var buf: [u8; 16];
var fds: [u8; 8];

@total fn put_all() -> u64 {
    return syscall6(SYS_WRITE, 1, bufaddr(buf), 0, 0, 0, 0);
}

@total @span(p, n) fn put_rest(p: u64, n: u64, k: u64) -> u64 {
    if k >= n {
        return 0;
    }
    return syscall6(SYS_WRITE, 1, p + k, n - k, 0, 0, 0);
}

@total fn closes() -> u64 {
    if syscall6(293, bufaddr(fds), 0, 0, 0, 0, 0) != 0 {
        return 1;
    }
    syscall6(3, load64(bufaddr(fds)) & 4294967295, 0, 0, 0, 0, 0);
    syscall6(3, load64(bufaddr(fds)) >> 32, 0, 0, 0, 0, 0);
    return 0;
}

@halts("stops the process") fn done(code: u64) -> ! {
    exit(code);
    return 0;
}

fn main() -> ! {
    put_all();
    put_rest(bufaddr(buf), 16, 16);
    closes();
    done(42);
    return 0;
}
