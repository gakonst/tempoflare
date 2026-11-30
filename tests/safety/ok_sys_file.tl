// Typed file, event and process syscalls (tl0c/safety.tl sf_sys_ok):
// lseek, fsync, ftruncate, epoll_create1, eventfd2 and getppid pass no
// buffer, fcntl none for its flag commands; pread and pwrite (fd, b, n,
// off) as read and write; fstat 144 bytes at st; socketpair 8 at sv;
// sched_getaffinity n at m; epoll_ctl 12 at ev (or a zero ev);
// epoll_wait 12 per event; clone with CLONE_FILES and its exit signal
// only, a constant. These @total functions hold no raw site. Runs: exit 0.
const CLONE_FILES_SIGCHLD = 1041;   // CLONE_FILES | SIGCHLD
var st: [u8; 144];
var sv: [u8; 8];
var m: [u8; 128];
var ev: [u8; 24];
var buf: [u8; 32];
var ws: [u8; 8];

@total fn files(fd: u64) -> u64 {
    syscall6(5, fd, bufaddr(st), 0, 0, 0, 0);
    syscall6(17, fd, bufaddr(buf), 32, 0, 0, 0);
    syscall6(18, fd, bufaddr(buf), 16, 8, 0, 0);
    syscall6(8, fd, 0, 2, 0, 0, 0);
    syscall6(74, fd, 0, 0, 0, 0, 0);
    syscall6(77, fd, 0, 0, 0, 0, 0);
    syscall6(72, fd, 4, 2048, 0, 0, 0);
    return 0;
}

@total @span(p, n) fn pread_rest(fd: u64, p: u64, n: u64, k: u64) -> u64 {
    if k >= n {
        return 0;
    }
    return syscall6(17, fd, p + k, n - k, 0, 0, 0);
}

@total fn events() -> u64 {
    let ep = syscall6(291, 0, 0, 0, 0, 0, 0);
    let ef = syscall6(290, 0, 2048, 0, 0, 0, 0);
    syscall6(233, ep, 1, ef, bufaddr(ev), 0, 0);
    syscall6(233, ep, 2, ef, 0, 0, 0);
    syscall6(232, ep, bufaddr(ev), 2, 0, 0, 0);
    syscall6(53, 1, 1, 0, bufaddr(sv), 0, 0);
    syscall6(204, 0, 128, bufaddr(m), 0, 0, 0);
    syscall6(3, ef, 0, 0, 0, 0, 0);
    syscall6(3, ep, 0, 0, 0, 0, 0);
    return syscall6(110, 0, 0, 0, 0, 0, 0);
}

@halts("stops the process") fn spawn() -> u64 {
    let pid = syscall6(56, CLONE_FILES_SIGCHLD, 0, 0, 0, 0, 0);
    if pid == 0 {
        exit(0);
    }
    return syscall6(61, pid, bufaddr(ws), 0, 0, 0, 0);
}

fn main() -> u64 {
    files(4294967295);
    pread_rest(4294967295, bufaddr(buf), 32, 8);
    events();
    spawn();
    return 0;
}
