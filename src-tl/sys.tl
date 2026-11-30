// OS layer for src-tl programs (build after rt.tl): files, processes and
// pipes over stage0's syscall6 and bufaddr intrinsics. Paths are
// NUL-terminated byte strings at an address (the arena, or bufaddr of a
// global). Every call that fails returns or exits as its comment says;
// raw results are Linux's (a negative errno as a wrapped u64).

const SYS_READ = 0;
const SYS_WRITE = 1;
const SYS_OPEN = 2;
const SYS_CLOSE = 3;
const SYS_DUP2 = 33;
const SYS_FORK = 57;
const SYS_EXECVE = 59;
const SYS_EXIT = 60;
const SYS_WAIT4 = 61;
const SYS_PIPE2 = 293;
const O_WRONLY_CREAT_TRUNC = 577;

var sys_arg: [u8; 4096];
var sys_rfd: u64;
// Static scratch for the process calls below (no arena allocation): pipe2's
// two fd pairs, sys_collect's drain buffer, wait4's status and an empty
// envp (never written, so always a NULL terminator).
var sys_fdb: [u8; 16];
var sys_junk: [u8; 4096];
var sys_stb: [u8; 8];
var sys_envp: [u8; 8];

// The determinism world (tl0c/det.tl): files, processes and arguments are
// the OS's.
world os {
    disk: sys_open, sys_close, sys_read_file, sys_write_part, sys_write_all, sys_write_file, sys_load_src;
    spawn: sys_fork_capture, sys_collect, sys_spawn_pipes, sys_wait, sys_execve, sys_run_capture;
    env: sys_argv_raw, sys_argv;
}

@total fn sys_close(fd: u64) -> u64 {
    return syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
}

// open(2), retried while it fails with EINTR (a concurrent signal); the raw
// result otherwise.
@trusted("syscall: open(2), retried on EINTR") fn sys_open(path: u64, flags: u64, mode: u64) -> u64 {
    let it = 0;
    while it < 1048576 fuel 1048576 {
        it = it + 1;
        let fd = syscall6(SYS_OPEN, path, flags, mode, 0, 0, 0);
        if fd != wsub(0, 4) {
            return fd;
        }
    }
    return wsub(0, 4);
}

// Argument i as a NUL-terminated string in the arena; its length in sys_n.
var sys_n: u64;
@trusted("copies argument i into sys_arg[0..4095] (4096 bytes): its length")
fn sys_argv_raw(i: u64) -> u64 {
    return argv(i, sys_arg, 0, 4095);
}
@span(return, 4097) fn sys_argv(i: u64) -> u64 {
    let n = sys_argv_raw(i);
    let p = rt_alloc(4097);
    let k = 0;
    if n > 4096 {
        rt_fatal(1);
    }
    while k < n fuel 4096 {
        store8(p + k, sys_arg[k]);
        k = k + 1;
    }
    sys_n = n;
    return p;
}

// Read the whole file at path into memory at dst (at most cap bytes);
// returns its length, U64_ALL when it can't be opened or read, and exits 3
// when it holds cap bytes or more. Short reads, EINTR and EAGAIN are
// retried, so a busy machine or a shared non-blocking descriptor never
// turns into a spurious read failure.
@span(dst, cap) fn sys_read_file(path: u64, dst: u64, cap: u64) -> u64 {
    let fd = sys_open(path, 0, 0);
    if slt(fd, 0) == 1 {
        return U64_ALL;
    }
    if cap > 1099511627776 || dst > 140737488355328 {
        rt_fatal(3);
    }
    let n = 0;
    let it = 0;
    while it < 1073741824 fuel 1073741824 {
        it = it + 1;
        if n > cap {
            rt_fatal(3);
        }
        let r = syscall6(SYS_READ, fd, dst + n, cap - n, 0, 0, 0);
        if r == 0 {
            break;
        }
        if slt(r, 0) == 1 {
            if rt_retry(r, fd, 1) == 0 {
                sys_close(fd);
                return U64_ALL;
            }
            continue;
        }
        if r > cap - n {
            rt_fatal(3);
        }
        n = n + r;
        if n == cap {
            rt_fatal(3);
        }
    }
    if it >= 1073741824 {
        rt_fatal(3);
    }
    sys_close(fd);
    return n;
}

const U64_ALL = 18446744073709551615;

// Load the file at path into rt.tl's src buffer; 1 when it can't be read.
fn sys_load_src(path: u64) -> u64 {
    let n = sys_read_file(path, bufaddr(src), MAX_SRC);
    if n == U64_ALL {
        return 1;
    }
    if n > MAX_SRC {
        rt_fatal(3);
    }
    len = n;
    return 0;
}

// Write n bytes at addr to the file at path (created or truncated, 0644);
// 1 on failure.
// write(2) of addr[k..n) to fd (k < n): the raw result.
@total @span(addr, n) fn sys_write_part(fd: u64, addr: u64, k: u64, n: u64) -> u64 {
    if n > 1099511627776 {
        return wsub(0, 22);
    }
    if k >= n {
        return wsub(0, 22);
    }
    if addr > 140737488355328 {
        return wsub(0, 22);
    }
    return syscall6(SYS_WRITE, fd, addr + k, n - k, 0, 0, 0);
}

// Write n bytes at addr to the file path (created or truncated); 1 on failure.
// Halts (70) on more than 2^40 bytes, if write(2) reports more bytes than
// asked, or after 2^30 rounds without finishing (the old fuel trap).
@halts("unreviewed") @span(addr, n) fn sys_write_file(path: u64, addr: u64, n: u64) -> u64 {
    if n > 1099511627776 {
        rt_fatal(70);
        return 1;
    }
    let fd = sys_open(path, O_WRONLY_CREAT_TRUNC, 420);
    if slt(fd, 0) == 1 {
        return 1;
    }
    let k = 0;
    let it = 0;
    while k < n && it < 1073741824 fuel 1073741824 {
        let r = sys_write_part(fd, addr, k, n);
        if slt(r, 0) == 1 || r == 0 {
            if rt_retry(r, fd, 4) == 0 {
                sys_close(fd);
                return 1;
            }
        } else {
            let room = n - k;
            if r > room {
                rt_fatal(70);
            } else {
                k = k + r;
            }
        }
        it = it + 1;
    }
    if k < n {
        rt_fatal(70);
    }
    sys_close(fd);
    return 0;
}

// fork with the child's stdout on a pipe: flushes rt.tl's out buffer first,
// returns 0 in the child (stdout now the pipe) and the child's pid in the
// parent, which reads the pipe with sys_collect.
fn sys_fork_capture() -> u64 {
    flush();
    let fds = bufaddr(sys_fdb);
    if syscall6(SYS_PIPE2, fds, 0, 0, 0, 0, 0) != 0 {
        rt_fatal(4);
    }
    let rfd = load64(fds) & 4294967295;
    let wfd = load64(fds) >> 32;
    let pid = syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0);
    if slt(pid, 0) == 1 {
        rt_fatal(4);
    }
    if pid == 0 {
        syscall6(SYS_DUP2, wfd, 1, 0, 0, 0, 0);
        sys_close(wfd);
        sys_close(rfd);
        return 0;
    }
    sys_close(wfd);
    sys_rfd = rfd;
    return pid;
}

// Read the captured child's whole output into dst (at most cap bytes, the
// rest is drained and dropped); returns the bytes kept.
@span(dst, cap) fn sys_collect(dst: u64, cap: u64) -> u64 {
    let n = 0;
    let junk = bufaddr(sys_junk);
    if cap > 1099511627776 || dst > 140737488355328 {
        rt_fatal(3);
    }
    let it = 0;
    while it < 1073741824 fuel 1073741824 {
        it = it + 1;
        let r = 0;
        if n < cap {
            r = syscall6(SYS_READ, sys_rfd, dst + n, cap - n, 0, 0, 0);
        } else {
            r = syscall6(SYS_READ, sys_rfd, junk, 4096, 0, 0, 0);
            if r != 0 && slt(r, 0) == 0 {
                continue;
            }
        }
        if slt(r, 0) == 1 && rt_retry(r, sys_rfd, 1) == 1 {
            continue;
        }
        if r == 0 || slt(r, 0) == 1 {
            break;
        }
        if n > cap || r > cap - n {
            rt_fatal(3);
        }
        n = n + r;
    }
    if it >= 1073741824 {
        rt_fatal(3);
    }
    sys_close(sys_rfd);
    return n;
}

// execve(2) of av[0] with argv av and the saved environment; returns only
// when execve fails.
@trusted("execve(2): av is a 0-terminated array of NUL-terminated string addresses the caller built, av[0] the path; sys_envp is the saved 0-terminated envp")
fn sys_execve(av: u64) -> u64 {
    let envp = bufaddr(sys_envp);
    return syscall6(SYS_EXECVE, load64(av), av, envp, 0, 0, 0);
}

// Wait for pid: its exit code, or 128 + the signal that killed it.
fn sys_wait(pid: u64) -> u64 {
    let st = bufaddr(sys_stb);
    store64(st, 0);
    let it = 0;
    while it < 1048576 && syscall6(SYS_WAIT4, pid, st, 0, 0, 0, 0) == wsub(0, 4) fuel 1048576 {
        it = it + 1;
    }
    let s = load64(st) & 65535;
    if (s & 127) == 0 {
        return (s >> 8) & 255;
    }
    return 128 + (s & 127);
}

// Run argv (a 0-terminated array of string addresses in memory, argv[0]
// the path) with stdout captured into dst (cap bytes); returns the kept
// length and leaves the exit status in sys_status.
var sys_status: u64;
@span(dst, cap) fn sys_run_capture(av: u64, dst: u64, cap: u64) -> u64 {
    let pid = sys_fork_capture();
    if pid == 0 {
        sys_execve(av);
        rt_fatal(127);
    }
    let n = sys_collect(dst, cap);
    sys_status = sys_wait(pid);
    return n;
}

// Spawn argv (a 0-terminated array of string addresses, argv[0] the path)
// with both its stdin and stdout on pipes: flushes rt.tl's out buffer, and
// returns the child's pid with sys_wfd (writes reach the child's stdin) and
// sys_rfd (reads its stdout). A failed execve exits the child with 127.
var sys_wfd: u64;
fn sys_spawn_pipes(av: u64) -> u64 {
    flush();
    let fds = bufaddr(sys_fdb);
    if fds > 140737488355328 {
        rt_fatal(4);
    }
    if syscall6(SYS_PIPE2, fds, 0, 0, 0, 0, 0) != 0 {
        rt_fatal(4);
    }
    if syscall6(SYS_PIPE2, fds + 8, 0, 0, 0, 0, 0) != 0 {
        rt_fatal(4);
    }
    let in_r = load64(fds) & 4294967295;
    let in_w = load64(fds) >> 32;
    let out_r = load64(fds + 8) & 4294967295;
    let out_w = load64(fds + 8) >> 32;
    let pid = syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0);
    if slt(pid, 0) == 1 {
        rt_fatal(4);
    }
    if pid == 0 {
        syscall6(SYS_DUP2, in_r, 0, 0, 0, 0, 0);
        syscall6(SYS_DUP2, out_w, 1, 0, 0, 0, 0);
        sys_close(in_r);
        sys_close(in_w);
        sys_close(out_r);
        sys_close(out_w);
        sys_execve(av);
        rt_fatal(127);
    }
    sys_close(in_r);
    sys_close(out_w);
    sys_wfd = in_w;
    sys_rfd = out_r;
    return pid;
}

// Write n bytes at addr to fd; 1 on failure.
@span(addr, n) fn sys_write_all(fd: u64, addr: u64, n: u64) -> u64 {
    let k = 0;
    if n > 1073741824 {
        rt_fatal(1);
    }
    let it = 0;
    while k < n && it < 1073741824 fuel 1073741824 {
        it = it + 1;
        let r = syscall6(SYS_WRITE, fd, addr + k, n - k, 0, 0, 0);
        if slt(r, 0) == 1 || r == 0 || r > n - k {
            return 1;
        }
        k = k + r;
    }
    if k < n {
        return 1;
    }
    return 0;
}
