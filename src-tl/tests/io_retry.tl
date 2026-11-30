// io_retry: rt.tl's read_all and flush on a non-blocking pipe (another
// process sharing the descriptor can make it so), where read and write
// return EAGAIN or short counts while the other end is slow. Both must
// loop until every byte is through. Build: rt.tl sys.tl tests/io_retry.tl.
//
//   io_retry read    a child writes 100000 bytes after 200 ms
//   io_retry write   a child reads 300000 bytes after 200 ms
//
// Exit 0 on success; 1 wrong bytes; 2 (rt.tl's exit) a read or write error.

const IO_N_READ = 100000;
const IO_N_WRITE = 300000;
const IO_PIECE = 7000;
var io_ts: [u8; 16];
var io_fds: [u8; 8];
var io_piece: [u8; IO_PIECE];

fn io_sleep_ms(ms: u64) -> u64 {
    store64(bufaddr(io_ts), 0);
    store64(bufaddr(io_ts) + 8, ms * 1000000);
    syscall6(35, bufaddr(io_ts), 0, 0, 0, 0, 0);
    return 0;
}

// A pipe with O_NONBLOCK on both ends (pipe2's flags: fcntl is not a typed
// syscall), so the children below wait out EAGAIN themselves.
const IO_EAGAIN = 18446744073709551605;
fn io_pipe() -> u64 {
    if syscall6(SYS_PIPE2, bufaddr(io_fds), 2048, 0, 0, 0, 0) != 0 {
        exit(4);
    }
    return load64(bufaddr(io_fds));
}

fn io_read_test() -> u64 {
    let fds = io_pipe();
    let rfd = fds & 4294967295;
    let wfd = fds >> 32;
    let pid = syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0);
    if pid == 0 {
        sys_close(rfd);
        io_sleep_ms(200);
        let k = 0;
        let it = 0;
        while k < IO_N_READ && it < IO_N_READ fuel IO_N_READ {
            it = it + 1;
            // Small pieces, with pauses, so the reader sees EAGAIN often:
            // bytes k.. of the stream (byte i is i % 251) copied to io_piece.
            let n = IO_N_READ - k;
            if n > IO_PIECE {
                n = IO_PIECE;
            }
            let i = 0;
            while i < n fuel IO_PIECE {
                io_piece[i] = (k + i) % 251;
                i = i + 1;
            }
            let r = syscall6(SYS_WRITE, wfd, bufaddr(io_piece), n, 0, 0, 0);
            if r == IO_EAGAIN {
                r = 0;
            }
            if slt(r, 0) == 1 || r > n {
                exit(5);
            }
            k = k + r;
            io_sleep_ms(2);
        }
        exit(0);
    }
    sys_close(wfd);
    syscall6(SYS_DUP2, rfd, 0, 0, 0, 0, 0);
    read_all();
    if sys_wait(pid) != 0 {
        return 1;
    }
    if len != IO_N_READ {
        return 1;
    }
    let i = 0;
    while i < IO_N_READ fuel IO_N_READ {
        if src[i] != i % 251 {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

fn io_write_test() -> u64 {
    let fds = io_pipe();
    let rfd = fds & 4294967295;
    let wfd = fds >> 32;
    let pid = syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0);
    if pid == 0 {
        sys_close(wfd);
        io_sleep_ms(200);
        let buf = rt_alloc(65536);
        let total = 0;
        let bad = 0;
        let it = 0;
        while it < 1048576 && total <= IO_N_WRITE fuel 1048576 {
            it = it + 1;
            let r = syscall6(SYS_READ, rfd, buf, 65536, 0, 0, 0);
            if r == IO_EAGAIN {
                io_sleep_ms(1);
            } else {
                if r == 0 || slt(r, 0) == 1 || r > 65536 {
                    break;
                }
                let i = 0;
                while i < r fuel 65536 {
                    if load8(buf + i) != (total + i) % 251 {
                        bad = 1;
                    }
                    i = i + 1;
                }
                total = total + r;
            }
        }
        if bad == 0 && total == IO_N_WRITE {
            exit(0);
        }
        exit(1);
    }
    sys_close(rfd);
    syscall6(SYS_DUP2, wfd, 1, 0, 0, 0, 0);
    sys_close(wfd);
    let i = 0;
    while i < IO_N_WRITE fuel IO_N_WRITE {
        put(i % 251);
        i = i + 1;
    }
    flush();
    sys_close(1);
    return sys_wait(pid);
}

fn main() -> u64 {
    let a = sys_argv(1);
    if sys_n == 4 && load8(a) == 'r' {
        return io_read_test();
    }
    return io_write_test();
}
