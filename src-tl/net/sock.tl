// TCP sockets, clock and randomness for src-tl/net over stage0's syscall6
// (no new intrinsics): IPv4 only, blocking, with poll for timeouts.
// Build after rt.tl and sys.tl. Results are Linux's: a negative errno is a
// wrapped u64 (sk_bad(r), in lib/mem.tl, tells). Names sk_.
//   sk_connect(ip, port) -> fd or NS-style U64_ALL   ip as a u32 a.b.c.d =
//                                                    (a<<24)|(b<<16)|(c<<8)|d
//   sk_listen(ip, port) -> fd or U64_ALL            SO_REUSEADDR, backlog 16
//   sk_accept(fd) -> fd or U64_ALL
//   sk_write_all(fd, buf, n) -> 0 ok, 1 error
//   sk_read_exact(fd, buf, n, timeout_ms) -> 0 ok, 1 error/eof, 2 timeout
//   sk_wait(fd, timeout_ms) -> 1 readable, 0 timeout, 2 error
//   sk_now_ms() -> wall clock (CLOCK_REALTIME) in ms since the epoch
//   sk_random(buf, n) -> 0                           getrandom(2), blocking
//   sk_sleep_ms(ms)

const SK_SOCKET = 41;
const SK_CONNECT = 42;
const SK_ACCEPT = 43;
const SK_BIND = 49;
const SK_LISTEN = 50;
const SK_SETSOCKOPT = 54;
const SK_POLL = 7;
const SK_NANOSLEEP = 35;
const SK_CLOCK = 228;
const SK_GETRANDOM = 318;

var sk_addr: [u8; 16];
var sk_ts: [u8; 16];
var sk_pfd: [u8; 8];
var sk_one: [u8; 8];

// The world seam of the plain sockets (tl0c/det.tl).
world sock {
    clock: sk_now_ms, sk_now_us, sk_sleep_ms;
    rand: sk_random;
    net: sk_connect, sk_listen, sk_accept, sk_read_exact, sk_write_all, sk_wait;
}

@total fn sk_sockaddr(ip: u64, port: u64) -> u64 {
    let i = 0;
    while i < 16 fuel 16 {
        sk_addr[i] = 0;
        i = i + 1;
    }
    sk_addr[0] = 2;
    sk_addr[2] = (port >> 8) & 255;
    sk_addr[3] = port & 255;
    sk_addr[4] = (ip >> 24) & 255;
    sk_addr[5] = (ip >> 16) & 255;
    sk_addr[6] = (ip >> 8) & 255;
    sk_addr[7] = ip & 255;
    return bufaddr(sk_addr);
}

@total fn sk_connect(ip: u64, port: u64) -> u64 {
    let fd = syscall6(SK_SOCKET, 2, 1, 0, 0, 0, 0);
    if sk_bad(fd) {
        return U64_ALL;
    }
    let r = syscall6(SK_CONNECT, fd, sk_sockaddr(ip, port), 16, 0, 0, 0);
    if sk_bad(r) {
        sys_close(fd);
        return U64_ALL;
    }
    return fd;
}

@total fn sk_listen(ip: u64, port: u64) -> u64 {
    let fd = syscall6(SK_SOCKET, 2, 1, 0, 0, 0, 0);
    if sk_bad(fd) {
        return U64_ALL;
    }
    sk_one[0] = 1;
    // SOL_SOCKET 1, SO_REUSEADDR 2
    syscall6(SK_SETSOCKOPT, fd, 1, 2, bufaddr(sk_one), 4, 0);
    if sk_bad(syscall6(SK_BIND, fd, sk_sockaddr(ip, port), 16, 0, 0, 0)) {
        sys_close(fd);
        return U64_ALL;
    }
    if sk_bad(syscall6(SK_LISTEN, fd, 16, 0, 0, 0, 0)) {
        sys_close(fd);
        return U64_ALL;
    }
    return fd;
}

@total fn sk_accept(fd: u64) -> u64 {
    let r = syscall6(SK_ACCEPT, fd, 0, 0, 0, 0, 0);
    if sk_bad(r) {
        return U64_ALL;
    }
    return r;
}

// sendto(fd, buf, n, MSG_NOSIGNAL): a peer that closed or reset gives
// EPIPE here (the caller drops it) instead of SIGPIPE killing the process.
@trusted("sendto(2) loop from the caller's buffer buf..buf+n") fn sk_write_all(fd: u64, buf: u64, n: u64) -> u64 {
    let k = 0;
    while k < n fuel 4294967296 {
        let r = syscall6(44, fd, buf + k, n - k, 16384, 0, 0);
        if sk_bad(r) || r == 0 {
            return 1;
        }
        k = k + r;
    }
    return 0;
}

// poll for POLLIN (1): 1 readable (or hung up: the read tells), 0 timeout, 2 error.
@total fn sk_wait(fd: u64, ms: u64) -> u64 {
    sk_pfd[0] = fd & 255;
    sk_pfd[1] = (fd >> 8) & 255;
    sk_pfd[2] = (fd >> 16) & 255;
    sk_pfd[3] = (fd >> 24) & 255;
    sk_pfd[4] = 1;
    sk_pfd[5] = 0;
    sk_pfd[6] = 0;
    sk_pfd[7] = 0;
    let r = syscall6(SK_POLL, bufaddr(sk_pfd), 1, ms, 0, 0, 0);
    if sk_bad(r) {
        return 2;
    }
    if r == 0 {
        return 0;
    }
    return 1;
}

@trusted("read(2) loop into the caller's buffer buf..buf+n") fn sk_read_exact(fd: u64, buf: u64, n: u64, ms: u64) -> u64 {
    let k = 0;
    while k < n fuel 4294967296 {
        let w = sk_wait(fd, ms);
        if w == 0 {
            return 2;
        }
        if w == 2 {
            return 1;
        }
        let r = syscall6(SYS_READ, fd, buf + k, n - k, 0, 0, 0);
        if sk_bad(r) || r == 0 {
            return 1;
        }
        k = k + r;
    }
    return 0;
}

@trusted("clock_gettime(2) syscall into sk_ts") fn sk_now_us() -> u64 {
    syscall6(SK_CLOCK, 0, bufaddr(sk_ts), 0, 0, 0, 0);
    let s = load64(bufaddr(sk_ts));
    let ns = load64(bufaddr(sk_ts) + 8);
    return s * 1000000 + ns / 1000;
}
fn sk_now_ms() -> Millis { return sk_now_us() / 1000; }

@trusted("getrandom(2) loop into the caller's buffer buf..buf+n") fn sk_random(buf: u64, n: u64) -> u64 {
    let k = 0;
    while k < n fuel 1000000 {
        let r = syscall6(SK_GETRANDOM, buf + k, n - k, 0, 0, 0, 0);
        if sk_bad(r) {
            exit(5);
        }
        k = k + r;
    }
    return 0;
}

@total fn sk_sleep_ms(ms: Millis) -> u64 {
    store64(bufaddr(sk_ts), ms / 1000);
    store64(bufaddr(sk_ts) + 8, (ms % 1000) * 1000000);
    syscall6(SK_NANOSLEEP, bufaddr(sk_ts), 0, 0, 0, 0, 0);
    return 0;
}

unitless sk_sleep_ms "returns a status (0), not a time; its parameter ms is the Millis to sleep";
unitless sk_read_exact.ms "the poll timeout in Millis, kept u64: tl0c inlines sk_read_exact and binds a literal or lone-local argument only to a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
unitless sk_wait.ms "the poll timeout in Millis, kept u64: tl0c inlines sk_wait and binds a literal or lone-local argument only to a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
@deterministic;
