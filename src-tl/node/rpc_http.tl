// HTTP for the follower's JSON-RPC (node/rpc.tl): "H <port>" on the
// follower's input listens on 127.0.0.1:<port> (0: no listener, the store
// and "J" lines only). Between input lines the follower polls its stdin, the
// listener, the kept HTTP connections and the WebSocket connections
// (rh_wait; a validator polls them between its steps, rh_serve_ready). An
// HTTP connection carries POSTs of a JSON-RPC body (an object or a batch):
// an HTTP/1.1 one without Connection: close is kept (RH_KN at most, the
// least recently used closed past that) and served whenever poll finds it
// readable, so a keep-alive client's next request is answered on it and an
// idle connection never holds up the loop; pipelined requests read with one
// are each answered, in order (rh_serve_all). A WebSocket upgrade goes to
// node/rpc_ws.tl. Requests are served one at a time and never while a block
// imports. Raw syscalls (socket 41, bind 49, listen 50, accept 43,
// setsockopt 54, poll 7, read 0, sendto 44, write 1 (a non-socket fd),
// close 3); names rh_.

@deterministic;

const RH_BUF = 16777216;     // request bytes
var rh_lfd: u64;             // listening socket + 1, 0 none
var rh_lfd2: u64;            // a second listener (rh_listen2) + 1, 0 none
var rh_addr: u64;            // the IPv4 address to bind: 1 << 32 | a << 24 | ... | d (node/val_harness.tl vh_addr); 0: 127.0.0.1
var rh_buf: u64;             // 0 or the RH_BUF-byte nd_mmap mapping rh_listen made
var rh_sa: [u8; 16];
var rh_one: [u8; 8];
var rh_tv: [u8; 16];
const RH_KN = 128;           // kept HTTP connections
const RH_PN = 259;           // pollfd slots: 2 + RWP_MAX + RW_N + RH_KN + 1 at most
var rh_pfd: [u8; 2072];      // RH_PN pollfds (8 bytes each): stdin, the listener, read workers, WebSocket then kept HTTP connections, the second listener
var rh_pmap: [u64; RH_PN];   // pollfd slot -> WebSocket connection or kept HTTP slot
var rh_kfd: [u64; RH_KN];    // kept HTTP connections: fd + 1, 0 free
var rh_kuse: [u64; RH_KN];   // when each was last served (rh_kseq)
var rh_kseq: u64;
var rh_krr: u64;             // the kept slot polled first
var rh_n_kept: u64;          // requests answered on a kept connection
var rh_n_pipe: u64;          // requests answered from bytes read with an earlier one
var rh_keep_ok: u64;         // 1: the caller keeps this connection when the client asks
var rh_used: u64;            // rh_serve: the request's bytes in rh_buf
var rh_rest: u64;            // and the bytes read past it (the next pipelined request)
var rh_hd: [u8; 256];        // a response's head
var rh_n_conn: u64;
var rh_pre: u64;              // request bytes already in rh_buf (rh_serve)
var rh_pf1: [u8; 8];         // rh_ready's pollfd

// rwp_req's head-only call passes p 0 with pn 0, which its span cannot
// state: one audited forwarder.
@trusted("node/rpc_workers.tl's rwp_req, @span(p, pn): p is 0 with pn 0 when only the head was read, else the request body's clen bytes inside rh_buf") fn rhl_req(fd: u64, n: u64, hlen: u64, p: u64, pn: u64) -> u64 { return rwp_req(fd, n, hlen, p, pn); }

// A listening TCP socket on rh_addr:port (SO_REUSEADDR, backlog 65535,
// which the kernel caps at net.core.somaxconn): its fd + 1, 0 when it
// could not be made. A load generator opens its whole pool at once (txgen:
// up to --max-concurrent 5000 connections per run); a full accept queue
// drops their SYNs, which clients retry only after 1, 3 and 7 s, so a
// short backlog showed up as requests stalling for seconds.
const RH_BACKLOG = 65535;
// the world seam: thin syscall wrappers a simulation world replaces
world rpc_http_os { net: rh_sock, rh_ready, rh_write, rh_write_more; }

fn rh_sock(port: u64) -> u64 {
    let fd = syscall6(41, 2, 1, 0, 0, 0, 0);
    if sk_bad(fd) {
        return 0;
    }
    rh_one[0] = 1;
    syscall6(54, fd, 1, 2, bufaddr(rh_one), 4, 0);
    let i = 0;
    while i < 16 fuel 16 {
        rh_sa[i] = 0;
        i = i + 1;
    }
    let a = 2130706433;    // 127.0.0.1
    if (rh_addr >> 32) != 0 {
        a = rh_addr & 4294967295;
    }
    rh_sa[0] = 2;
    rh_sa[2] = (port >> 8) & 255;
    rh_sa[3] = port & 255;
    rh_sa[4] = (a >> 24) & 255;
    rh_sa[5] = (a >> 16) & 255;
    rh_sa[6] = (a >> 8) & 255;
    rh_sa[7] = a & 255;
    if sk_bad(syscall6(49, fd, bufaddr(rh_sa), 16, 0, 0, 0)) {
        syscall6(3, fd, 0, 0, 0, 0, 0);
        return 0;
    }
    if sk_bad(syscall6(50, fd, RH_BACKLOG, 0, 0, 0, 0)) {
        syscall6(3, fd, 0, 0, 0, 0, 0);
        return 0;
    }
    return wadd(fd, 1);
}

fn rh_listen(port: u64) -> u64 {
    rpc_init();
    if port == 0 || rh_lfd != 0 {
        return 0;
    }
    // mapped once: a listen that fails leaves it for the next try
    if rh_buf == 0 {
        rh_buf = nd_mmap(RH_BUF);
    }
    let f = rh_sock(port);
    if f == 0 {
        return 1;
    }
    rh_lfd = f;
    return 0;
}

// A second port serving the same JSON-RPC (HTTP and WebSocket upgrades),
// as a node's --ws.port beside its --http.port: after rh_listen, before
// the read or front workers start (they take it into their set). 0 when
// listening.
fn rh_listen2(port: u64) -> u64 {
    if rh_lfd == 0 || rh_lfd2 != 0 || rwp_ep != 0 {
        return 1;
    }
    let f = rh_sock(port);
    if f == 0 {
        return 1;
    }
    rh_lfd2 = f;
    return 0;
}

// 1 when connection fd has bytes (or a close) waiting: poll(2) without
// waiting.
fn rh_ready(fd: u64) -> u64 {
    mem_st64(bufaddr(rh_pf1), 1, 0, fd | (1 << 32));
    let r = syscall6(7, bufaddr(rh_pf1), 1, 0, 0, 0, 0);
    if sk_bad(r) || r == 0 {
        return 0;
    }
    return 1;
}

// The connection accepted from listener l (fd + 1) served as rh_step
// serves the first listener's.
@nondeterministic("accepts an RPC client connection and serves it or keeps it for later: depends on clients") fn rh_accept(l: u64) -> u64 {
    let c = syscall6(43, wsub(l, 1), 0, 0, 0, 0, 0);
    if sk_bad(c) == 0 {
        // served now when its request is already here, else kept
        // until poll finds it readable (an idle keep-alive connection
        // a client opened ahead holds up nothing)
        if rh_ready(c) == 1 {
            rh_conn(c, RH_KN);
        } else {
            rh_kput(c);
        }
    }
    return 0;
}

// Whether the follower's input holds a complete line (or ended).
@halts("unreviewed") fn rh_line_ready() -> u64 {
    if fol_eof == 1 {
        return 1;
    }
    let n = in_len;
    if n > IN_CAP {
        exit(5);
    }
    // the previous line's newline (and blank lines) do not count
    let p = ip;
    while p < n && (inb[p] == 10 || inb[p] == 13 || inb[p] == ' ') fuel IN_CAP {
        p = p + 1;
    }
    if fol_scan > p {
        p = fol_scan;
    }
    while p < n fuel IN_CAP {
        if inb[p] == '\n' {
            return 1;
        }
        p = p + 1;
    }
    return 0;
}

// One poll of the listener and the WebSocket connections (and stdin when
// sin is 1), waiting at most ms (4294967295: no limit); serves what is
// ready. Bit 0: stdin is readable; bit 1: a connection was served.
@nondeterministic("one poll of the RPC listeners and client connections, serving what is ready: depends on clients and timing") fn rh_step(sin: u64, ms: Millis) -> u64 {
    // pollfd { int fd; short events; short revents; }: POLLIN 1
    let fd0 = 0;
    if sin == 0 {
        fd0 = 4294967295;    // -1: the slot is ignored
    }
    mem_st64(bufaddr(rh_pfd), RH_PN, 0, fd0 | (1 << 32));
    // with read workers (node/rpc_workers.tl) they accept, the follower
    // serves what they hand it
    if rwp_n == 0 {
        mem_st64(bufaddr(rh_pfd), RH_PN, 1, wsub(rh_lfd, 1) | (1 << 32));
    } else {
        mem_st64(bufaddr(rh_pfd), RH_PN, 1, 4294967295 | (1 << 32));
    }
    let na = rwp_poll_add();
    if na > RWP_MAX {
        na = RWP_MAX;
    }
    let np = 2 + na;
    let nk = np;
    let w = 0;
    while w < RW_N fuel RW_N {
        if rw_fd[w] != 0 && np < RH_PN {
            mem_st64(bufaddr(rh_pfd), RH_PN, np, wsub(rw_fd[w], 1) | (1 << 32));
            rh_pmap[np] = w;
            np = np + 1;
        }
        w = w + 1;
    }
    // kept connections from a slot that moves on every poll, so the ones
    // in the first slots are not always served first
    let nh = np;
    let ki = 0;
    rh_krr = wadd(rh_krr, 1) % RH_KN;
    while ki < RH_KN fuel RH_KN {
        let ks = wadd(rh_krr, ki) % RH_KN;
        if rh_kfd[ks] != 0 && np < RH_PN {
            mem_st64(bufaddr(rh_pfd), RH_PN, np, wsub(rh_kfd[ks], 1) | (1 << 32));
            rh_pmap[np] = ks;
            np = np + 1;
        }
        ki = ki + 1;
    }
    // the second listener (rh_listen2), last
    let nl2 = 0;
    if rwp_n == 0 && rh_lfd2 != 0 && np < RH_PN {
        nl2 = np;
        mem_st64(bufaddr(rh_pfd), RH_PN, np, wsub(rh_lfd2, 1) | (1 << 32));
        np = np + 1;
    }
    let r = syscall6(7, bufaddr(rh_pfd), np, ms, 0, 0, 0);
    if sk_bad(r) || r == 0 {
        return 0;
    }
    rwp_poll_done(bufaddr(rh_pfd) + 16);
    let pi = nk;
    while pi < nh && pi < RH_PN fuel RH_PN {
        if ((mem_ld64(bufaddr(rh_pfd), RH_PN, pi) >> 48) & 65535) != 0 {
            rws_readable(rh_pmap[pi]);
        }
        pi = pi + 1;
    }
    // kept HTTP connections with a request (or a close) waiting
    pi = nh;
    let npk = np;
    if nl2 != 0 {
        npk = nl2;
    }
    while pi < npk && pi < RH_PN fuel RH_PN {
        if ((mem_ld64(bufaddr(rh_pfd), RH_PN, pi) >> 48) & 65535) != 0 {
            rh_kserve(rh_pmap[pi]);
        }
        pi = pi + 1;
    }
    let ev1 = (mem_ld64(bufaddr(rh_pfd), RH_PN, 1) >> 48) & 65535;
    if ev1 != 0 {
        rh_accept(rh_lfd);
    }
    if nl2 != 0 && nl2 < RH_PN && ((mem_ld64(bufaddr(rh_pfd), RH_PN, nl2) >> 48) & 65535) != 0 {
        rh_accept(rh_lfd2);
    }
    if sin == 1 && ((mem_ld64(bufaddr(rh_pfd), RH_PN, 0) >> 48) & 65535) != 0 {
        return 1;
    }
    return 2;
}

// Kept connection slot k's fd (closing the least recently used one when
// every slot is taken); RH_KN when it cannot be kept.
@nondeterministic("keeps an RPC client socket in a kept-connection slot, closing the least recently used one when all are taken: depends on clients") fn rh_kput(c: u64) -> u64 {
    let k = 0;
    let old = 0;
    while k < RH_KN fuel RH_KN {
        if rh_kfd[k] == 0 {
            break;
        }
        if rh_kuse[k] < rh_kuse[old] {
            old = k;
        }
        k = k + 1;
    }
    if k >= RH_KN {
        syscall6(3, wsub(rh_kfd[old], 1), 0, 0, 0, 0, 0);
        k = old;
    }
    rh_kseq = wadd(rh_kseq, 1);
    rh_kfd[k] = wadd(c, 1);
    rh_kuse[k] = rh_kseq;
    return k;
}

// Serves connection c (in kept slot k, or RH_KN when not kept yet): the
// requests read on it; kept when the client keeps it, else closed (a
// WebSocket goes to node/rpc_ws.tl).
@nondeterministic("serves an RPC client connection, then keeps or closes its socket: depends on clients") fn rh_conn(c: u64, k: u64) -> u64 {
    rh_keep_ok = 1;
    let r = rh_serve_all(c);
    rh_keep_ok = 0;
    if r == 4 {
        if k >= RH_KN {
            rh_kput(c);
        } else {
            rh_kseq = wadd(rh_kseq, 1);
            rh_kuse[k] = rh_kseq;
        }
        return 1;
    }
    if k < RH_KN {
        rh_kfd[k] = 0;
    }
    if r != 2 {
        syscall6(3, c, 0, 0, 0, 0, 0);
    }
    return 1;
}

fn rh_kserve(k: u64) -> u64 {
    if k >= RH_KN || rh_kfd[k] == 0 {
        return 0;
    }
    rh_n_kept = wadd(rh_n_kept, 1);
    return rh_conn(wsub(rh_kfd[k], 1), k);
}

// rh_serve on fd, then each pipelined request read along with it (moved to
// the front of rh_buf; one cut short is read whole by rh_serve, the client
// having sent it already), while the connection stays kept (4).
fn rh_serve_all(fd: u64) -> u64 {
    let r = rh_serve(fd);
    while r == 4 && rh_rest > 0 fuel 18446744073709551615 {
        // rh_serve leaves rh_used + rh_rest <= RH_BUF
        let u = rh_used;
        let m = rh_rest;
        if rh_buf == 0 || u > RH_BUF || m > RH_BUF - u {
            return 1;
        }
        let b = mem_sl(rh_buf, RH_BUF, 0, RH_BUF);
        mem_copy(b, mem_sl(b, RH_BUF, u, m), m);
        rh_pre = m;
        rh_n_pipe = wadd(rh_n_pipe, 1);
        r = rh_serve(fd);
    }
    return r;
}

// Serves connections until stdin has input (the caller, drivers/
// node_follow.tl, forks the head's read workers first: rwp_fresh).
fn rh_wait() -> u64 {
    if rh_lfd == 0 {
        return 0;
    }
    if rh_line_ready() == 1 {
        return 0;
    }
    while 1 fuel 18446744073709551615 {
        if rh_step(1, 4294967295) == 1 {
            return 0;
        }
    }
    return 0;
}

// Serves what is ready without waiting (a validator between its consensus
// steps, node/val_rpc.tl): at most n connections or frames.
fn rh_serve_ready(n: u64) -> u64 {
    if rh_lfd == 0 {
        return 0;
    }
    let k = 0;
    while k < n && k < 1024 && rh_step(0, 0) == 2 fuel 1024 {
        k = k + 1;
    }
    return k;
}

// Case-insensitive match of the literal s (lower case, NUL-terminated in
// its sn bytes) at p: 1 when every byte of it matches within p's n bytes.
@total @span(p, n, s, sn) fn rh_ieq(p: u64, n: u64, s: u64, sn: u64) -> u64 {
    let i = 0;
    while i < sn && i < 64 && load8(s + i) != 0 fuel 64 {
        if i >= n {
            return 0;
        }
        let c = load8(p + i);
        if c >= 'A' && c <= 'Z' {
            c = c + 32;
        }
        if c != load8(s + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

var rh_cl: [u8; 24] = "content-length:";
// Response heads, '|' standing for CRLF (rh_crlf writes them).
var rh_ok: [u8; 96] = "HTTP/1.1 200 OK|Content-Type: application/json|Connection: close|Content-Length: ";
var rh_ok_ka: [u8; 80] = "HTTP/1.1 200 OK|Content-Type: application/json|Content-Length: ";
var rh_bad_req: [u8; 96] = "HTTP/1.1 400 Bad Request|Content-Length: 0|Connection: close||";

// The literal s (NUL-terminated in its sn bytes) into dst's dn bytes with
// each '|' as CRLF; returns the bytes written (it stops where dst is full).
@total @span(dst, dn, s, sn) fn rh_crlf(dst: u64, dn: u64, s: u64, sn: u64) -> u64 {
    let i = 0;
    let o = 0;
    while i < sn && i < 4096 && load8(s + i) != 0 fuel 4096 {
        let c = load8(s + i);
        if c == '|' {
            if o >= dn || dn - o < 2 {
                return o;
            }
            store8(dst + o, 13);
            store8(dst + o + 1, 10);
            o = o + 2;
        } else {
            if o >= dn {
                return o;
            }
            store8(dst + o, c);
            o = o + 1;
        }
        i = i + 1;
    }
    return o;
}

fn rh_send_bad(fd: u64) -> u64 {
    let n = rh_crlf(bufaddr(rh_hd), 256, bufaddr(rh_bad_req), 96);
    if n > 256 {
        return 1;
    }
    return rh_write(fd, bufaddr(rh_hd), n);
}

// Every write to a client is send(2) (sendto 44) with MSG_NOSIGNAL: a
// client that closed before its answer (txgen's request timeout, a pool it
// dropped) is an EPIPE here, not a SIGPIPE that kills the whole RPC process
// and its workers; a non-socket fd (ENOTSOCK: a test's stderr) is written
// plainly.
const RH_NOSIG = 16384;
const RH_MORE = 32768;       // MSG_MORE

// The n bytes at a to fd; 0 when all were written.
@total @span(a, n) fn rh_write(fd: u64, a: u64, n: u64) -> u64 {
    let k = 0;
    while k < n fuel 18446744073709551615 {
        let r = syscall6(44, fd, a + k, n - k, RH_NOSIG, 0, 0);
        if r == wsub(0, 88) {
            r = syscall6(1, fd, a + k, n - k, 0, 0, 0);
        }
        if sk_bad(r) || r == 0 || r > n - k {
            return 1;
        }
        k = k + r;
    }
    return 0;
}

// rh_write with MSG_MORE as well: the bytes wait for the next write on fd
// and leave with it (a response's head with its body, in one segment rather
// than the body waiting on the head's ACK).
@total @span(a, n) fn rh_write_more(fd: u64, a: u64, n: u64) -> u64 {
    let k = 0;
    while k < n fuel 18446744073709551615 {
        let r = syscall6(44, fd, a + k, n - k, RH_NOSIG | RH_MORE, 0, 0);
        if r == wsub(0, 88) {
            r = syscall6(1, fd, a + k, n - k, 0, 0, 0);
        }
        if sk_bad(r) || r == 0 || r > n - k {
            return 1;
        }
        k = k + r;
    }
    return 0;
}

// The length of the literal s (NUL-terminated in its sn bytes).
@total @span(s, sn) fn rh_lit_len(s: u64, sn: u64) -> Len {
    let n = 0;
    while n < sn && n < 4096 && load8(s + n) != 0 fuel 4096 {
        n = n + 1;
    }
    return n;
}

// One request on fd: headers, then Content-Length bytes of body.
@nondeterministic("reads one HTTP request from a client socket (with 5 s socket timeouts) and writes its answer: the JSON-RPC server's per-connection I/O, answers depend on clients") fn rh_serve(fd: u64) -> u64 {
    rh_n_conn = wadd(rh_n_conn, 1);
    rh_rest = 0;
    // 5 s receive and send timeouts (SO_RCVTIMEO 20, SO_SNDTIMEO 21) so a
    // silent client, or one that reads no answers, cannot stall the follower
    store64(bufaddr(rh_tv), 5);
    store64(bufaddr(rh_tv) + 8, 0);
    syscall6(54, fd, 1, 20, bufaddr(rh_tv), 16, 0);
    syscall6(54, fd, 1, 21, bufaddr(rh_tv), 16, 0);
    // bytes a read worker already read (node/rpc_workers.tl rwp_recv)
    let n = rh_pre;
    rh_pre = 0;
    if rh_buf == 0 || n > RH_BUF {
        return 1;
    }
    let b = mem_sl(rh_buf, RH_BUF, 0, RH_BUF);
    let body = 0;
    let clen = 0;
    while body == 0 fuel 18446744073709551615 {
        let i = 3;
        while i < n && i < RH_BUF fuel RH_BUF {
            if mem_ld8(b, RH_BUF, i) == 10 && mem_ld8(b, RH_BUF, i - 1) == 13 && mem_ld8(b, RH_BUF, i - 2) == 10 && mem_ld8(b, RH_BUF, i - 3) == 13 {
                body = i + 1;
                break;
            }
            i = i + 1;
        }
        if body != 0 {
            break;
        }
        if n >= 65536 {
            return rh_send_bad(fd);
        }
        let room = RH_BUF - n;
        let r = syscall6(0, fd, mem_sl(b, RH_BUF, n, room), room, 0, 0, 0);
        if sk_bad(r) || r == 0 || r > room {
            return 1;
        }
        n = n + r;
    }
    if body > n || n > RH_BUF {
        return 1;
    }
    // a read worker hands WebSocket upgrades to the follower
    if rwp_role == 1 {
        let hu = rhl_req(fd, n, body, 0, 0);
        if hu != 0 {
            return hu;
        }
    }
    let hl = body;
    if hl > n {
        return 1;
    }
    let en = n - hl;
    if rws_try_upgrade(fd, mem_sl(b, RH_BUF, 0, hl), hl, mem_sl(b, RH_BUF, hl, en), en) == 1 {
        return 2;
    }
    // Content-Length (at most 64 spaces before its digits, 20 digits)
    let p = 0;
    while p + 15 < body && p < RH_BUF fuel RH_BUF {
        let pn = RH_BUF - p;
        if (p == 0 || mem_ld8(b, RH_BUF, p - 1) == 10) && rh_ieq(mem_sl(b, RH_BUF, p, pn), pn, bufaddr(rh_cl), 24) == 1 {
            let q = p + 15;
            let t = 0;
            while t < 64 && q < RH_BUF && mem_ld8(b, RH_BUF, q) == ' ' fuel 64 {
                q = q + 1;
                t = t + 1;
            }
            t = 0;
            while t < 20 && q < RH_BUF fuel 20 {
                let c = mem_ld8(b, RH_BUF, q);
                if c < '0' || c > '9' {
                    break;
                }
                // wrapping, as a 20-digit length always has
                clen = wadd(wmul(clen, 10), c - '0');
                q = q + 1;
                t = t + 1;
            }
            break;
        }
        p = p + 1;
    }
    if body > RH_BUF || clen > RH_BUF - body {
        return rh_send_bad(fd);
    }
    let end = body + clen;
    while n < end fuel 18446744073709551615 {
        let want = end - n;
        let r2 = syscall6(0, fd, mem_sl(b, RH_BUF, n, want), want, 0, 0, 0);
        if sk_bad(r2) || r2 == 0 || r2 > want {
            return 1;
        }
        n = n + r2;
    }
    // an HTTP/1.1 connection stays open (4) unless it asked for
    // Connection: close, in a read worker or where the caller keeps it
    // (rh_keep_ok); the bytes read past this request are the next one's
    let ka = 0;
    if rwp_role == 1 || rh_keep_ok == 1 {
        ka = rwp_keep(body);
    }
    rh_used = end;
    rh_rest = n - end;
    if ka == 0 {
        rh_rest = 0;
    }
    // the request answered into rj (node/rpc_workers.tl rwp_req: a read
    // worker hands the methods that change or read the follower's own pool,
    // filters or subscriptions to it; a front worker stages
    // eth_sendRawTransaction calls)
    let hm = rhl_req(fd, n, body, mem_sl(b, RH_BUF, body, clen), clen);
    if hm != 0 {
        return hm;
    }
    let hd = bufaddr(rh_hd);
    let h = 0;
    if ka == 1 {
        h = rh_crlf(hd, 256, bufaddr(rh_ok_ka), 80);
    } else {
        h = rh_crlf(hd, 256, bufaddr(rh_ok), 96);
    }
    // decimal length + CRLF CRLF (at most 20 digits)
    if h > 200 {
        return 1;
    }
    let v = rj_n;
    let d = 1;
    let t = v;
    while t >= 10 && d < 24 fuel 24 {
        d = d + 1;
        t = t / 10;
    }
    let k = d;
    while k > 0 fuel 24 {
        k = k - 1;
        store8(hd + h + k, '0' + v % 10);
        v = v / 10;
    }
    h = h + d;
    store8(hd + h, 13);
    store8(hd + h + 1, 10);
    store8(hd + h + 2, 13);
    store8(hd + h + 3, 10);
    h = h + 4;
    // the head with MSG_MORE, so it leaves with the body in one segment (a
    // kept connection's body never waits on the head's ACK)
    let bn = rj_n;
    if bn > RJ_CAP {
        return 1;
    }
    if bn == 0 {
        if rh_write(fd, hd, h) != 0 {
            return 1;
        }
        return 4 * ka;
    }
    let m = rj_mem();
    if rh_write_more(fd, hd, h) != 0 {
        return 1;
    }
    if rh_write(fd, m, bn) != 0 {
        return 1;
    }
    return 4 * ka;
}
