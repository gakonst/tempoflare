// Read workers for the follower's JSON-RPC (node/rpc_http.tl): with
// "H <port> <ring> <code> <k>" (k > 0) k worker processes answer HTTP in
// parallel, each from a copy-on-write image of the follower at its newest
// block (a read snapshot no import touches). Per head (rh_wait) the
// follower forks the fresh generation first, then retires the live one (a
// generation word in MAP_SHARED memory: an old worker exits at its next
// event), so no request waits on the forks. Workers are cloned with
// CLONE_FILES (one file table, not memory) and take connections from one
// shared epoll set: the listener and each kept connection (EPOLLONESHOT),
// so a ready connection goes to an idle worker and none waits behind a busy
// one or for a hand-over. With a core for every two workers (rwp_hold),
// while another worker idles in the set a worker that answered a kept
// connection holds it for its next request (poll, RWP_HOLD ms) instead of
// handing it back, so the connection stays on one warm worker and core and
// its requests touch no shared epoll state. WebSocket upgrades and requests on the follower's own state
// (rwp_main_only) go to it over the worker's socket with the bytes read
// (the connection's fd number: the file table is shared); it answers them and puts a kept connection back in the set. Call, proof and trace answers are shared through memory
// mapped MAP_SHARED before the first clone (node/rpc_memo.tl; a worker
// writes the partition of its slot). Workers die with the follower (PR_SET_PDEATHSIG). Raw
// syscalls: socketpair 53, clone 56, wait4 61, fcntl 72, epoll_wait 232,
// epoll_ctl 233, epoll_create1 291, getppid 110, sched_getaffinity 204
// (tl0c's typed syscalls). Names rwp_.
//
// Front workers (a validator's RPC, node/val_rpc.tl rfr_start): one
// generation of event-loop processes (node/rpc_fw.tl), forked once here,
// that read and answer the HTTP of eth_sendRawTransaction requests
// themselves; node/rpc.tl calls rfr_dispatch (node/rpc_pool.tl, beside
// pl_decode) for each of their calls
// (staging it into a ring entry, or answering it from the validator's
// result). Names rfr_.

@deterministic;

const RWP_MAX = 64;
const RWP_ONESHOT = 1073741825;  // EPOLLIN | EPOLLONESHOT
const RWP_HOLD = 1;              // ms a worker waits on a kept connection
const RWP_CLONE = 1041;          // CLONE_FILES | SIGCHLD
const RWP_SPIN = 1000000000000;  // a worker's events before it exits
var rwp_n: u64;              // workers per generation, 0: none
var rwp_role: u64;           // 1 in a worker
var rwp_gen: u64;            // rpc_n_blocks + 1 of the live generation, 0 none
var rwp_ep: u64;             // the shared epoll set + 1
var rwp_live: u64;           // MAP_SHARED: the live generation, then a cache line per slot (1: idle in the set)
var rwp_seq: u64;            // generations forked
var rwp_mg: u64;             // in a worker: its generation
var rwp_ms: u64;             // in a worker: its slot
var rwp_hold: u64;           // 1: workers hold kept connections (2 k <= the cores)
var rwp_sock: [u64; 64];     // follower ends of the workers' sockets + 1
var rwp_wsk: [u64; 64];      // worker ends + 1 (the file table is shared)
var rwp_pid: [u64; 64];      // their pids (0: reaped)
var rwp_ret: [u64; 64];      // 1: told to retire
var rwp_wsock: u64;          // in a worker: its socket
var rwp_ppid: u64;           // in a worker: the follower's pid
var rwp_fds: [u8; 8];
var rwp_msg: [u8; 64];
var rwp_len: [u8; 8];
var rwp_st: [u8; 8];
var rwp_ev: [u8; 16];
var rwp_wev: [u8; 16];       // in a worker: the event epoll_wait took
var rwp_pf: [u8; 8];
var rwp_npoll: u64;
var rwp_sgen: [u64; 64];     // the generation of each socket's worker
var rwp_conn: [u8; 24] = "connection:";
var rwp_close: [u8; 8] = "close";
var rwp_h11: [u8; 16] = "HTTP/1.1";
var rwp_pidx: [u64; 64];     // poll entry -> rwp_sock slot
var rwp_up: [u8; 16] = "upgrade:";
var rwp_k1: [u8; 8] = "Filter";
var rwp_k2: [u8; 16] = "eth_send";
var rwp_k3: [u8; 8] = "txpool_";
var rwp_k4: [u8; 16] = "pending";
var rwp_k5: [u8; 16] = "subscribe";

var rwp_front: u64;          // 1: front workers (no generations, node/rpc_fw.tl)
@capacity(RFR_MAXB, drop) var rfr_ns: u64;   // staged (full: the request goes to the validator)
var rfr_k: u64;              // answering: the next staged entry
var rfr_ph: u64;             // 1 staging, 2 answering, 0 neither
var rfr_main: u64;           // 1: the request goes to the validator
var rfr_again: u64;          // 1: the ring had no room for the request
var rfr_base: u64;           // the request's first ring position
var rfr_room: u64;           // the ring entries it may stage
var rfr_all: u64;            // answering: every call was staged
var rfr_ci: u64;             // staging: its eth_sendRawTransaction calls
var rfr_shed: u64;           // 1: the request's calls are refused (node/rpc_fw.tl fw_hold)

// Whether the sn bytes at s occur in the n bytes at p (the first 2^24
// starts only).
@total @span(p, n, s, sn) fn rwp_has(p: u64, n: u64, s: u64, sn: u64) -> u64 {
    if n < sn || sn == 0 || sn > 32 {
        return 0;
    }
    let i = 0;
    while i < n && i < 16777216 fuel 16777216 {
        if n - i < sn {
            return 0;
        }
        if load8(p + i) == load8(s) {
            let k = 1;
            let j = i + 1;
            while k < sn && j < n && load8(p + j) == load8(s + k) fuel 32 {
                k = k + 1;
                j = j + 1;
            }
            if k == sn {
                return 1;
            }
        }
        i = i + 1;
    }
    return 0;
}

@span(p, n) fn rwp_main_only(p: u64, n: u64) -> u64 {
    if rwp_has(p, n, bufaddr(rwp_k1), 6) == 1 || rwp_has(p, n, bufaddr(rwp_k2), 8) == 1 || rwp_has(p, n, bufaddr(rwp_k3), 7) == 1 {
        return 1;
    }
    return rwp_has(p, n, bufaddr(rwp_k4), 7) | rwp_has(p, n, bufaddr(rwp_k5), 9);
}

// An Upgrade header among the head's first hlen bytes.
@total fn rwp_upgrade(hlen: u64) -> u64 {
    if rh_buf == 0 || hlen > RH_BUF {
        return 0;
    }
    let b = mem_sl(rh_buf, RH_BUF, 0, RH_BUF);
    let i = 0;
    while i + 9 < hlen && i < RH_BUF fuel RH_BUF {     // hlen <= RH_BUF (rh_serve)
        let rn = RH_BUF - i - 1;
        if mem_ld8(b, RH_BUF, i) == 10 && rh_ieq(mem_sl(b, RH_BUF, i + 1, rn), rn, bufaddr(rwp_up), 16) == 1 {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// In a worker: whether to keep the connection after this request (an
// HTTP/1.1 request line, no Connection: close among the hlen head bytes).
@total fn rwp_keep(hlen: u64) -> u64 {
    if rh_buf == 0 || hlen > RH_BUF {
        return 0;
    }
    let b = mem_sl(rh_buf, RH_BUF, 0, RH_BUF);
    let i = 0;
    while i + 10 < hlen && i < 65536 && mem_ld8(b, RH_BUF, i) != 13 fuel 65536 {
        i = i + 1;
    }
    if i < 8 || rwp_has(mem_sl(b, RH_BUF, i - 8, 8), 8, bufaddr(rwp_h11), 8) == 0 {
        return 0;
    }
    let t = 0;
    while i + 12 < hlen && t < 65536 fuel 65536 {
        let rn = RH_BUF - i - 1;
        if mem_ld8(b, RH_BUF, i) == 10 && rh_ieq(mem_sl(b, RH_BUF, i + 1, rn), rn, bufaddr(rwp_conn), 24) == 1 {
            let j = i + 12;
            let u = 0;
            while u < 64 && j < RH_BUF && mem_ld8(b, RH_BUF, j) == ' ' fuel 64 {
                j = j + 1;
                u = u + 1;
            }
            let jn = RH_BUF - j;
            if j < RH_BUF && rh_ieq(mem_sl(b, RH_BUF, j, jn), jn, bufaddr(rwp_close), 8) == 1 {
                return 0;
            }
        }
        i = i + 1;
        t = t + 1;
    }
    return 1;
}

// In a worker: fd's number and its n bytes read to the follower, as a
// front worker hands a request over (node/rpc_fw.tl fw_hand): the file
// table is shared, so the follower serves the same fd. Out of the shared
// set first, so the follower's own epoll_ctl cannot race this worker's.
// 3: handed off (the follower owns fd now).
@total fn rwp_handoff(fd: u64, n: u64) -> u64 {
    if rh_buf == 0 || n == 0 || n > RH_BUF {
        return 1;
    }
    rwp_ctl(2, fd, 0);
    mem_st64(bufaddr(rwp_msg), 8, 0, fd);
    mem_st64(bufaddr(rwp_msg), 8, 1, n);
    if rh_write(rwp_wsock, mem_sl(bufaddr(rwp_msg), 64, 0, 16), 16) != 0 || rh_write(rwp_wsock, mem_sl(rh_buf, RH_BUF, 0, n), n) != 0 {
        return 1;
    }
    return 3;
}

// node/rpc_http.tl rh_serve's request on fd (n bytes read, its head hlen).
// With p 0 (a read worker, its head read): rwp_handoff's result when it
// asks for a WebSocket, else 0. Else its body p..p+pn: in a read worker
// handed to the follower (rwp_handoff's result) when it calls a method only
// the follower serves (rwp_main_only); else answered into rj and 0.
@span(p, pn) fn rwp_req(fd: u64, n: u64, hlen: u64, p: u64, pn: u64) -> u64 {
    if p == 0 {
        if rwp_upgrade(hlen) == 1 {
            return rwp_handoff(fd, n);
        }
        return 0;
    }
    if rwp_role == 1 && rwp_main_only(p, pn) == 1 {
        return rwp_handoff(fd, n);
    }
    rpc_handle(p, pn);
    return 0;
}

// the world seam: thin syscall wrappers a simulation world replaces
world rpc_workers_os { net: rwp_recvnum, rwp_ready, rwp_ctl; }

// A worker's hand-off (rwp_handoff, node/rpc_fw.tl fw_hand): its fd's
// number (the file table is shared) and its byte count, 16 bytes; the fd
// + 1 (0: none), the count in rwp_len.
@total fn rwp_recvnum(sock: u64) -> u64 {
    let k = 0;
    let it = 0;
    while k < 16 && it < 16 fuel 16 {
        it = it + 1;
        let room = 16 - k;
        let q = syscall6(0, sock, mem_sl(bufaddr(rwp_msg), 64, k, room), room, 0, 0, 0);
        if sk_bad(q) || q == 0 || q > room {
            return 0;
        }
        k = k + q;
    }
    mem_st64(bufaddr(rwp_len), 1, 0, mem_ld64(bufaddr(rwp_msg), 8, 1));
    return (mem_ld64(bufaddr(rwp_msg), 8, 0) & 4294967295) + 1;
}

// The follower: a handed-off request on a worker's socket, served here.
@nondeterministic("reads a request a read worker handed to the follower over their socket and serves it on the client's fd: RPC serving") fn rwp_recv(s: u64) -> u64 {
    if s >= RWP_MAX || rwp_sock[s] == 0 {
        return 0;
    }
    let sock = wsub(rwp_sock[s], 1);
    let fd1 = rwp_recvnum(sock);
    if fd1 == 0 {
        return 0;
    }
    let fd = fd1 - 1;
    let n = load64(bufaddr(rwp_len));
    if n == 0 || n > RH_BUF || rh_buf == 0 {
        syscall6(3, fd, 0, 0, 0, 0, 0);
        return 0;
    }
    let b = mem_sl(rh_buf, RH_BUF, 0, RH_BUF);
    let k = 0;
    let it = 0;
    while k < n && it < RH_BUF fuel RH_BUF {
        it = it + 1;
        let room = n - k;
        let q = syscall6(0, sock, mem_sl(b, RH_BUF, k, room), room, 0, 0, 0);
        if sk_bad(q) || q == 0 || q > room {
            syscall6(3, fd, 0, 0, 0, 0, 0);
            return 0;
        }
        k = k + q;
    }
    rh_pre = n;
    // a kept connection goes back to the workers' set for its next request
    rh_keep_ok = 1;
    let r = rh_serve_all(fd);
    rh_keep_ok = 0;
    if r == 4 {
        rwp_ctl(1, fd, RWP_ONESHOT);
    } else if r != 2 {
        syscall6(3, fd, 0, 0, 0, 0, 0);
    }
    return 1;
}

// pollfds for the workers' sockets at p; returns how many.
@total fn rwp_poll_add() -> u64 {
    let k = 0;
    let s = 0;
    while s < RWP_MAX fuel RWP_MAX {
        if rwp_sock[s] != 0 && k < RWP_MAX {
            mem_st64(bufaddr(rh_pfd), RH_PN, 2 + k, wsub(rwp_sock[s], 1) | (1 << 32));
            rwp_pidx[k] = s;
            k = k + 1;
        }
        s = s + 1;
    }
    rwp_npoll = k;
    return k;
}

fn rwp_poll_done(p: u64) -> u64 {
    let i = 0;
    while i < rwp_npoll && i < RWP_MAX fuel RWP_MAX {
        // p is rh_pfd's slot 2, where rwp_poll_add put them
        if ((mem_ld64(bufaddr(rh_pfd), RH_PN, 2 + i) >> 48) & 65535) != 0 {
            rwp_recv(rwp_pidx[i]);
        }
        i = i + 1;
    }
    rwp_reap();
    return 0;
}

// Whether fd is readable now.
@total fn rwp_ready(fd: u64) -> u64 {
    store64(bufaddr(rwp_pf), fd | (1 << 32));
    let r = syscall6(7, bufaddr(rwp_pf), 1, 0, 0, 0, 0);
    if sk_bad(r) || r == 0 {
        return 0;
    }
    return 1;
}

// The follower: workers that exited, their sockets closed (a hand-off
// they sent before exiting is served first).
@nondeterministic("reaps exited RPC workers (wait4), serves their last hand-offs and closes their sockets: worker lifecycle, outside block results") fn rwp_reap() -> u64 {
    let s = 0;
    while s < RWP_MAX fuel RWP_MAX {
        if rwp_pid[s] != 0 {
            let r = syscall6(61, rwp_pid[s], bufaddr(rwp_st), 1, 0, 0, 0);
            if r == rwp_pid[s] || (sk_bad(r) && r != wsub(0, 4)) {
                rwp_pid[s] = 0;
                let k = 0;
                while rwp_sock[s] != 0 && k < 64 && rwp_ready(wsub(rwp_sock[s], 1)) == 1 fuel 64 {
                    if rwp_recv(s) == 0 {
                        break;
                    }
                    k = k + 1;
                }
                if rwp_sock[s] != 0 {
                    syscall6(3, wsub(rwp_sock[s], 1), 0, 0, 0, 0, 0);
                }
                if rwp_wsk[s] != 0 {
                    syscall6(3, wsub(rwp_wsk[s], 1), 0, 0, 0, 0, 0);
                }
                rwp_sock[s] = 0;
                rwp_wsk[s] = 0;
                rwp_ret[s] = 0;
            }
        }
        s = s + 1;
    }
    return 0;
}

// epoll_ctl(op) of fd in the shared set with events ev (data: the fd).
@total fn rwp_ctl(op: u64, fd: u64, ev: u64) -> u64 {
    // struct epoll_event { u32 events; u64 data; } (packed)
    mem_st64(bufaddr(rwp_ev), 2, 0, ev | (fd << 32));
    mem_st64(bufaddr(rwp_ev), 2, 1, 0);
    return syscall6(233, wsub(rwp_ep, 1), op, fd, bufaddr(rwp_ev), 0, 0);
}

// In a worker: whether a fresh generation took over.
const RWP_LIVE = 8192;      // rwp_live's mapping (rwp_fresh)
@halts("unreviewed") @span(return, RWP_LIVE) fn rwp_livep() -> u64 {
    if rwp_live == 0 { exit(95); }
    return rwp_live;
}
@total fn rwp_old() -> u64 {
    if mem_ld64(rwp_livep(), RWP_LIVE / 8, 0) > rwp_mg {
        return 1;
    }
    return 0;
}

// In a worker: whether another worker waits in the shared set (so a ready
// connection there does not wait on this one).
@total fn rwp_idle() -> u64 {
    let i = 1;
    while i < RWP_MAX fuel RWP_MAX {
        if mem_ld64(rwp_livep(), RWP_LIVE / 8, 8 + 8 * (wadd(rwp_ms, i) % RWP_MAX)) != 0 {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// In a worker: requests on connection c (armed 1: a kept connection the
// set already holds) while it is held; a kept one then goes back to the
// set for any worker.
@nondeterministic("serves an RPC client connection in a read worker, polling for its next request while held, then re-arms or closes it: depends on clients") fn rwp_one(c: u64, armed: u64) -> u64 {
    let r = rh_serve_all(c);
    let t = 0;
    while r == 4 && rwp_hold == 1 && t < RWP_SPIN && rwp_old() == 0 && rwp_idle() == 1 fuel RWP_SPIN {
        t = t + 1;
        store64(bufaddr(rwp_pf), c | (1 << 32));
        if syscall6(7, bufaddr(rwp_pf), 1, RWP_HOLD, 0, 0, 0) != 1 || rwp_old() == 1 {
            break;
        }
        r = rh_serve_all(c);
    }
    if r == 4 {
        if armed == 1 {
            rwp_ctl(3, c, RWP_ONESHOT);
        } else {
            rwp_ctl(1, c, RWP_ONESHOT);
        }
        return 0;
    }
    if r == 3 {
        return 0;     // handed off: the follower owns c (rwp_handoff)
    }
    if armed == 1 {
        rwp_ctl(2, c, 0);
    }
    syscall6(3, c, 0, 0, 0, 0, 0);
    return 0;
}

// In a worker: take ready connections from the shared set and answer them
// until a fresh generation took over (or the follower is gone). A connection
// it accepts is answered at once only when its request is already here;
// otherwise it goes into the set (one-shot) until it is readable, since a
// client that opens connections ahead (txgen's pool, up to --max-concurrent)
// would hold the worker in rh_serve's read for the 5 s receive timeout per
// idle connection while every other client waits.
// armed: its death signal (imp_pdeath: it dies with the follower, at once
// when the follower died before the prctl), made after the clone (#518)
@nondeterministic("an RPC read worker's loop: epoll wait on the shared listener set, accept, the parent check: serves clients") fn rwp_child(armed: PdArmed) -> ! {
    n_out = 0;
    rwp_role = 1;
    let lfd = wsub(rh_lfd, 1);
    let lfd2 = 4294967295;
    if rh_lfd2 != 0 {
        lfd2 = rh_lfd2 - 1;
    }
    let ev = bufaddr(rwp_wev);
    let iw = 8 + 8 * (rwp_ms % RWP_MAX);    // its idle word (rwp_idle)
    let t = 0;
    while t < RWP_SPIN fuel RWP_SPIN {
        t = t + 1;
        mem_st64(rwp_livep(), RWP_LIVE / 8, iw, 1);
        let r = syscall6(232, wsub(rwp_ep, 1), ev, 1, 50, 0, 0);
        mem_st64(rwp_livep(), RWP_LIVE / 8, iw, 0);
        let fd = 0;
        if r == 1 {
            // struct epoll_event { u32 events; u64 data; }: the data's low word
            fd = rwp_wev[4] | (rwp_wev[5] << 8) | (rwp_wev[6] << 16) | (rwp_wev[7] << 24);
        }
        if rwp_old() == 1 || (r != 1 && syscall6(110, 0, 0, 0, 0, 0, 0) != rwp_ppid) {
            // retired: an event taken goes back for the next generation
            if r == 1 && fd != lfd && fd != lfd2 {
                rwp_ctl(3, fd, RWP_ONESHOT);
            }
            exit(0);
        }
        if r == 1 {
            if fd == lfd || fd == lfd2 {
                let c = syscall6(43, fd, 0, 0, 0, 0, 0);
                if sk_bad(c) == 0 {
                    if rwp_ready(c) == 1 { rwp_one(c, 0); } else { rwp_ctl(1, c, RWP_ONESHOT); }
                }
            } else {
                rwp_one(fd, 1);
            }
        }
    }
    exit(0);   // never: RWP_SPIN events
    return 0;
}

// The follower, about to wait for input: a fresh generation when the head
// moved, then the live one retired; timed for the summary line.
var rwp_gens: u64;
var rwp_warm_ns: u64;
var rwp_fork_ns: u64;
var rwp_fork_max: u64;
@nondeterministic("forks a fresh generation of RPC workers (socketpair, epoll, eventfd, clone, sched_getaffinity for the core count) and times it with the clock for metrics: RPC serving, outside block results") fn rwp_fresh() -> u64 {
    if rwp_n == 0 || rh_lfd == 0 || (rwp_front == 0 && rwp_gen == wadd(rpc_n_blocks, 1)) || (rwp_front == 1 && rwp_gen != 0) {
        return 0;
    }
    let t0 = rjc_now();
    if rwp_front == 0 {
        rjc_warm();
    }
    let t1 = rjc_now();
    rwp_warm_ns = wadd(rwp_warm_ns, wsub(t1, t0));
    if rwp_ep == 0 {
        // non-blocking: a worker that loses an accept goes back to the set
        syscall6(72, wsub(rh_lfd, 1), 4, 2048, 0, 0, 0);
        if rh_lfd2 != 0 {
            syscall6(72, wsub(rh_lfd2, 1), 4, 2048, 0, 0, 0);
        }
        // the answers the workers share (node/rpc_memo.tl) and the live
        // generation, mapped before any clone
        // (the front workers' ring: node/rpc_fw.tl rfr_start)
        if rwp_front == 0 {
            rjm_init();
        }
        rwp_live = nd_mmap_shared(RWP_LIVE);   // halts when the mapping fails
        // the CPUs this process may run on (lib/layout.tl)
        if wmul(2, rwp_n) <= ly_cpus() {
            rwp_hold = 1;
        }
        let e = syscall6(291, 0, 0, 0, 0, 0, 0);
        if sk_bad(e) {
            return 1;
        }
        rwp_ep = wadd(e, 1);
        rwp_ctl(1, wsub(rh_lfd, 1), 1);
        if rh_lfd2 != 0 {
            rwp_ctl(1, wsub(rh_lfd2, 1), 1);
        }
    }
    rwp_reap();
    flush();
    let me = syscall6(39, 0, 0, 0, 0, 0, 0);
    rwp_seq = wadd(rwp_seq, 1);
    let g = rwp_seq;
    let k = 0;
    while k < rwp_n && k < RWP_MAX fuel RWP_MAX {
        let s = 0;
        while s < RWP_MAX && rwp_pid[s] != 0 fuel RWP_MAX {
            s = s + 1;
        }
        if s == RWP_MAX {
            break;
        }
        if sk_bad(syscall6(53, 1, 1, 0, bufaddr(rwp_fds), 0, 0)) {
            break;
        }
        let a = load64(bufaddr(rwp_fds)) & 4294967295;
        let b = load64(bufaddr(rwp_fds)) >> 32;
        // a front worker's own epoll set and eventfd (EFD_NONBLOCK)
        if rwp_front == 1 {
            let pe = syscall6(291, 0, 0, 0, 0, 0, 0);
            let ef = syscall6(290, 0, 2048, 0, 0, 0, 0);
            if s >= FW_MAX || sk_bad(pe) || sk_bad(ef) {
                syscall6(3, a, 0, 0, 0, 0, 0);
                syscall6(3, b, 0, 0, 0, 0, 0);
                break;
            }
            fw_pep[s] = wadd(pe, 1);
            fw_efd[s] = wadd(ef, 1);
        }
        // clone(CLONE_FILES | SIGCHLD): copy-on-write memory, one file table
        let pid = syscall6(56, RWP_CLONE, 0, 0, 0, 0, 0);
        if pid == 0 {
            ly_child();
            rwp_wsock = b;
            rwp_ppid = me;
            rwp_mg = g;
            rwp_ms = s;
            rjm_me = s;    // node/rpc_memo.tl: the slot's partition
            // a front worker forks before the node set up its generated
            // code (exec/pc_jit.tl): its recoveries and hashes build their own
            if rwp_front == 1 {
                pc_jit_init();
                n_out = 0;
                rwp_role = 1;
                fw_child(imp_pdeath(rwp_ppid));
            }
            rwp_child(imp_pdeath(rwp_ppid));
        }
        if sk_bad(pid) {
            syscall6(3, a, 0, 0, 0, 0, 0);
            syscall6(3, b, 0, 0, 0, 0, 0);
            break;
        }
        rwp_sock[s] = a + 1;
        rwp_wsk[s] = b + 1;
        rwp_pid[s] = pid;
        rwp_ret[s] = 0;
        rwp_sgen[s] = g;
        k = k + 1;
    }
    // the fresh generation answers from here on: retire the rest
    if k > 0 {
        mem_st64(rwp_livep(), RWP_LIVE / 8, 0, g);
        let s2 = 0;
        while s2 < RWP_MAX fuel RWP_MAX {
            if rwp_pid[s2] != 0 && rwp_sgen[s2] != g {
                rwp_ret[s2] = 1;
            }
            s2 = s2 + 1;
        }
    }
    rwp_gen = wadd(rpc_n_blocks, 1);
    let df = wsub(rjc_now(), t1);
    rwp_gens = wadd(rwp_gens, 1);
    rwp_fork_ns = wadd(rwp_fork_ns, df);
    if df > rwp_fork_max {
        rwp_fork_max = df;
    }
    return 0;
}

// ---- front workers ---------------------------------------------------------

// Answering (rfr_ph 2): the next staged call's answer from the validator.
fn rfr_reply() -> u64 {
    let e2 = rfr_ent(rwp_ms, wadd(rfr_base, rfr_k));
    rfr_k = wadd(rfr_k, 1);
    if load64(e2 + 72) == 0 {
        return rj_hex(e2 + 16, 32);
    }
    let en = load64(e2 + 96) % 4097;   // at most RFR_EDATA - RFR_EMSG, as the validator writes it
    rpc_fail_buf(load64(e2 + 80), load64(e2 + 88), mem_sl(e2, RFR_ES, RFR_EMSG, en), en);
    if load64(e2 + 104) == 1 {
        rpc_set_data(e2 + RFR_EDATA, load64(e2 + 120));
        rpc_edata_str = load64(e2 + 112);
    }
    return 1;
}

// The validator (node/val_rpc.tl, node/spv.tl): k front workers
// (node/rpc_fw.tl) on the listener, FW_MAX at most: how many (0: none, the
// validator serves its RPC itself).
fn rfr_start(k: u64) -> u64 {
    if k == 0 || rh_lfd == 0 || rwp_n != 0 {
        return 0;
    }
    fw_map();
    rwp_front = 1;
    rwp_n = k;
    if k > FW_MAX {
        rwp_n = FW_MAX;
    }
    rwp_fresh();
    if rwp_gen == 0 || fw_ring == 0 {
        rwp_front = 0;
        rwp_n = 0;
        return 0;
    }
    return rwp_n;
}

unitless rwp_ms "a worker's own slot index ('my slot'), not milliseconds";
