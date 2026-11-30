// Asynchronous state roots: block N+1 executes while block N's root is
// computed on another core. Prefix ta_. Build after store/state.tl (it
// reads state.tl's dirty lists and applies records with st_delta_acct /
// st_delta_slot); follower builds without the full state link
// store/trie_async_stub.tl instead.
//
// ta_start() forks a root verifier from the executor, sharing the state so
// far copy on write (both start from the same tables and tries). The
// executor then never touches its tries: after each committed block,
// ta_ship(num, root32) moves that block's dirty account and slot records
// (state.tl st_da / st_ds: every record the block wrote, reverted writes
// included, with its value now) into a buffer as plain keys and values,
// clears their dirty marks, and sends the verifier a 16-byte token (where,
// how many bytes) once TA_FLUSH bytes are pending, so it takes many blocks
// per wakeup (a batch of K blocks, every one of them still checked). The
// buffer is a ring both share (ta_room): the verifier reads the records in
// place and publishes how far it has taken them, so the committer copies
// each record once and never through a pipe (a pipe's write(2) of a
// block's ~13 MB cost it ~1.5 s of a 16 s replay, with bigger pipes more). The verifier applies each
// block's records to its own copy (st_delta_*, which mark them dirty
// there), computes the state root with state.tl's incremental root (the
// same st_sync and batched hashing as a synchronous replay) and compares it
// with the block's header root, one block at a time, in order. Tries are
// canonical, so the verifier's root after block N depends only on the
// key/value set after N, which is the executor's. Its counts land in a
// shared page; ta_finish() flushes, waits for it and returns them
// (ta_checked, ta_bad, ta_first_bad). At the first bad root the verifier
// stops; the executor ignores SIGPIPE, so its later writes just fail.
//
// Message per block: number u64, accounts u64, slots u64, 0 u64, header
// state root 32; per account: address 32 (zero padded), exists u64, nonce
// u64, balance 32, code hash 32, config commitment 32, trie key 32; per
// slot: address 32, slot 32, value 32, trie key 32, the account's trie
// key's first 8 bytes. With the receipts staged (node/import.tl imp_rq), a
// receipts message goes to the receipts verifier: the header's receipts
// root 32 and logs bloom 256, the count u64, 0 u64, and node/import.tl's
// entries; it checks their trie root and the OR of their blooms
// (imp_rq_roots) against the header's, so the executor neither hashes nor
// blooms a receipt either.
// ta_canary (tests only): 1 flips a bit of a record in the message (the
// last slot value, or else the first account's balance, of the first block
// from the 5th shipped on that wrote any), 2 a bit of the 5th block's header
// root, 3 of its receipts root, 4 of its bloom; the verifier must report
// each as a bad block (bad 1 the state root, 2 the receipts root, 3 the
// bloom).

@deterministic;

const TA_HDR = 64;
const TA_ACC = 176;
const TA_SLOT = 136;
const TA_CAP = 268435456;     // buffer (huge pages asked for, populated at its map)
const TA_FLUSH = 262144;      // executor: write once this much is buffered
// TL_TA_HOLD=1: node/import.tl ta_hold
const TA_RQH = 304;           // receipts section head: receipts root, bloom, count, 0
var ta_rq_root: RcptRoot;          // executor, before ta_ship: the block header's receipts root
var ta_rq_bloom: u64;         // and its logs bloom (with node/import.tl imp_rq_on)

var ta_on: u64;
var ta_canary: u64;
var ta_fd: u64;
var ta_pid: u64;
var ta_buf: u64;
var ta_n: u64;
var ta_shm: u64;              // shared page: checked, bad, first bad
var ta_shipped: u64;
// 1 once any block's dirty marks went to the verifier (set by the caller of
// ta_ship): the executor's own tries are stale from then on, also after
// ta_finish (#428); never cleared
var ta_stale: u64;
var ta_checked: u64;
var ta_bad: u64;
var ta_first_bad: u64;
var ta_tmp: u64;
var ta_wr_us: u64;            // executor: wall time in the pipe's write(2) (the verifier behind)
var ta_vbusy_us: u64;         // verifier: time applying records and checking roots (from its shared page)
var ta_vidle_us: u64;         // verifier: time waiting for the next block's bytes
// The receipts verifier: the receipts roots and blooms are checked by a
// second process of their own, fed through its own ring and pipe, so the
// state verifier does state work only.
const TA_RHDR = 16;           // receipts message: number u64, bytes u64, then the receipts section
var ta_rsp: u64;              // 1: the receipts verifier runs
var ta_rfd: u64;
var ta_rpid: u64;
var ta_rbuf: u64;
var ta_rn: u64;
var ta_rshipped: u64;
var ta_rbusy_us: u64;         // receipts verifier: time checking (from the shared page)
var ta_pfa: u64;               // ta_apply's scratch
// The rings, by channel (0 the state's, 1 the receipts'): the bytes up to
// which tokens went, the linear position of the ring's start (TA_CAP a lap)
// and of the last lap's unused end; the reader publishes the linear end of
// what it took in the shared page (offset 112 + 8 * channel).
var ta_f: [u64; 2];
var ta_wl: [u64; 2];
var ta_gap: [u64; 2];
var ta_cp: u64;               // reader: the next message
var ta_cl: u64;               // reader: its linear position
var ta_cn: u64;               // reader: its token's bytes from there
var ta_cz: u64;               // reader: the bytes of the message at ta_cp, once used
var ta_tk: [u8; 16];          // writer: a token (position, bytes)

// The channel to the forked root verifiers (pipes and a shared page, so
// spawn): ta_write_all writes until done, ta_take reads one 16-byte token,
// ta_await polls the pipe, pv_wait waits on a shared progress word
// (sched_yield, nanosleep, wait4 WNOHANG); clock: pv_now reads the
// monotonic clock for its spin budget.
world trie_async_os { spawn: ta_write_all, ta_take, ta_await, pv_wait; clock: pv_now; }

@trusted("raw write(2) loop of n bytes from a caller buffer at p") fn ta_write_all(fd: u64, p: u64, n: u64) -> u64 {
    let t0 = imp_now_us();
    if ta_rsp == 1 && fd == ta_rfd {
        cr_wk(CR_BLOCK, CR_RSLOT);
    } else {
        cr_wk(CR_BLOCK, CR_VSLOT);
    }
    while n > 0 fuel 1099511627776 {
        let r = syscall6(1, fd, p, n, 0, 0, 0);
        if r == wsub(0, 4) {
            r = 0;
        } else if slt(r, 0) == 1 {
            ta_wr_us = ta_wr_us + (imp_now_us() - t0);
            cr_resume();
            return 1;
        }
        p = p + r;
        n = n - r;
    }
    ta_wr_us = ta_wr_us + (imp_now_us() - t0);
    cr_resume();
    return 0;
}

// Reader of channel c (0 the state's, 1 the receipts') on pipe fd: first
// the last message's ta_cz bytes go back to the writer (their end published
// in the shared page), then 0 with the next message at ta_cp (ta_cn >= min
// bytes of its token from there), 1 at EOF or an error.
@trusted("read(2) of a 16-byte token into ta_tmp, bounded to the ring; a shared-page store") fn ta_take(c: u64, fd: u64, buf: u64, min: u64) -> u64 {
    ta_cl = ta_cl + ta_cz;
    ta_cn = ta_cn - ta_cz;
    ta_cz = 0;
    store64(ta_shm + 112 + 8 * c, ta_cl);
    let n = 0;
    while ta_cn == 0 && n < 16 fuel 1099511627776 {
        cr_wk(CR_BLOCK, 0);
        let r = syscall6(0, fd, ta_tmp + 32 + n, 16 - n, 0, 0, 0);
        cr_resume();
        if r == wsub(0, 4) {
            r = 0;
        } else if slt(r, 0) == 1 || r == 0 {
            return 1;
        }
        n = n + r;
        if n == 16 {
            ta_cl = load64(ta_tmp + 32);
            ta_cn = load64(ta_tmp + 40);
        }
    }
    if ta_cn < min || ta_cn > TA_CAP || (ta_cl & (TA_CAP - 1)) + ta_cn > TA_CAP {
        exit(46);
    }
    ta_cp = buf + (ta_cl & (TA_CAP - 1));
    return 0;
}

// Blocks until the pipe has a byte or is closed (poll(2), no timeout); 1 on
// an error.
fn ta_await() -> u64 {
    if ta_tmp == 0 {
        return 1;
    }
    let pfd = ta_tmp + 96;
    // fd, events POLLIN, revents 0
    store64(pfd, ta_fd | (1 << 32));
    let r = syscall6(7, pfd, 1, 4294967295, 0, 0, 0);
    let k = 0;
    while r == wsub(0, 4) && k < 1048576 fuel 1048576 {
        r = syscall6(7, pfd, 1, 4294967295, 0, 0, 0);
        k = k + 1;
    }
    if slt(r, 0) == 1 {
        return 1;
    }
    return 0;
}

// The verifier: reads blocks until EOF, checks each one's root; exits.
@trusted("verifier child: raw loads of the records ta_take finds in the ring, bounded by its token before use; shared-page stores; exits") fn ta_verify() -> ! {
    // the helpers fork once the first block is in the pipe, so they inherit
    // the CPUs the executor pinned the verifier to after ta_start
    // (exec/par_ahead.tl pax_dpin)
    if ta_nw > 1 && ta_await() == 0 && pv_setup() == 0 {
        pv_verify();
    }
    ta_nw = 1;
    let root = ta_tmp;
    let want = ta_tmp + 64;
    let t0 = pv_now();
    while ta_take(0, ta_fd, ta_buf, TA_HDR) == 0 fuel 1099511627776 {
        let m = ta_cp;
        let num = load64(m);
        let na = load64(m + 8);
        let ns = load64(m + 16);
        st_cp32(want, m + 32);
        if na > TA_CAP / TA_ACC || ns > TA_CAP / TA_SLOT || TA_HDR + TA_ACC * na + TA_SLOT * ns > ta_cn {
            exit(46);
        }
        cr_ev(CR_VAPPLY, num);
        let t1 = pv_now();
        ta_apply(m + TA_HDR, na, ns, 0);
        ta_idle_us = ta_idle_us + t1 - t0;
        cr_ev(CR_VROOT, num);
        cr_slowdown();
        state_root(root);
        t0 = pv_now();
        ta_root_us = ta_root_us + t0 - t1;
        if t0 - t1 > ta_max_us {
            ta_max_us = t0 - t1;
        }
        if st_eq(root, want, 32) == 0 {
            store64(ta_shm + 8, 1);
            store64(ta_shm + 16, num);
            pv_stats();
            exit(45);
        }
        ta_cz = TA_HDR + TA_ACC * na + TA_SLOT * ns;
        store64(ta_shm, load64(ta_shm) + 1);
    }
    pv_stats();
    exit(0);
    return 0;
}

// The receipts verifier's loop (child): each block's receipts root and
// bloom against its header's, in order; at the first bad one its code (2
// the root, 3 the bloom) and block go to the shared page (offsets 40, 48)
// and it stops; checked blocks at 56, busy microseconds at 64.
@trusted("receipts verifier child: raw loads of the messages ta_take finds in the ring, bounded by its token before use; shared-page stores; exits") fn ta_rverify() -> ! {
    let root = ta_tmp;
    let bl = ta_tmp + 128;
    while ta_take(1, ta_rfd, ta_rbuf, TA_RHDR) == 0 fuel 1099511627776 {
        let num = load64(ta_cp);
        let rq = load64(ta_cp + 8);
        if rq > TA_CAP || rq < TA_RQH || TA_RHDR + rq > ta_cn {
            exit(46);
        }
        cr_ev(CR_RWORK, num);
        let t1 = imp_now_us();
        let p = ta_cp + TA_RHDR;
        if imp_rq_roots(p + TA_RQH, load64(p + 288), root, bl) != 0 || st_eq(root, p, 32) == 0 {
            store64(ta_shm + 40, 2);
            store64(ta_shm + 48, num);
            exit(45);
        }
        if st_eq(bl, p + 32, 256) == 0 {
            store64(ta_shm + 40, 3);
            store64(ta_shm + 48, num);
            exit(45);
        }
        ta_cz = TA_RHDR + rq;
        store64(ta_shm + 64, load64(ta_shm + 64) + (imp_now_us() - t1));
        store64(ta_shm + 56, load64(ta_shm + 56) + 1);
    }
    cr_ev(CR_END, 0);
    exit(0);
    return 0;
}

// Forks the verifier (call with no block open, after flush()); 1 when the
// pipe or fork failed (nothing changed: roots stay synchronous).
@nondeterministic("maps the rings and shared page and forks the state and receipts root verifiers (mmap, sigaction, pipe2, fork inline); the executor's roots and blocks do not depend on them, they only check its roots") @trusted("mmap of the rings and the shared page, sigaction, pipe2, fork; the child runs ta_verify and exits") fn ta_start() -> u64 {
    if ta_on == 1 {
        return 0;
    }
    if ta_buf == 0 {
        // MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE, then MADV_HUGEPAGE and MADV_POPULATE_WRITE (node/hex.tl ND_HUGE): the ring the verifier reads
        let b = syscall6(9, 0, TA_CAP, 3, 0x4021, wsub(0, 1), 0);
        if slt(b, 0) == 1 { return 1; } ta_buf = b;
        syscall6(28, ta_buf, TA_CAP, 14, 0, 0, 0);
        syscall6(28, ta_buf, TA_CAP, 23, 0, 0, 0);
        ta_tmp = arena_alloc(384);
        // TL_ROOTCOPY (default 1): the root processes copy the trie nodes
        // they change instead of writing the pages they share (store/
        // mpt_mem.tl mm_cow_mark); 0 writes them in place
        ta_rcopy = imp_env(bufaddr(ta_k_rc), 12, 1);
        pv_ts = ta_tmp + 96;
        // MAP_SHARED | MAP_ANONYMOUS
        let m = syscall6(9, 0, 4096, 3, 0x21, wsub(0, 1), 0);
        if slt(m, 0) == 1 {
            return 1;
        }
        ta_shm = m;
    }
    let z = 0;
    while z < 128 fuel 16 {
        store64(ta_shm + z, 0);
        z = z + 8;
    }
    ta_wr_us = 0;
    // SIGPIPE ignored: a verifier that stopped makes writes fail, not kill
    let act = ta_tmp;
    store64(act, 1);
    store64(act + 8, 0);
    store64(act + 16, 0);
    store64(act + 24, 0);
    syscall6(13, 13, act, 0, 8, 0, 0);
    let fds = ta_tmp + 64;
    store64(fds, 0);
    // pipe2(O_CLOEXEC)
    if syscall6(293, fds, 0x80000, 0, 0, 0, 0) != 0 {
        return 1;
    }
    let rfd = load64(fds) & 0xffffffff;
    let wfd = load64(fds) >> 32;
    // F_SETPIPE_SZ 1 MiB (best effort: the default 64 KiB also works)
    syscall6(72, wfd, 1031, 1048576, 0, 0, 0);
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if slt(pid, 0) == 1 {
        syscall6(3, rfd, 0, 0, 0, 0, 0);
        syscall6(3, wfd, 0, 0, 0, 0, 0);
        return 1;
    }
    if pid == 0 {
        cr_self(CR_VSLOT);
        syscall6(3, wfd, 0, 0, 0, 0, 0);
        ta_fd = rfd;
        if ta_rcopy == 1 {
            mm_cow_mark();
        }
        ta_verify();
    }
    syscall6(3, rfd, 0, 0, 0, 0, 0);
    ta_fd = wfd;
    ta_pid = pid;
    ta_n = 0;
    ta_shipped = 0;
    ta_rsp = 0;
    ta_rpid = 0;
    ta_rn = 0;
    ta_f[0] = 0;
    ta_f[1] = 0;
    ta_wl[0] = 0;
    ta_wl[1] = 0;
    ta_gap[0] = 1;
    ta_gap[1] = 1;
    ta_rshipped = 0;
    ta_on = 1;
    if imp_rq_dis != 0 {
        // the receipts verifier: forked after the state verifier, so only it
        // holds the state pipe's write end, which it closes; without it the
        // committer checks the receipts (imp_rq_start)
        imp_rq_dis = 0;
        if ta_rbuf == 0 {
            ta_rbuf = syscall6(9, 0, TA_CAP, 3, 0x4021, wsub(0, 1), 0);
            if slt(ta_rbuf, 0) == 0 { syscall6(28, ta_rbuf, TA_CAP, 14, 0, 0, 0); syscall6(28, ta_rbuf, TA_CAP, 23, 0, 0, 0); }
        }
        store64(fds, 0);
        if slt(ta_rbuf, 0) == 0 && syscall6(293, fds, 0x80000, 0, 0, 0, 0) == 0 {
            let rr = load64(fds) & 0xffffffff;
            let rw = load64(fds) >> 32;
            syscall6(72, rw, 1031, 1048576, 0, 0, 0);
            let rp = syscall6(57, 0, 0, 0, 0, 0, 0);
            if rp == 0 {
                cr_self(CR_RSLOT);
                syscall6(3, rw, 0, 0, 0, 0, 0);
                syscall6(3, ta_fd, 0, 0, 0, 0, 0);
                ta_rfd = rr;
                ta_rverify();
            }
            syscall6(3, rr, 0, 0, 0, 0, 0);
            if slt(rp, 0) == 1 {
                syscall6(3, rw, 0, 0, 0, 0, 0);
            } else {
                ta_rfd = rw;
                ta_rpid = rp;
                ta_rsp = 1;
                imp_rq_dis = 1;
            }
        }
    }
    return 0;
}

// Each ring's bytes since its last token to its reader, as a token.
@total fn ta_flush() -> u64 {
    if ta_n != ta_f[0] {
        ta_tok(ta_fd, wadd(ta_wl[0], ta_f[0]), wsub(ta_n, ta_f[0]));
        ta_f[0] = ta_n;
    }
    if ta_rn != ta_f[1] {
        ta_tok(ta_rfd, wadd(ta_wl[1], ta_f[1]), wsub(ta_rn, ta_f[1]));
        ta_f[1] = ta_rn;
    }
    return 0;
}

@total fn ta_tok(fd: u64, at: u64, n: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        ta_tk[i] = (at >> (8 * i)) & 255;
        ta_tk[8 + i] = (n >> (8 * i)) & 255;
        i = i + 1;
    }
    return ta_write_all(fd, bufaddr(ta_tk), 16);
}

// The offset of channel c's ring to write need bytes at, n the next free
// one: the ring's start (a new lap, after flushing) when they do not fit
// before its end or the reader took everything; first waits until the
// reader took the bytes they would overwrite, unless it is gone.
@nondeterministic("waits (poll, sched_yield inline) until the forked verifier has read the ring bytes about to be overwritten; the offset it returns depends only on the ring positions") @trusted("poll(2) of the pipe's write end in ta_tmp; a load of the shared page") fn ta_room(c: u64, n: u64, need: u64) -> u64 {
    let rd = ta_shm + 112 + 8 * c;
    if n + need > TA_CAP || (n > 0 && n == ta_f[c] && load64(rd) == ta_wl[c] + n) {
        ta_flush();
        ta_gap[c] = ta_wl[c] + n;
        ta_wl[c] = ta_wl[c] + TA_CAP;
        ta_f[c] = 0;
        n = 0;
    }
    let fd = ta_fd;
    if c == 1 {
        fd = ta_rfd;
    }
    let t0 = imp_now_us();
    let r = load64(rd);
    while ta_wl[c] + n + need > TA_CAP + r && r != ta_gap[c] fuel 1099511627776 {
        // POLLERR: the reader is gone, so nobody reads the bytes
        store64(ta_tmp + 48, fd);
        if syscall6(7, ta_tmp + 48, 1, 0, 0, 0, 0) == 1 {
            return n;
        }
        syscall6(24, 0, 0, 0, 0, 0, 0);
        r = load64(rd);
    }
    ta_wr_us = ta_wr_us + (imp_now_us() - t0);
    return n;
}

// ta_ship's next entry index after i, the entry just written ending at p:
// the ring's lines 1 KB past p asked for first, so its stores (lines last
// read by the verifier, a lap ago) do not each wait on their own fetch.
@total fn ta_next(i: u64, p: u64) -> u64 {
    prefetch(wadd(p, 1024));
    prefetch(wadd(p, 1088));
    prefetch(wadd(p, 1152));
    return wadd(i, 1);
}

// After a committed block (executor): its dirty records to the verifier,
// with the header's state root root32, and its staged receipts with
// ta_rq_root and ta_rq_bloom; clears the dirty lists and the staging.
@trusted("raw stores of dirty records and receipts into the rings; halts (exit 83) past TA_CAP") fn ta_ship(num: u64, root32: StateRoot) -> u64 {
    let crs = cr_ev(CR_SHIP, 0);
    // the block's staged receipts (node/import.tl imp_rq_on): the header's
    // receipts root and bloom, the count, the entries
    // (staged only while the receipts verifier runs: ta_start)
    let rq = 0;
    if imp_rq_on == 1 {
        rq = TA_RQH + imp_rq_n;
        if ta_rsp == 0 || TA_RHDR + rq > TA_CAP {
            exit(83);
        }
        ta_rn = ta_room(1, ta_rn, TA_RHDR + rq);
    }
    let need = TA_HDR + TA_ACC * st_dan + TA_SLOT * st_dsn;
    if need > TA_CAP {
        exit(83);
    }
    ta_n = ta_room(0, ta_n, need);
    let h = ta_buf + ta_n;
    store64(h, num);
    store64(h + 8, st_dan);
    store64(h + 16, st_dsn);
    store64(h + 24, 0);
    st_cp32(h + 32, root32);
    let p = h + TA_HDR;
    let i = 0;
    while i < st_dan fuel 1099511627776 {
        let a = load64(st_da + 8 * i);
        store64(a + ST_A_DIRTY, 0);
        st_cp32(p, a + ST_A_ADDR);
        store64(p + 32, load64(a + ST_A_EXISTS));
        store64(p + 40, load64(a + ST_A_NONCE));
        st_cp32(p + 48, a + ST_A_BAL);
        st_cp32(p + 80, a + ST_A_CH);
        st_cp32(p + 112, a + ST_A_CC);
        st_cp32(p + 144, a + ST_A_HKEY);
        p = p + TA_ACC;
        i = ta_next(i, p);
    }
    i = 0;
    while i < st_dsn fuel 1099511627776 {
        let s = load64(st_ds + 8 * i);
        store64(s + ST_S_DIRTY, 0);
        st_cp32(p, load64(s + ST_S_ACCT) + ST_A_ADDR);
        st_cp32(p + 32, s + ST_S_RAW);
        st_cp32(p + 64, s + ST_S_VAL);
        st_cp32(p + 96, s + ST_S_HSLOT);
        store64(p + 128, load64(load64(s + ST_S_ACCT) + ST_A_HKEY));
        p = p + TA_SLOT;
        i = ta_next(i, p);
    }
    ta_shipped = ta_shipped + 1;
    if ta_canary == 2 && ta_shipped == 5 {
        store8(h + 32, load8(h + 32) ^ 1);
    }
    if ta_canary == 1 && ta_shipped >= 5 && st_dsn + st_dan > 0 {
        ta_canary = 0;
        if st_dsn > 0 {
            store8(p - TA_SLOT + 95, load8(p - TA_SLOT + 95) ^ 1);
        } else {
            store8(h + TA_HDR + 79, load8(h + TA_HDR + 79) ^ 1);
        }
    }
    if rq != 0 {
        let q = ta_rbuf + ta_rn;
        store64(q, num);
        store64(q + 8, rq);
        q = q + TA_RHDR;
        st_cp32(q, ta_rq_root);
        mem_copy(q + 32, ta_rq_bloom, 256);
        store64(q + 288, imp_rq_cnt);
        store64(q + 296, 0);
        mem_copy(q + TA_RQH, imp_rq_buf, imp_rq_n);
        if ta_canary == 3 && ta_shipped == 5 {
            store8(q, load8(q) ^ 1);
        }
        if ta_canary == 4 && ta_shipped == 5 {
            store8(q + 33, load8(q + 33) ^ 1);
        }
        ta_rn = ta_rn + TA_RHDR + rq;
        ta_rshipped = ta_rshipped + 1;
        imp_rq_n = 0;
        imp_rq_cnt = 0;
    }
    st_dan = 0;
    st_dsn = 0;
    ta_n = p - ta_buf;
    if ta_hold == 0 && (ta_n - ta_f[0] >= TA_FLUSH || ta_rn - ta_f[1] >= TA_FLUSH) {
        ta_flush();
    }
    cr_back(crs);
    return 0;
}

// The end (executor): the rest to the verifier, then its counts; returns
// ta_bad, 0 when every shipped block's root was checked and matched.
@nondeterministic("closes the verifier pipes and reaps the forked root verifiers (close, wait4 inline), then reads their counts from the shared page") @trusted("close and wait4 on the verifier, raw loads of the shared page") fn ta_finish() -> u64 {
    if ta_on == 0 {
        return 0;
    }
    ta_flush();
    syscall6(3, ta_fd, 0, 0, 0, 0, 0);
    if ta_rsp == 1 {
        syscall6(3, ta_rfd, 0, 0, 0, 0, 0);
    }
    let st = ta_tmp;
    store64(st, 0);
    cr_wk(CR_BLOCK, CR_VSLOT);
    let r = syscall6(61, ta_pid, st, 0, 0, 0, 0);
    while r == wsub(0, 4) fuel 1048576 {
        r = syscall6(61, ta_pid, st, 0, 0, 0, 0);
    }
    let st2 = ta_tmp + 8;
    store64(st2, 0);
    if ta_rsp == 1 {
        cr_wk(CR_BLOCK, CR_RSLOT);
        r = syscall6(61, ta_rpid, st2, 0, 0, 0, 0);
        while r == wsub(0, 4) fuel 1048576 {
            r = syscall6(61, ta_rpid, st2, 0, 0, 0, 0);
        }
    }
    cr_resume();
    ta_on = 0;
    imp_rq = 0;
    ta_checked = load64(ta_shm);
    ta_bad = load64(ta_shm + 8);
    ta_first_bad = load64(ta_shm + 16);
    ta_root_us = load64(ta_shm + 72);
    ta_idle_us = load64(ta_shm + 80);
    ta_max_us = load64(ta_shm + 88);
    ta_nw = load64(ta_shm + 96);
    ta_nbig = load64(ta_shm + 104);
    ta_vbusy_us = ta_root_us;
    ta_vidle_us = ta_idle_us;
    if ta_bad == 0 && (ta_checked != ta_shipped || (load64(st) & 65535) != 0) {
        ta_bad = 1;
    }
    if ta_rsp == 1 {
        // merged as one verifier would have: the first bad block of either,
        // and checked counts the blocks before it (a block shipped without
        // receipts counts as checked by the receipts verifier)
        ta_rsp = 0;
        let rb = load64(ta_shm + 40);
        let rf = load64(ta_shm + 48);
        let rc = load64(ta_shm + 56) + (ta_shipped - ta_rshipped);
        ta_rbusy_us = load64(ta_shm + 64);
        if rb != 0 && (ta_bad == 0 || rf < ta_first_bad) {
            ta_bad = rb;
            ta_first_bad = rf;
        }
        if ta_bad == 0 && (rc != ta_shipped || (load64(st2) & 65535) != 0) {
            ta_bad = 2;
        }
        if rc < ta_checked {
            ta_checked = rc;
        }
    }
    return ta_bad;
}

// A block's na account and ns slot records at p0 into this process's tables
// (st_delta_*), 64 at a time: first the table cells their keys hash to and
// then the records in those cells are asked for (prefetches: mpt_mem.tl's
// mm_pf_code stub, 4 lines each), so the probes' misses overlap; the
// tables end the same as applying them one by one. With part 1 (a split
// root's process) only this process's records: an account record whose
// key's first nibble it owns, a slot record whose subtrie it owns (a big
// account's (account, slot nibble) child, or else the account's), and for
// any other slot of an account it owns, only the account's dirty mark (its
// leaf takes the new storage root). Slot records carry their trie key, so
// a new record is not hashed again. Exits 47 on a full slab.
const TA_PFB = 64;
@trusted("raw loads of the message records (bounded by the reader) and of table cells; prefetch calls") fn ta_apply(p0: u64, na: u64, ns: u64, part: u64) -> u64 {
    if ta_pfa == 0 {
        ta_pfa = mmap(16 * TA_PFB + 64);
    }
    let i = 0;
    while i < na fuel 1099511627776 {
        let e = i + TA_PFB;
        if e > na {
            e = na;
        }
        let j = i;
        while j < e fuel TA_PFB {
            let p = p0 + TA_ACC * j;
            let h = 0;
            if part == 0 || pv_own_acct(load8(p + 144) >> 4) == pv_w {
                h = (st_hidx(p, 32) & (st_acap - 1)) + 1;
                let c = st_acell(h - 1);
                if mm_pf_code != 0 && c != 0 {
                    call2(mm_pf_code, c, 0);
                }
            }
            store64(ta_pfa + 8 * (j - i), h);
            j = j + 1;
        }
        if mm_pf_code != 0 {
            j = i;
            while j < e fuel TA_PFB {
                let h = load64(ta_pfa + 8 * (j - i));
                if h != 0 {
                    let r = st_aent(h - 1);
                    if r != 0 {
                        call2(mm_pf_code, r, 0);
                    }
                }
                j = j + 1;
            }
        }
        j = i;
        while j < e fuel TA_PFB {
            let p = p0 + TA_ACC * j;
            if load64(ta_pfa + 8 * (j - i)) != 0 {
                if st_delta_acct(p, load64(p + 32), load64(p + 40), p + 48, p + 80, p + 112) == 0 {
                    exit(47);
                }
            }
            j = j + 1;
        }
        i = e;
    }
    let s0 = p0 + TA_ACC * na;
    let k = ta_pfa + 8 * TA_PFB;
    i = 0;
    while i < ns fuel 1099511627776 {
        let e = i + TA_PFB;
        if e > ns {
            e = ns;
        }
        // the account records first (consecutive slots mostly share one):
        // the record to apply the slot to, or the account to mark (its
        // address word | 1), or 0
        let j = i;
        while j < e fuel TA_PFB {
            let p = s0 + TA_SLOT * j;
            let x = 0;
            if part == 0 {
                x = st_amk(p);
                if x == ST_FULL {
                    exit(47);
                }
            } else {
                let own_a = 0;
                let a = 0;
                if pv_own_acct(load8(p + 128) >> 4) == pv_w {
                    own_a = 1;
                    a = st_amk(p);
                    if a == ST_FULL {
                        exit(47);
                    }
                } else {
                    a = pv_big_rec(p);
                }
                let own_s = own_a;
                if a != 0 {
                    let bi = pv_big(a);
                    if bi != 0 {
                        own_s = 0;
                        if pv_own_big(bi - 1, load8(p + 96) >> 4) == pv_w {
                            own_s = 1;
                        }
                    }
                }
                if own_s == 1 && a != 0 {
                    x = a;
                } else if own_a == 1 {
                    x = a | 1;
                }
            }
            store64(ta_pfa + 8 * (j - i), x);
            j = j + 1;
        }
        if mm_pf_code != 0 {
            j = i;
            while j < e fuel TA_PFB {
                let x = load64(ta_pfa + 8 * (j - i));
                let h = 0;
                if x != 0 && (x & 1) == 0 {
                    store64(k, x);
                    st_cp32(k + 8, s0 + TA_SLOT * j + 32);
                    h = (st_hidx(k, 40) & (st_scap - 1)) + 1;
                    let c = st_scell(h - 1);
                    if c != 0 {
                        call2(mm_pf_code, c, 0);
                    }
                }
                store64(ta_pfa + 8 * (TA_PFB + 8 + j - i), h);
                j = j + 1;
            }
            j = i;
            while j < e fuel TA_PFB {
                let h = load64(ta_pfa + 8 * (TA_PFB + 8 + j - i));
                if h != 0 {
                    let r = st_sent(h - 1);
                    if r != 0 {
                        call2(mm_pf_code, r, 0);
                    }
                }
                j = j + 1;
            }
        }
        j = i;
        while j < e fuel TA_PFB {
            let p = s0 + TA_SLOT * j;
            let x = load64(ta_pfa + 8 * (j - i));
            if x != 0 && (x & 1) == 0 {
                if st_delta_slot_h(x, p + 32, p + 96, p + 64) == 0 {
                    exit(47);
                }
            } else if x != 0 {
                st_dirty_a(x - 1);
            }
            j = j + 1;
        }
        i = e;
    }
    return 0;
}

// --- parallel roots: "D <canary> <workers>" ---------------------------------
// With ta_nw > 1 the verifier computes each root with ta_nw processes (it and
// ta_nw - 1 helpers it forks, each a copy on write of its state with the
// clean tries of ta_start): the account trie's root is a branch, and so is
// the storage root of every "big" account (one whose storage root is a
// branch with 16 members when the verifier starts); the subtries under
// those branches are split between the processes by the first nibble of
// their keys, so each process inserts and hashes only its subtries and the
// branches above them are encoded from the shared table of their children's
// references. Per block, every process applies the block's records it
// needs (ta_apply: its accounts and its subtries' slots) from the shared
// message, then
//   S: each dirty slot of a big account goes into child g (its key's first
//      nibble) of that account's storage root in process pv_own_big(b, g),
//      which hashes its touched children and publishes their references;
//      the slots of any other account go into its storage trie in the
//      account's owner (pv_own_acct: the account key's first nibble);
//   A: (after every process did S) each dirty account goes into child G of
//      the account trie's root in its owner, with its storage root from the
//      shared references (big) or its own trie; the owner hashes its touched
//      children and publishes their references;
// and the verifier hashes the account root branch from the 16 references.
// Tries are canonical, so this is the root of the same key/value set, as
// long as each split root keeps two or more members (a block that leaves a
// split root with fewer is reported bad, never passed: pv_fail). A process
// waits on the others' progress words (each written by one process only),
// yielding, and a helper dies with the verifier (PR_SET_PDEATHSIG).
const PV_MAXW = 64;
const PV_BIGCAP = 65536;
const PV_REF = 48;            // a reference: length word, then its bytes
const PV_SEQ = 0;             // shared page words
const PV_QUIT = 8;
const PV_FAIL = 16;
const PV_DS = 64;             // + 64 w: phase S done through block seq
const PV_DA = 4160;           // + 64 w: phase A done through block seq
const PV_AREF = 8256;         // 2 x 16 account root children references (by block parity)
const PV_BREF = 9792;         // 2 x PV_BIGCAP x 16 storage root children references
const PV_BSZ = 131072;        // pv_bset cells (a power of two, 2 x PV_BIGCAP)
const PV_BSB = 2097152;       // their bytes, 16 x PV_BSZ

var ta_rcopy: u64;            // TL_ROOTCOPY (ta_start): path copying in the root processes
var ta_k_rc: [u8; 16] = "TL_ROOTCOPY=";
var ta_nw: u64;               // root processes (D's second number; 0, 1: one)
var ta_minc: u64;             // members a storage root needs to be split (D's third; default 16)
var pv_w: u64;                // this process's index (0: the verifier)
var pv_shm: u64;
var pv_msg: u64;              // the block message, shared
@capacity(PV_BIGCAP, drop) var pv_nbig: u64;
var pv_bidx: u64;             // a word per account record: its big index + 1
var pv_broot: u64;            // 8 per big index: its account record
var pv_tch: u64;              // 16 per big index + 16: touched children (this process)
var pv_tl: u64;               // touched (big index, nibble) list: 8 each
var pv_tn: u64;
var pv_pl: [u64; 2];          // the previous block's touched lists: phase S, phase A
var pv_pn: [u64; 2];
var pv_bset: u64;             // big accounts by their trie key's first 8 bytes: key, big index + 1
var pv_al: u64;               // phase A: this process's big accounts, after the barrier
var pv_an: u64;
var pv_ol: u64;               // this process's records of a phase: 8 each
var pv_pid: [u64; 64];
var pv_seqn: u64;
var pv_scr: u64;              // 2048 bytes of encoding scratch
var ta_root_us: Micros;          // verifier: busy, idle (pipe), worst block
var ta_idle_us: u64;
var ta_max_us: u64;
var ta_nbig: u64;              // executor: the verifier's pv_nbig
var pv_ts: u64;
var pv_nowb: [u8; 16];        // pv_now's clock_gettime result

fn pv_now() -> u64 {
    let ts = bufaddr(pv_nowb);
    syscall6(228, 1, ts, 0, 0, 0, 0);
    return wadd(wmul(load64(ts), 1000000), load64(ts + 8) / 1000);
}

// Waits for a progress word: yields for up to 300 us, then sleeps 20 us
// between looks; the verifier gives up when a helper exited (exit 48).
@trusted("raw loads of shared progress words, sched_yield, nanosleep, wait4 WNOHANG on helpers") fn pv_wait(p: u64, want: u64) -> u64 {
    let i = 0;
    let t0 = 0;
    let spin = 1;
    let crto = CR_VSLOT;
    if p != pv_shm + PV_SEQ {
        crto = CR_VSLOT + pv_crw;
    }
    while load64(p) < want fuel 18446744073709551615 {
        i = i + 1;
        if spin == 1 {
            cr_wk(CR_SPIN, crto);
        } else {
            cr_wk(CR_SLEEP, crto);
        }
        if spin == 1 && (i & 15) == 0 {
            // yield for up to 300 us (blocks of a batch follow within
            // microseconds), then sleep between looks
            let t = pv_now();
            if t0 == 0 {
                t0 = t;
            } else if t - t0 > 300 {
                spin = 0;
            }
        }
        if spin == 1 {
            syscall6(24, 0, 0, 0, 0, 0, 0);
        } else {
            store64(pv_ts, 0);
            store64(pv_ts + 8, 20000);
            syscall6(35, pv_ts, 0, 0, 0, 0, 0);
        }
        if pv_w == 0 && (i & 255) == 0 {
            let w = 1;
            while w < ta_nw fuel PV_MAXW {
                if syscall6(61, pv_pid[w], 0, 1, 0, 0, 0) != 0 {
                    exit(48);
                }
                w = w + 1;
            }
        }
        if pv_w != 0 && load64(pv_shm + PV_QUIT) == 1 {
            cr_ev(CR_END, 0);
            exit(0);
        }
    }
    cr_resume();
    return 0;
}

// the process pv_wait_all waits on (the tracer's wait target)
var pv_crw: u64;

fn pv_wait_all(off: Off, want: u64) -> u64 {
    let w = 0;
    while w < ta_nw && w < PV_MAXW fuel PV_MAXW {
        pv_crw = w;
        pv_wait(wadd(pv_shm, wadd(off, 64 * w)), want);
        w = w + 1;
    }
    return 0;
}

@total fn pv_own_acct(g: u64) -> u64 {
    if ta_nw == 0 {
        return 0;
    }
    return g % ta_nw;
}

@total fn pv_own_big(b: u64, g: u64) -> u64 {
    if ta_nw == 0 {
        return 0;
    }
    return wadd(g, wmul(16, b)) % ta_nw;
}

// Account record a's big index + 1 (0: not big).
@trusted("raw load of the per-record big index table") fn pv_big(a: u64) -> u64 {
    return load64(pv_bidx + 8 * ((a - st_aslab) / ST_A_SIZE));
}

// The reference of node n (clean) into the shared entry at e.
@span(e, PV_REF) fn pv_pub(e: u64, n: u64) -> u64 {
    if n == 0 {
        store64(e, 0);
        return 0;
    }
    let s = mm_at(n, MM_NB);
    let rl = load64(s + 8 * MM_RL);
    rlp_copy_from(e, PV_REF, 8, s, MM_NB, 8 * MM_REF, rl);
    store64(e, rl);
    return 0;
}

// keccak of the branch whose 16 children's references are at refs (no
// value) into out; 1 when fewer than two are present (not canonical).
@trusted("raw loads of shared references, encoding into pv_scr") fn pv_branch(refs: u64, out: u64) -> u64 {
    let pay = pv_scr + 8;
    let p = pay;
    let cnt = 0;
    let i = 0;
    while i < 16 fuel 16 {
        let e = refs + PV_REF * i;
        let rl = load64(e);
        if rl == 0 {
            store8(p, 0x80);
            p = p + 1;
        } else {
            p = p + rlp_copy(p, e + 8, rl);
            cnt = cnt + 1;
        }
        i = i + 1;
    }
    store8(p, 0x80);
    p = p + 1;
    let enc = pv_scr + 1024;
    let l = mpt_wrap_s(enc, rlp_hlen(p - pay) + (p - pay), 0, pay, p - pay);
    st_keccak256(enc, l, out);
    if cnt < 2 {
        return 1;
    }
    return 0;
}

// The value encoding of slot record s (ST_S_SIZE bytes) at v (33 bytes);
// its length (0: deleted).
@total @span(s, ST_S_SIZE, v, 33) fn pv_slot_val(s: u64, v: u64) -> u64 {
    let w = rlp_put_uint_be_s(v, 33, 0, s + ST_S_VAL, 32);
    if w == 1 && load8(v) == 0x80 {
        w = 0;
    }
    return w;
}

// Key nibbles k (64) of value v[0..vl) into child g of branch b (vl 0
// deletes); the child's new subtrie replaces it in b.
@span(k, 64, v, vl) fn pv_put_child(b: u64, g: u64, k: u64, v: u64, vl: u64) -> u64 {
    let c = mm_w(b, MM_CH + g);
    if vl == 0 {
        c = mm_del(c, k, 64, 1);
    } else {
        c = mm_ins(c, k, 64, 1, v, vl);
    }
    mm_set(b, MM_CH + g, c);
    return 0;
}

// Marks (big index bi - 1 or 16 for the account trie: PV_BIGCAP, g)
// touched once.
@trusted("raw byte flags and list entries of this process's touched children") fn pv_touch(bi: u64, g: u64) -> u64 {
    let f = pv_tch + 16 * bi + g;
    if load8(f) == 0 {
        store8(f, 1);
        store64(pv_tl + 8 * pv_tn, bi * 16 + g);
        pv_tn = pv_tn + 1;
    }
    return 0;
}

// The reference entry of child x (big index * 16 + nibble, or PV_BIGCAP *
// 16 + nibble: the account trie's) for block parity par.
@total fn pv_ref(par: u64, x: u64) -> u64 {
    if x / 16 < PV_BIGCAP {
        return wadd(pv_shm, wadd(PV_BREF, wmul(PV_REF, wadd(wmul(16 * PV_BIGCAP, par), x))));
    }
    return wadd(pv_shm, wadd(PV_AREF, wmul(PV_REF, wadd(wmul(16, par), x % 16))));
}

// Child x's node in this process (see pv_ref).
@trusted("raw loads of a big account's storage root node") fn pv_child(x: u64) -> u64 {
    let bi = x / 16;
    let b = st_atrie;
    if bi < PV_BIGCAP {
        b = load64(load64(pv_broot + 8 * bi) + ST_A_SNODE);
    }
    return mm_w(b, MM_CH + x % 16);
}

// Flushes the touched children together and publishes their references
// into the tables of block parity par; list li (0: phase S, 1: phase A)
// keeps them for the next block, which publishes them again into the
// other parity's tables if it does not touch them itself: so each parity's
// tables hold every child's reference as of its last block. A block's
// tables are read until the next block's phase S barrier at most, and the
// block after it writes them again only after that barrier.
@trusted("raw loads of the touched lists; shared reference stores") fn pv_flush_touched(par: u64, li: u64) -> u64 {
    mm_flush_begin();
    let i = 0;
    while i < pv_tn fuel 1099511627776 {
        mm_flush_add(pv_child(load64(pv_tl + 8 * i)));
        i = i + 1;
    }
    mm_flush_run();
    i = 0;
    while i < pv_tn fuel 1099511627776 {
        let x = load64(pv_tl + 8 * i);
        pv_pub(pv_ref(par, x), pv_child(x));
        i = i + 1;
    }
    // the previous block's children this block did not touch (still
    // clean, hashed then)
    let pl = pv_pl[li];
    i = 0;
    while i < pv_pn[li] fuel 1099511627776 {
        let x = load64(pl + 8 * i);
        if load8(pv_tch + x) == 0 {
            pv_pub(pv_ref(par, x), pv_child(x));
        }
        i = i + 1;
    }
    i = 0;
    while i < pv_tn fuel 1099511627776 {
        store8(pv_tch + load64(pv_tl + 8 * i), 0);
        i = i + 1;
    }
    // this block's list becomes the previous one
    pv_pl[li] = pv_tl;
    pv_pn[li] = pv_tn;
    pv_tl = pl;
    pv_tn = 0;
    return 0;
}

// Big accounts by trie key prefix (pv_setup): k8 the key's first 8 bytes,
// v its big index + 1; a prefix two big accounts share is marked ambiguous
// (PV_BAMB), and lookups of it fall back to the account table.
const PV_BAMB = 4294967295;
fn pv_bput(k8: u64, v: u64) -> u64 {
    if pv_bset == 0 {
        return 0;
    }
    let h = k8 & (PV_BSZ - 1);
    let n = 0;
    while n < PV_BSZ fuel PV_BSZ {
        let c = pv_bset + 16 * h;
        if load64(c + 8) == 0 {
            store64(c, k8);
            store64(c + 8, v);
            return 0;
        }
        if load64(c) == k8 {
            store64(c + 8, PV_BAMB);
            return 0;
        }
        h = (h + 1) & (PV_BSZ - 1);
        n = n + 1;
    }
    return 0;
}

fn pv_bget(k8: u64) -> u64 {
    if pv_bset == 0 {
        return 0;
    }
    let h = k8 & (PV_BSZ - 1);
    let n = 0;
    while n < PV_BSZ fuel PV_BSZ {
        let c = pv_bset + 16 * h;
        let v = load64(c + 8);
        if v == 0 {
            return 0;
        }
        if load64(c) == k8 {
            return v;
        }
        h = (h + 1) & (PV_BSZ - 1);
        n = n + 1;
    }
    return 0;
}

// For a slot record at p of an account another process owns: the
// account's record when it is big (its storage is split, so this process
// may own the slot), else 0, without probing the account table (the
// record carries the account's trie key prefix at p + 128).
@trusted("raw loads of a message slot record and of a big account's record") fn pv_big_rec(p: u64) -> u64 {
    let v = pv_bget(load64(p + 128));
    if v == 0 {
        return 0;
    }
    if v == PV_BAMB {
        return st_aget(p);
    }
    let a = load64(pv_broot + 8 * (v - 1));
    if st_eq(a + ST_A_ADDR, p, 32) == 1 {
        return a;
    }
    return 0;
}

// Phase S of this process: its slots of the dirty list.
@trusted("raw loads of the dirty slot list and records") fn pv_phase_s(par: u64) -> u64 {
    let v = pv_scr + 512;
    let ds = st_sync_order(st_ds, st_dsn, ST_S_HSLOT);
    // this process's slots, in that order
    let n = 0;
    let i = 0;
    while i < st_dsn fuel 1099511627776 {
        let s = load64(ds + 8 * i);
        store64(s + ST_S_DIRTY, 0);
        let a = load64(s + ST_S_ACCT);
        let bi = pv_big(a);
        let own = 0;
        if bi != 0 {
            own = pv_own_big(bi - 1, load8(s + ST_S_HSLOT) >> 4);
        } else {
            own = pv_own_acct(load8(a + ST_A_HKEY) >> 4);
        }
        if own == pv_w {
            store64(pv_ol + 8 * n, s);
            n = n + 1;
        }
        i = i + 1;
    }
    st_dsn = 0;
    i = 0;
    while i < n fuel 1099511627776 {
        if i % MM_PFW == 0 {
            st_pf_slots(pv_ol, i, n);
        }
        let s = load64(pv_ol + 8 * i);
        let a = load64(s + ST_S_ACCT);
        let bi = pv_big(a);
        if bi != 0 {
            let g = load8(s + ST_S_HSLOT) >> 4;
            let vl = pv_slot_val(s, v);
            pv_put_child(load64(a + ST_A_SNODE), g, st_nibbles(s + ST_S_HSLOT), v, vl);
            pv_touch(bi - 1, g);
        } else {
            st_put_slot(s);
        }
        i = i + 1;
    }
    pv_flush_touched(par, 0);
    return 0;
}

// Account record a's leaf (storage root sroot32) at acc; its length (0:
// the account is gone).
@trusted("rlp encoding into pv_scr") fn pv_acct_leaf(a: u64, sroot: StorageRoot, acc: u64) -> u64 {
    if load64(a + ST_A_EXISTS) != 1 {
        return 0;
    }
    let pay = pv_scr + 1664;
    let p = pay;
    p = p + rlp_put_u64_s(pay, 192, p - pay, load64(a + ST_A_NONCE));
    p = p + rlp_put_uint_be_s(pay, 192, p - pay, a + ST_A_BAL, 32);
    p = p + rlp_put_bytes_s(pay, 192, p - pay, sroot, 32);
    p = p + rlp_put_bytes_s(pay, 192, p - pay, a + ST_A_CH, 32);
    p = p + st_put_ext(p, a + ST_A_CC);
    return mpt_wrap_s(acc, rlp_hlen(p - pay) + (p - pay), 0, pay, p - pay);
}

// Phase A, the part that needs no other process: this process's dirty
// accounts whose storage is its own (not big) into the account trie, after
// their small storage tries are hashed together; its big accounts wait in
// pv_al for the barrier (their storage roots come from every process).
@trusted("raw loads of the dirty account list and records") fn pv_phase_a1() -> u64 {
    mm_flush_begin();
    let i = 0;
    while i < st_dan fuel 1099511627776 {
        let a = load64(st_da + 8 * i);
        if load64(a + ST_A_EXISTS) == 1 && pv_big(a) == 0 && pv_own_acct(load8(a + ST_A_HKEY) >> 4) == pv_w {
            mm_flush_add(load64(a + ST_A_SNODE));
        }
        i = i + 1;
    }
    mm_flush_run();
    let sroot = pv_scr + 1600;
    let acc = pv_scr + 1856;
    let da = st_sync_order(st_da, st_dan, ST_A_HKEY);
    let n = 0;
    pv_an = 0;
    i = 0;
    while i < st_dan fuel 1099511627776 {
        let a = load64(da + 8 * i);
        store64(a + ST_A_DIRTY, 0);
        if pv_own_acct(load8(a + ST_A_HKEY) >> 4) == pv_w {
            if load64(a + ST_A_EXISTS) == 1 && pv_big(a) != 0 {
                store64(pv_al + 8 * pv_an, a);
                pv_an = pv_an + 1;
            } else {
                store64(pv_ol + 8 * n, a);
                n = n + 1;
            }
        }
        i = i + 1;
    }
    st_dan = 0;
    i = 0;
    while i < n fuel 1099511627776 {
        if i % MM_PFW == 0 {
            st_pf_accts(pv_ol, i, n);
        }
        let a = load64(pv_ol + 8 * i);
        let g = load8(a + ST_A_HKEY) >> 4;
        let l = 0;
        if load64(a + ST_A_EXISTS) == 1 {
            mm_root_at(load64(a + ST_A_SNODE), sroot);
            l = pv_acct_leaf(a, sroot, acc);
        }
        pv_put_child(st_atrie, g, st_nibbles(a + ST_A_HKEY), acc, l);
        pv_touch(PV_BIGCAP, g);
        i = i + 1;
    }
    return 0;
}

// Phase A after the barrier (block k, parity par): the big accounts with
// their storage roots from the shared references, then the touched
// account children hashed and published. A split storage root left with
// fewer than two members fails block k (PV_FAIL: the first such block).
@trusted("raw loads of pv_al and shared references; shared-page stores") fn pv_phase_a2(k: u64, par: u64) -> u64 {
    let sroot = pv_scr + 1600;
    let acc = pv_scr + 1856;
    let i = 0;
    while i < pv_an fuel 1099511627776 {
        let a = load64(pv_al + 8 * i);
        let g = load8(a + ST_A_HKEY) >> 4;
        let bi = pv_big(a);
        if pv_branch(pv_ref(par, 16 * (bi - 1)), sroot) != 0 && load64(pv_shm + PV_FAIL) == 0 {
            store64(pv_shm + PV_FAIL, k);
        }
        let l = pv_acct_leaf(a, sroot, acc);
        pv_put_child(st_atrie, g, st_nibbles(a + ST_A_HKEY), acc, l);
        pv_touch(PV_BIGCAP, g);
        i = i + 1;
    }
    pv_an = 0;
    pv_flush_touched(par, 1);
    return 0;
}

// Applies the message at pv_msg (records of block k) to this process's
// tables, then its part of the root: phase S, the half of phase A that
// needs nobody, the barrier (every process's phase S of block k done),
// the rest of phase A. Returns without waiting for the others' phase A:
// the verifier checks block k's root after its own phase S barrier of
// block k + 1 (or at the end), when every process has published it.
@trusted("raw loads of records in the shared message (bounded by the verifier before publishing)") fn pv_block(k: u64) -> u64 {
    cr_ev(CR_VAPPLY, CR_SEQ | k);
    ta_apply(pv_msg + TA_HDR, load64(pv_msg + 8), load64(pv_msg + 16), 1);
    let saved = mpt_node_max;
    mpt_node_max = 1024;
    let par = k % 2;
    cr_ev(CR_VPHS, CR_SEQ | k);
    pv_phase_s(par);
    cr_ev(CR_VPHA1, CR_SEQ | k);
    pv_phase_a1();
    store64(pv_shm + PV_DS + 64 * pv_w, k);
    pv_wait_all(PV_DS, k);
    cr_ev(CR_VPHA2, CR_SEQ | k);
    pv_phase_a2(k, par);
    mpt_node_max = saved;
    store64(pv_shm + PV_DA + 64 * pv_w, k);
    return 0;
}

// A helper: blocks as the verifier publishes them, until it quits.
@nondeterministic("a forked root helper's main loop: sets PR_SET_PDEATHSIG inline, then applies each block the verifier publishes") @trusted("prctl(PR_SET_PDEATHSIG); raw loads of the shared page; exits") fn pv_helper() -> ! {
    syscall6(157, 1, 9, 0, 0, 0, 0);
    let k = 1;
    while 1 == 1 fuel 18446744073709551615 {
        pv_wait(pv_shm + PV_SEQ, k);
        cr_ev(CR_VWORK, CR_SEQ | k);
        pv_block(k);
        k = k + 1;
    }
    exit(0);
    return 0;
}

// Verifier, before its first block: the big accounts, the shared tables
// from the clean tries, the helpers. 1 when the tries do not allow a split
// (the verifier then stays alone: ta_nw = 1).
@nondeterministic("maps the parallel root processes' shared tables and forks the helpers (mmap, fork inline); subtries are split between them by key nibble, so each root is the same as one process's") @trusted("mmap of the shared page, message and tables; raw node and record loads; fork") fn pv_setup() -> u64 {
    if ta_nw > PV_MAXW {
        ta_nw = PV_MAXW;
    }
    if ta_minc < 2 || ta_minc > 16 {
        ta_minc = 16;
    }
    let r = st_atrie;
    if r == 0 || mm_w(r, 0) != MmKind.Branch || mm_w(r, MM_DIRTY) != 0 {
        return 1;
    }
    let tsz = PV_BREF + 2 * PV_REF * 16 * PV_BIGCAP;
    // MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE
    pv_shm = syscall6(9, 0, tsz, 3, 0x4021, wsub(0, 1), 0);
    pv_msg = syscall6(9, 0, TA_CAP, 3, 0x4021, wsub(0, 1), 0);
    if slt(pv_shm, 0) == 1 || slt(pv_msg, 0) == 1 {
        return 1;
    }
    pv_scr = mmap(4096);
    pv_bidx = mmap(8 * st_cfg_acc + 8);
    pv_broot = mmap(8 * PV_BIGCAP);
    pv_tch = mmap(16 * PV_BIGCAP + 16);
    pv_tl = mmap(8 * 16 * PV_BIGCAP + 128);
    pv_ol = mmap(8 * ST_D_CAP);
    pv_pl[0] = mmap(8 * 16 * PV_BIGCAP + 128);
    pv_pl[1] = mmap(8 * 16 * PV_BIGCAP + 128);
    pv_pn[0] = 0;
    pv_pn[1] = 0;
    pv_al = mmap(8 * ST_D_CAP);
    pv_bset = mmap(PV_BSB);
    let g = 0;
    while g < 16 fuel 16 {
        pv_pub(pv_shm + PV_AREF + PV_REF * g, mm_w(r, MM_CH + g));
        pv_pub(pv_shm + PV_AREF + PV_REF * (16 + g), mm_w(r, MM_CH + g));
        g = g + 1;
    }
    pv_nbig = 0;
    let i = 0;
    while i < st_an && pv_nbig < PV_BIGCAP fuel 1099511627776 {
        let a = st_aslab + ST_A_SIZE * i;
        let n = load64(a + ST_A_SNODE);
        if load64(a + ST_A_EXISTS) == 1 && n != 0 && mm_w(n, 0) == MmKind.Branch && mm_w(n, MM_DIRTY) == 0 {
            let cnt = 0;
            g = 0;
            while g < 16 fuel 16 {
                if mm_w(n, MM_CH + g) != 0 {
                    cnt = cnt + 1;
                }
                g = g + 1;
            }
            if cnt >= ta_minc {
                store64(pv_bidx + 8 * i, pv_nbig + 1);
                store64(pv_broot + 8 * pv_nbig, a);
                g = 0;
                while g < 16 fuel 16 {
                    pv_pub(pv_shm + PV_BREF + PV_REF * (16 * pv_nbig + g), mm_w(n, MM_CH + g));
                    pv_pub(pv_shm + PV_BREF + PV_REF * (16 * PV_BIGCAP + 16 * pv_nbig + g), mm_w(n, MM_CH + g));
                    g = g + 1;
                }
                pv_bput(load64(a + ST_A_HKEY), pv_nbig + 1);
                pv_nbig = pv_nbig + 1;
            }
        }
        i = i + 1;
    }
    pv_w = 0;
    let w = 1;
    while w < ta_nw fuel PV_MAXW {
        let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
        if pid == 0 {
            pv_w = w;
            cr_self(CR_VSLOT + w);
            imp_rc_pin(0, w);
            syscall6(3, ta_fd, 0, 0, 0, 0, 0);
            if ta_rcopy == 1 {
                mm_cow_mark();
            }
            pv_helper();
        }
        if slt(pid, 0) == 1 {
            exit(48);
        }
        pv_pid[w] = pid;
        w = w + 1;
    }
    // the helpers share every page the verifier had touched
    if ta_rcopy == 1 {
        mm_cow_mark();
    }
    imp_rc_pin(0, 0);
    return 0;
}

// The verifier's check of block j (number num, header root at want): the
// account root from the 16 references of j's parity against want; exits 45
// at a bad one.
@trusted("raw loads of shared references; shared-page stores; exits") fn pv_check(j: u64, num: u64, want: u64) -> u64 {
    let root = pv_scr + 2048;
    let bad = pv_branch(pv_ref(j % 2, PV_BIGCAP * 16), root);
    let f = load64(pv_shm + PV_FAIL);
    if f != 0 && f <= j {
        bad = 1;
    }
    if bad == 1 || st_eq(root, want, 32) == 0 {
        store64(ta_shm + 8, 1);
        store64(ta_shm + 16, num);
        pv_stats();
        store64(pv_shm + PV_QUIT, 1);
        exit(45);
    }
    store64(ta_shm, load64(ta_shm) + 1);
    return 0;
}

// The verifier with helpers: reads each block into the shared message,
// publishes it, does its part, then checks the block before it (whose
// references every process published before this block's barrier), so
// no process waits for the slowest one's phase A; the last block's root
// after every process is done.
@trusted("verifier: messages ta_take finds in the ring, bounded by their token, copied into the shared message; shared-page stores; exits") fn pv_verify() -> ! {
    let want = ta_tmp + 64;
    let pwant = pv_scr + 2112;
    let pnum = 0;
    let k = 0;
    let t0 = pv_now();
    while ta_take(0, ta_fd, ta_buf, TA_HDR) == 0 fuel 1099511627776 {
        let num = load64(ta_cp);
        let na = load64(ta_cp + 8);
        let ns = load64(ta_cp + 16);
        st_cp32(want, ta_cp + 32);
        if na > TA_CAP / TA_ACC || ns > TA_CAP / TA_SLOT || TA_ACC * na + TA_SLOT * ns + TA_HDR > ta_cn {
            exit(46);
        }
        // a copy the helpers read (pv_msg), so the ring's bytes go back at once
        ta_cz = TA_HDR + TA_ACC * na + TA_SLOT * ns;
        mem_copy(pv_msg, ta_cp, ta_cz);
        cr_ev(CR_VWORK, num);
        let t1 = pv_now();
        ta_idle_us = ta_idle_us + t1 - t0;
        k = k + 1;
        store64(pv_shm + PV_SEQ, k);
        cr_ev(CR_VROOT, num);
        cr_slowdown();
        pv_block(k);
        if k > 1 {
            cr_ev(CR_VCHECK, CR_SEQ | (k - 1));
            pv_check(k - 1, pnum, pwant);
            cr_mark(CR_VDONE, pnum);
        }
        pnum = num;
        st_cp32(pwant, want);
        t0 = pv_now();
        ta_root_us = ta_root_us + t0 - t1;
        if t0 - t1 > ta_max_us {
            ta_max_us = t0 - t1;
        }
    }
    if k > 0 {
        pv_wait_all(PV_DA, k);
        cr_ev(CR_VCHECK, CR_SEQ | k);
        pv_check(k, pnum, pwant);
        cr_mark(CR_VDONE, pnum);
    }
    cr_ev(CR_END, 0);
    pv_stats();
    store64(pv_shm + PV_QUIT, 1);
    exit(0);
    return 0;
}

@trusted("shared-page stores of the verifier's timing") fn pv_stats() -> u64 {
    store64(ta_shm + 72, ta_root_us);
    store64(ta_shm + 80, ta_idle_us);
    store64(ta_shm + 88, ta_max_us);
    store64(ta_shm + 96, ta_nw);
    store64(ta_shm + 104, pv_nbig);
    return 0;
}

unitless pv_broot "the base of the big-index table of account record addresses, not a root";
unitless pv_ts "the address of a 16-byte timespec for nanosleep, not a timestamp";
