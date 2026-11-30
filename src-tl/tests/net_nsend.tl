// net/peers.tl's senders (TL_NSEND, np_nq_start): one process clones the
// senders and three members dial it over loopback (their side written
// here step by step, each decrypting its own records with its own state).
// Each member checks every message it gets: its sequence number, channel,
// epoch (muxed channels) and bytes, and that its sequence numbers only go
// up (one sender owns each member and keeps its order). It runs twice,
// each in a process of its own: with one sender and the full outbound
// buffer (NP_OCAP), then with two senders (member 2 on sender 0, members 1
// and 3 on sender 1) and the least buffer a memory limit may give
// (NP_OFLOOR); each run prints "senders N" before its checks.
//   handover the members connect and get 3,000 messages sent inline (no
//            sender yet), then np_nq_start hands their connections over
//            mid-stream (TAKE with each state's current counter);
//   frame    nq_build frames a message exactly as np_build does (the wire's
//            plaintext is the same), on every channel and epoch size;
//   order    20,000 messages interleaved over channels 0, 1, 2, 3, 5 and 6,
//            broadcast, to one member and to all but one, 2-300,000 bytes
//            (the ring wraps): every member gets every message meant for
//            it, in order;
//   ring     sender 0 stopped (SIGSTOP) while 300 frames of 256 KiB go
//            out: the full ring refuses some (counted, a drop per member)
//            while the members of the other sender get every frame it
//            took, and those of the stopped one get them all, in order,
//            once it runs again;
//   reader   a member that stops reading: its sender drops what its
//            outbound buffer cannot take (counted), the others get all, it
//            stays connected, and what it gets later is still in order;
//   wrap     a member that stops reading while 100 KB messages to it
//            alone fill its outbound buffer: records go to the buffer's
//            start below the bytes still queued (the senders count wraps),
//            and once it reads again the writes cross the wrap: every
//            message arrives in order or was counted as a drop;
//   cut      a member closes its socket mid-stream (with two senders, a
//            member of each): dropped, the others get every message, in
//            order;
//   redial   they dial again with a fresh handshake: the new connection's
//            state reaches its sender (TAKE) and it gets every message
//            from then on, decrypted from counter 0.
// A 240 s alarm (the parent's wait) turns a blocked loop into a failure.

var tq_ns: [u8; 8] = "tl-nsend";
var tq_buf: [u8; 512];
var tq_port: u64;
const TQ_MAX = 1000000;
@capacity(TQ_MAX, drop) var tq_fail: u64;
const TQ_MSGN = 1048576;
const TQ_RB = 16842752;
const TQ_K = 4;

// per member k (1..3): its connection state, socket, record buffer and
// bytes in it, and its checks
var tq_c: [u64; TQ_K];
var tq_fd: [u64; TQ_K];
var tq_rb: [u64; TQ_K];
var tq_rn: [u64; TQ_K];
var tq_last: [u64; TQ_K];     // the last sequence number + 1 (0: none yet)
var tq_got: [u64; TQ_K];      // messages that checked out
var tq_bad: [u64; TQ_K];      // records or messages that did not
var tq_pt: u64;               // plaintext buffer

@trusted("test driver: loopback members and raw buffers")
fn tq_key(dst: u64, seed: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        store8(dst + i, (seed * 41 + i * 3 + 1) & 255);
        i = i + 1;
    }
    return 0;
}

@span(s, 8) fn tq_word(s: u64) -> u64 {
    let i = 0;
    while i < 8 && load8(s + i) != 0 fuel 8 {
        put(load8(s + i));
        i = i + 1;
    }
    return 0;
}

var tq_m_ok: [u8; 8] = " ok";
var tq_m_fail: [u8; 8] = " FAIL";

@span(name, 8) fn tq_report(name: u64, ok: u64) -> u64 {
    tq_word(name);
    if ok == 1 {
        tq_word(bufaddr(tq_m_ok));
    } else {
        tq_word(bufaddr(tq_m_fail));
        if tq_fail < TQ_MAX {
            tq_fail = tq_fail + 1;
        }
    }
    put(10);
    flush();
    return 0;
}

// A diagnostic line on stderr: a label and values.
var tq_dbuf: [u8; 256];
var tq_dn: u64;
@trusted("test driver: loopback members and raw buffers")
fn tq_dput(c: u64) -> u64 {
    if tq_dn < 256 {
        tq_dbuf[tq_dn] = c & 255;
        tq_dn = tq_dn + 1;
    }
    return 0;
}
@trusted("test driver: loopback members and raw buffers")
fn tq_dnum(v: u64) -> u64 {
    let d = 1;
    while d <= v / 10 && d < 1000000000000000000 fuel 20 {
        d = d * 10;
    }
    while d > 0 fuel 20 {
        tq_dput(48 + (v / d) % 10);
        d = d / 10;
    }
    tq_dput(32);
    return 0;
}
@trusted("test driver: loopback members and raw buffers")
fn tq_dend() -> u64 {
    tq_dput(10);
    syscall6(1, 2, bufaddr(tq_dbuf), tq_dn, 0, 0, 0);
    tq_dn = 0;
    return 0;
}

// The test message for sequence number s on channel ch: n bytes (n >= 9):
// s, ch, then (s * 13 + i) & 255.
@trusted("test driver: loopback members and raw buffers")
fn tq_fill(m: u64, s: u64, ch: u64, n: u64) -> u64 {
    store64(m, s);
    store8(m + 8, ch);
    let i = 9;
    while i < n && i < TQ_MSGN fuel 1048576 {
        store8(m + i, (s * 13 + i) & 255);
        i = i + 1;
    }
    return 0;
}

// Member k's message at m (n bytes, channel ch, epoch ep): 1 when it is a
// test message whose sequence number is past the last one.
@trusted("test driver: loopback members and raw buffers")
fn tq_check(k: u64, m: u64, n: u64, ch: u64, ep: u64) -> u64 {
    if n < 9 || n > TQ_MSGN {
        return 0;
    }
    let s = load64(m);
    if load8(m + 8) != ch {
        return 0;
    }
    if (ch <= 2 || ch == 5) && ep != s * 977 {
        return 0;
    }
    if s + 1 <= tq_last[k] {
        return 0;
    }
    let i = 9;
    while i < n fuel 1048576 {
        if load8(m + i) != ((s * 13 + i) & 255) {
            return 0;
        }
        i = i + 1;
    }
    tq_last[k] = s + 1;
    return 1;
}

// Member k reads what its socket has: each whole record opened with its
// state and its message checked. 1 when its socket closed or failed.
@trusted("test driver: loopback members and raw buffers")
fn tq_drain(k: u64) -> u64 {
    if k >= TQ_K || tq_fd[k] == U64_ALL {
        return 0;
    }
    let b = tq_rb[k];
    let it = 0;
    while it < 100000 fuel 100000 {
        it = it + 1;
        let rn = tq_rn[k];
        let want = 5;
        let fl = NS_FAIL;
        if rn >= 5 {
            fl = ns_v0_len(b, rn);
            if fl == NS_FAIL || fl > TQ_RB - 5 {
                tq_bad[k] = tq_bad[k] + 1;
                return 1;
            }
            want = ns_vlen + fl;
        }
        if rn < want {
            let r = np_rd(tq_fd[k], b + rn, want - rn);
            if r == U64_ALL {
                return 1;
            }
            if r == 0 {
                return 0;
            }
            tq_rn[k] = rn + r;
            continue;
        }
        tq_rn[k] = 0;
        let n = ns_open1(tq_c[k], b + ns_vlen, fl, tq_pt);
        if n == NS_FAIL || pp_decode(tq_pt, n, NP_CAP) == 0 {
            tq_bad[k] = tq_bad[k] + 1;
            return 1;
        }
        if pp_kind == 1 {
            continue;
        }
        let ch = pp_ch;
        let m = tq_pt + pp_off;
        let ln = pp_len;
        let ep = 0;
        if ch <= 2 || ch == 5 {
            if pp_mux(m, ln) == 0 {
                tq_bad[k] = tq_bad[k] + 1;
                continue;
            }
            ep = pp_sub;
            m = m + pp_off;
            ln = pp_len;
        }
        if tq_check(k, m, ln, ch, ep) == 1 {
            tq_got[k] = tq_got[k] + 1;
        } else {
            tq_bad[k] = tq_bad[k] + 1;
        }
    }
    return 0;
}

// Every member in mask (bit k) drains; np_poll runs between.
fn tq_drains(mask: u64) -> u64 {
    let k = 1;
    while k < TQ_K fuel TQ_K {
        if ((mask >> k) & 1) == 1 {
            tq_drain(k);
        }
        k = k + 1;
    }
    np_poll(0);
    return 0;
}

// Drains the members in mask until each has want[k] more messages than at
// start (base) or ms pass.
@trusted("test driver: loopback members and raw buffers")
fn tq_settle(mask: u64, w1: u64, w2: u64, w3: u64, ms: u64) -> u64 {
    let t0 = sk_now_ms();
    let it = 0;
    while it < 10000000 fuel 10000000 {
        it = it + 1;
        tq_drains(mask);
        let ok = 1;
        if ((mask >> 1) & 1) == 1 && tq_got[1] < w1 {
            ok = 0;
        }
        if ((mask >> 2) & 1) == 1 && tq_got[2] < w2 {
            ok = 0;
        }
        if ((mask >> 3) & 1) == 1 && tq_got[3] < w3 {
            ok = 0;
        }
        if ok == 1 {
            return 1;
        }
        if sk_now_ms() > t0 + ms {
            return 0;
        }
        sk_sleep_ms(0);
    }
    return 0;
}

// Member k dials the listener as the member whose secret is sk; 1 when
// the listener took it.
@trusted("test driver: loopback members and raw buffers")
fn tq_dial(k: u64, sk: u64, lpk: u64) -> u64 {
    let c = tq_c[k];
    let n0 = np_accepts;
    let fd = sk_connect(2130706433, tq_port);
    if fd == U64_ALL {
        return 0;
    }
    tq_fd[k] = fd;
    tq_rn[k] = 0;
    tq_last[k] = 0;
    nc_init(c, 0, 0, sk);
    let b = bufaddr(tq_buf);
    let n = ns_frame_s(b, 512, c + NS_PK, 32);
    sk_write_all(fd, b, n);
    ns_dial_start(c, bufaddr(tq_ns), 8, lpk, b + 256);
    n = ns_frame_s(b, 512, b + 256, NS_SYN);
    sk_write_all(fd, b, n);
    let t = 0;
    while sk_wait(fd, 0) == 0 && t < 400 fuel 400 {
        np_poll(5);
        t = t + 1;
    }
    if sk_read_exact(fd, b, NS_SYNACK + 2, 1000) != 0 {
        return 0;
    }
    if ns_unframe(b, NS_SYNACK + 2, NS_SYNACK) != 2 {
        return 0;
    }
    if ns_dial_end(c, b + 2, b + 256) != NsErr.None {
        return 0;
    }
    n = ns_frame_s(b, 512, b + 256, NS_ACK);
    sk_write_all(fd, b, n);
    t = 0;
    while np_accepts == n0 && t < 400 fuel 400 {
        np_poll(5);
        t = t + 1;
    }
    return np_accepts > n0;
}

var tq_m_handover: [u8; 8] = "handover";
var tq_m_wrap: [u8; 8] = "wrap";
var tq_m_snd: [u8; 8] = "senders";
var tq_m_frame: [u8; 8] = "frame";
var tq_m_order: [u8; 8] = "order";
var tq_m_ring: [u8; 8] = "ring";
var tq_m_reader: [u8; 8] = "reader";
var tq_m_cut: [u8; 8] = "cut";
var tq_m_redial: [u8; 8] = "redial";

var tq_lport: u64;
fn tq_listen() -> u64 {
    let base = syscall6(39, 0, 0, 0, 0, 0, 0) % 22000;
    let k = 0;
    while k < 512 fuel 512 {
        let port = 10000 + (base + k * 43) % 22000;
        let fd = sk_listen(2130706433, port);
        if fd != U64_ALL {
            tq_lport = port;
            return fd;
        }
        k = k + 1;
    }
    return U64_ALL;
}

var tq_st: [u8; 8];
var tq_ts: [u8; 16];
fn main() -> u64 {
    if tq_run(1) != 0 {
        return 1;
    }
    return tq_run(2);
}

// tq_main(ns) in a process of its own, 240 s at most: its status.
fn tq_run(ns: u64) -> u64 {
    flush();
    let pid = syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0);
    if pid == 0 {
        exit(tq_main(ns));
    }
    store64(bufaddr(tq_ts), 0);
    store64(bufaddr(tq_ts) + 8, 100000000);
    let t = 0;
    while t < 2400 fuel 2400 {
        if syscall6(SYS_WAIT4, pid, bufaddr(tq_st), 1, 0, 0, 0) == pid {
            if tq_st[0] != 0 {
                return 1;
            }
            return tq_st[1];
        }
        syscall6(35, bufaddr(tq_ts), 0, 0, 0, 0, 0);
        t = t + 1;
    }
    syscall6(62, pid, 9, 0, 0, 0, 0);
    return 1;
}

// The channels the order check cycles through.
fn tq_ch(s: u64) -> u64 {
    let j = s % 6;
    if j == 4 {
        return 5;
    }
    if j == 5 {
        return 6;
    }
    return j;
}

// The order check's message size for sequence number s.
fn tq_size(s: u64) -> u64 {
    if s % 64 == 63 {
        return 200000 + (s * 7919) % 100000;
    }
    return 9 + (s * 7919) % 2000;
}

// One message s (channel tq_ch(s)) by the pattern: broadcast, to one
// member, or to all but one; the members (bits) it went to. The send's
// counts in tq_sent[k].
var tq_sent: [u64; TQ_K];
@trusted("test driver: loopback members and raw buffers")
fn tq_one(m: u64, s: u64, n: u64, only: u64) -> u64 {
    let ch = tq_ch(s);
    tq_fill(m, s, ch, n);
    let ep = s * 977;
    let mode = (s / 7) % 3;
    let mask = 0;
    if only != 0 {
        if np_send(only, ch, ep, m, n) == 1 {
            mask = 1 << only;
        }
    } else if mode == 0 {
        if np_bcast(ch, ep, m, n) > 0 {
            mask = 14;
        }
    } else if mode == 1 {
        let k = 1 + s % 3;
        if np_send(k, ch, ep, m, n) == 1 {
            mask = 1 << k;
        }
    } else {
        let k = 1 + (s / 3) % 3;
        if np_bcast_skip(ch, ep, m, n, 1 << k) > 0 {
            mask = 14 ^ (1 << k);
        }
    }
    let k = 1;
    while k < TQ_K fuel TQ_K {
        if ((mask >> k) & 1) == 1 && np_fd[k] != U64_ALL {
            tq_sent[k] = tq_sent[k] + 1;
        }
        k = k + 1;
    }
    return mask;
}

// Members k (1..3) whose sender, of ns, is not sender 0.
fn tq_other(ns: u64) -> u64 {
    let mask = 0;
    let k = 1;
    while k < TQ_K && ns > 0 fuel TQ_K {
        if k % ns != 0 {
            mask = mask | (1 << k);
        }
        k = k + 1;
    }
    return mask;
}

// Drains the members in mask until each has want[k] (tq_want) or ms pass.
var tq_want: [u64; TQ_K];
fn tq_settlew(mask: u64, ms: u64) -> u64 {
    let w1 = 0;
    let w2 = 0;
    let w3 = 0;
    if ((mask >> 1) & 1) == 1 {
        w1 = tq_want[1];
    }
    if ((mask >> 2) & 1) == 1 {
        w2 = tq_want[2];
    }
    if ((mask >> 3) & 1) == 1 {
        w3 = tq_want[3];
    }
    return tq_settle(mask, w1, w2, w3, ms);
}

@trusted("test driver: loopback members and raw buffers")
fn tq_main(ns: u64) -> u64 {
    tq_word(bufaddr(tq_m_snd));
    put(32);
    put(48 + ns);
    put(10);
    flush();
    let sks = rt_alloc(4 * 32);
    let keys = rt_alloc(32 * NP_MAX);
    let i = 0;
    while i < 4 fuel 4 {
        tq_key(sks + 32 * i, 20 + i);
        ed25519_pubkey(sks + 32 * i, keys + 32 * i);
        i = i + 1;
    }
    let k = 1;
    while k < TQ_K fuel TQ_K {
        tq_c[k] = rt_alloc(NS_BYTES);
        tq_rb[k] = rt_alloc(TQ_RB);
        tq_fd[k] = U64_ALL;
        k = k + 1;
    }
    tq_pt = rt_alloc(TQ_RB);
    let m = rt_alloc(TQ_MSGN);
    npv_init(sks, bufaddr(tq_ns), 8, keys, 4, 0);
    // every member's buffers present now: the full outbound buffer with
    // one sender, the floor (a largest record) with two
    let cap = NP_OCAP;
    if ns > 1 {
        cap = NP_OFLOOR;
    }
    if np_static(cap) != 1 || np_ocap_for(0) != NP_OCAP || np_ocap_for(1048576) != 0 {
        return 1;
    }
    np_lfd = tq_listen();
    if np_lfd == U64_ALL {
        return 1;
    }
    tq_port = tq_lport;
    k = 1;
    let dok = 1;
    while k < TQ_K fuel TQ_K {
        if tq_dial(k, sks + 32 * k, keys) != 1 {
            dok = 0;
        }
        k = k + 1;
    }
    if dok == 0 || np_connected() != 3 {
        return 1;
    }

    // handover: inline sends, then the sender takes the connections over
    let s = 0;
    let us0 = 0;
    while s < 3000 fuel 3000 {
        let n = tq_size(s);
        tq_fill(m, s, tq_ch(s), n);
        let t0 = sk_now_us();
        tq_one(m, s, n, 0);
        us0 = us0 + sk_now_us() - t0;
        tq_drains(14);
        s = s + 1;
    }
    // nothing queued here at the hand-over (np_nq_start drops a member
    // with bytes still queued: they cannot move to a sender)
    if tq_settle(14, tq_sent[1], tq_sent[2], tq_sent[3], 60000) != 1 || np_nq_start(ns) != ns || np_nq_stat(14) != ns {
        return 1;
    }
    let ok = tq_settle(14, tq_sent[1], tq_sent[2], tq_sent[3], 60000);
    let hok = ok == 1 && np_nq == 1 && tq_got[1] == tq_sent[1] && tq_got[2] == tq_sent[2] && tq_got[3] == tq_sent[3];

    // frame: nq_build's entry bytes against np_build's frame
    let fok = 1;
    let chs = 0;
    while chs < 8 fuel 8 {
        let ep = 0;
        if chs % 2 == 1 {
            ep = 18446744073709551615 - chs;
        }
        let n = 9 + chs * 300;
        tq_fill(m, chs, chs, n);
        let mn = np_build(chs, ep, m, n);
        let o = np_qhead % NQ_RING;
        if o > NQ_RING - 4096 || mn == 0 || nq_build(1, chs, ep, m, n) != 1 {
            fok = 0;
        } else {
            let e = np_qsh() + NQ_HDR + o;
            if load64(e + 8) != mn || mem_eq(e + NQ_EH, np_txbuf(), mn) != 1 {
                fok = 0;
            }
        }
        chs = chs + 1;
    }
    tq_report(bufaddr(tq_m_frame), fok);

    // order (the first 3,000 after the hand-over also finish its check)
    let us1 = 0;
    let k0 = np_nq_stat(12);
    while s < 23000 fuel 20000 {
        let n = tq_size(s);
        tq_fill(m, s, tq_ch(s), n);
        let t0 = sk_now_us();
        tq_one(m, s, n, 0);
        if s < 6000 {
            us1 = us1 + sk_now_us() - t0;
        }
        tq_drains(14);
        s = s + 1;
    }
    let k1 = np_nq_stat(12) - k0;
    ok = tq_settle(14, tq_sent[1], tq_sent[2], tq_sent[3], 60000);
    tq_report(bufaddr(tq_m_handover), hok && ok == 1 && tq_bad[1] == 0 && tq_bad[2] == 0 && tq_bad[3] == 0);
    tq_report(bufaddr(tq_m_order), ok == 1 && tq_bad[1] == 0 && tq_bad[2] == 0 && tq_bad[3] == 0 && tq_got[1] == tq_sent[1] && tq_got[2] == tq_sent[2] && tq_got[3] == tq_sent[3] && np_nq_stat(4) == 0 && np_nq_stat(10) == 0);
    // the send calls' own time (indicative), 3,000 each: inline, then
    // with the sender (and its wake-ups sent)
    tq_dnum(us0);
    tq_dnum(us1);
    tq_dnum(k1);
    tq_dnum(tq_sent[1]);
    tq_dnum(tq_sent[2]);
    tq_dnum(tq_sent[3]);
    tq_dnum(np_nq_stat(7));
    tq_dnum(np_nq_stat(8));
    tq_dnum(np_nq_stat(9));
    tq_dnum(np_nq_stat(4));
    tq_dnum(np_nq_stat(10));
    tq_dnum(np_nq_stat(15));
    tq_dend();

    // ring: sender 0 stopped, the ring fills; the other sender's members
    // get every frame the ring took meanwhile
    let om = tq_other(ns);
    syscall6(62, np_qpids[0], 19, 0, 0, 0, 0);
    let f0 = np_nq_stat(10);
    let took = 0;
    while s < 23300 fuel 300 {
        tq_fill(m, s, 6, 262144);
        if np_bcast(6, 0, m, 262144) == 3 {
            took = took + 1;
            tq_sent[1] = tq_sent[1] + 1;
            tq_sent[2] = tq_sent[2] + 1;
            tq_sent[3] = tq_sent[3] + 1;
        }
        // the other sender's members read on meanwhile
        if om != 0 {
            tq_drains(om);
        }
        s = s + 1;
    }
    let refused = np_nq_stat(10) - f0;
    tq_want[1] = tq_sent[1];
    tq_want[2] = tq_sent[2];
    tq_want[3] = tq_sent[3];
    let oth = 1;
    if om != 0 {
        oth = tq_settlew(om, 60000);
    }
    syscall6(62, np_qpids[0], 18, 0, 0, 0, 0);
    ok = tq_settle(14, tq_sent[1], tq_sent[2], tq_sent[3], 60000);
    tq_report(bufaddr(tq_m_ring), ok == 1 && oth == 1 && took > 100 && refused > 0 && refused + took == 300 && tq_bad[1] == 0 && tq_bad[2] == 0 && tq_bad[3] == 0 && np_nq_stat(11) >= 3 * refused);
    tq_dnum(took);
    tq_dnum(refused);
    tq_dnum(oth);
    tq_dnum(ok);
    tq_dnum(tq_bad[1] + tq_bad[2] + tq_bad[3]);
    tq_dnum(np_nq_stat(11));
    tq_dend();

    // reader: member 3 stops reading
    let d0 = np_nq_stat(4);
    let s3 = tq_got[3];
    ok = 1;
    while s < 23400 fuel 100 {
        tq_one(m, s, 1048000, 0);
        if tq_settle(6, tq_sent[1], tq_sent[2], 0, 10000) == 0 {
            ok = 0;
        }
        s = s + 1;
    }
    let qd = np_nq_stat(4) - d0;
    let conn3 = np_fd[3] != U64_ALL;
    // what member 3 reads now is still in order (tq_check: only up)
    tq_settle(8, 0, 0, U64_ALL, 2000);
    tq_report(bufaddr(tq_m_reader), ok == 1 && qd > 0 && conn3 && tq_bad[3] == 0 && tq_got[3] > s3 && tq_got[1] == tq_sent[1] && tq_got[2] == tq_sent[2]);
    tq_dnum(qd);
    tq_dnum(tq_got[3] - s3);
    tq_dend();
    tq_sent[3] = tq_got[3];

    // wrap: member 1 stops reading while 100 KB messages to it alone fill
    // its outbound buffer, then reads them all
    let wr0 = np_nq_stat(15);
    let qd0 = np_nq_stat(4);
    let g1w = tq_got[1];
    let sw = 0;
    let n1 = 0;
    while n1 < 400 && np_nq_stat(15) == wr0 fuel 400 {
        tq_fill(m, s, 6, 100000);
        if np_send(1, 6, 0, m, 100000) == 1 {
            sw = sw + 1;
        }
        s = s + 1;
        n1 = n1 + 1;
        // the others keep reading (pings), member 1 not
        tq_drains(12);
        sk_sleep_ms(2);
    }
    // a few more past the wrap: they go below the queued bytes
    let n2 = 0;
    while n2 < 4 fuel 4 {
        tq_fill(m, s, 6, 100000);
        if np_send(1, 6, 0, m, 100000) == 1 {
            sw = sw + 1;
        }
        s = s + 1;
        n2 = n2 + 1;
    }
    let wraps = np_nq_stat(15) - wr0;
    // member 1 reads again until what it was sent arrived or was dropped
    let t0w = sk_now_ms();
    let wq = 0;
    while sk_now_ms() < t0w + 60000 fuel 100000000 {
        tq_drains(14);
        wq = np_nq_stat(4) - qd0;
        if tq_got[1] - g1w + wq >= sw {
            break;
        }
    }
    tq_settle(14, 0, 0, 0, 200);
    let gw = tq_got[1] - g1w;
    tq_report(bufaddr(tq_m_wrap), wraps > 0 && tq_bad[1] == 0 && gw > 0 && gw <= sw && gw + wq >= sw && np_fd[1] != U64_ALL);
    tq_dnum(sw);
    tq_dnum(gw);
    tq_dnum(wq);
    tq_dnum(wraps);
    tq_dend();
    tq_sent[1] = tq_got[1];
    tq_sent[2] = tq_got[2];
    tq_sent[3] = tq_got[3];

    // cut: member 2 (and with two senders member 3, one on each) closes
    // its socket mid-stream
    let cm = 4;
    if ns > 1 {
        cm = 12;
    }
    let lm = 14 ^ cm;
    let k2 = 1;
    while k2 < TQ_K fuel TQ_K {
        tq_want[k2] = tq_got[k2];
        k2 = k2 + 1;
    }
    while s < 25400 fuel 2000 {
        if s == 24000 {
            k2 = 1;
            while k2 < TQ_K fuel TQ_K {
                if ((cm >> k2) & 1) == 1 {
                    sys_close(tq_fd[k2]);
                    tq_fd[k2] = U64_ALL;
                }
                k2 = k2 + 1;
            }
        }
        let mk = tq_one(m, s, tq_size(s), 0);
        k2 = 1;
        while k2 < TQ_K fuel TQ_K {
            if ((lm >> k2) & 1) == 1 && ((mk >> k2) & 1) == 1 {
                tq_want[k2] = tq_want[k2] + 1;
            }
            k2 = k2 + 1;
        }
        tq_drains(lm);
        s = s + 1;
    }
    ok = tq_settlew(lm, 60000);
    let t = 0;
    while (np_fd[2] != U64_ALL || (cm == 12 && np_fd[3] != U64_ALL)) && t < 1000 fuel 1000 {
        np_poll(5);
        t = t + 1;
    }
    let lok = 1;
    k2 = 1;
    while k2 < TQ_K fuel TQ_K {
        if ((lm >> k2) & 1) == 1 && (tq_got[k2] != tq_want[k2] || tq_bad[k2] != 0) {
            lok = 0;
        }
        if ((cm >> k2) & 1) == 1 && np_fd[k2] != U64_ALL {
            lok = 0;
        }
        k2 = k2 + 1;
    }
    tq_report(bufaddr(tq_m_cut), ok == 1 && lok == 1);

    // redial: each cut member again, a fresh handshake
    ok = 1;
    k2 = 1;
    while k2 < TQ_K fuel TQ_K {
        if ((cm >> k2) & 1) == 1 && tq_dial(k2, sks + 32 * k2, keys) != 1 {
            ok = 0;
        }
        k2 = k2 + 1;
    }
    k2 = 1;
    while k2 < TQ_K fuel TQ_K {
        tq_want[k2] = tq_got[k2];
        k2 = k2 + 1;
    }
    let wc = 0;
    while s < 27400 fuel 2000 {
        let mk = tq_one(m, s, tq_size(s), 0);
        k2 = 1;
        while k2 < TQ_K fuel TQ_K {
            if ((mk >> k2) & 1) == 1 {
                tq_want[k2] = tq_want[k2] + 1;
                if k2 == 2 {
                    wc = wc + 1;
                }
            }
            k2 = k2 + 1;
        }
        tq_drains(14);
        s = s + 1;
    }
    let ok2 = tq_settlew(14, 60000);
    let rok = 1;
    k2 = 1;
    while k2 < TQ_K fuel TQ_K {
        if tq_got[k2] != tq_want[k2] || tq_bad[k2] != 0 {
            rok = 0;
        }
        k2 = k2 + 1;
    }
    tq_report(bufaddr(tq_m_redial), ok == 1 && ok2 == 1 && rok == 1 && np_connected() == 3 && wc > 1000);
    tq_dnum(np_nq_stat(4));
    tq_dnum(np_nq_stat(6));
    tq_dnum(np_nq_stat(7));
    tq_dnum(np_nq_stat(8));
    tq_dnum(np_nq_stat(9));
    tq_dnum(np_nq_stat(13));
    tq_dend();
    return tq_fail != 0;
}
