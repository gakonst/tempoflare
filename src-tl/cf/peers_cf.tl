// net/peers.tl's API (npv_init, np_poll, np_send, np_bcast, ...) over the
// host's connections: the Validator DO's inbound byte streams (WebSockets
// a tunnel opens, each one TCP connection of a peer to this validator),
// in place of sockets, poll(2) and the shared outbound map. Build in place
// of net/peers.tl, after net/stream.tl, net/conn.tl, net/p2p.tl and
// src-tl/cf/abi.tl. Names np_ (the API) and pcf_ (the host side).
//
// The host gives three events (src-tl/cf/val_step.tl passes them on):
//   pcf_open(conn, now)         a peer connected (a pending handshake slot)
//   pcf_data(conn, len, now)    bytes from it, at tf_in() + 4 (len of them)
//   pcf_close(conn)             it went away
// and takes two actions: TF_ACT_CONN_SEND ([u32 conn][bytes]) and
// TF_ACT_CONN_CLOSE ([u32 conn]). Each connection is authenticated as
// net/peers.tl does it as the listener: the dialer's key must be a
// committee member's (not ours), then SAKE (ns_listen_start, ns_listen_end)
// and CUPS V0 records (ns_seal, ns_open1). Nothing blocks: bytes wait in
// the member's receive buffer until np_poll reads a whole record, and a
// sealed record leaves as one CONN_SEND action of the step (the host sends
// it once the step's transaction committed).
//
// This validator only listens (np_dial gives 0): a Durable Object cannot
// accept TCP, and dialing out (cloudflare:sockets) is not wired yet, so the
// members whose key sorts after ours must dial us too (net/peers.tl: a
// member dials only the keys after its own), which a validator holding the
// committee's highest key gets.
//
// Sizes are static: NP_MAX members, each with NP_RBUF bytes of receive
// buffer (a message is at most NP_CAP bytes: a larger record drops the
// member), and NP_PEND pending handshakes of NP_HBUF bytes.

const NP_MAX = 16;
const NP_KEYB = 512;
const NP_PEND = 8;
const NP_PING = 5000;
const NP_CAP = 262144;
const NP_RCAP = 262208;
const NP_RBUF = 524416;
const NP_RALL = 8390656;      // NP_MAX * NP_RBUF
const NP_HS_MS = 10000;
const NP_HBUF = 4096;
const NP_HALL = 32768;        // NP_PEND * NP_HBUF
const NP_HCB = 36864;         // NP_PEND * NS_BYTES
const NP_RECX = 36;
const NP_SBUF = 262400;       // a sealed record: NP_CAP + NP_RECX, and more

// TL_NETPROF's buckets (net/peers.tl), always off here.
const NP_PF_SEAL = 0;
const NP_PF_OPEN = 1;
const NP_PF_WR = 2;
const NP_PF_RD = 3;
const NP_PF_POLL = 4;
const NP_PF_FRAME = 5;
const NP_PF_GSEND = 6;
const NP_PF_GRECV = 7;
const NP_PF_BP = 8;
const NP_PF_CH3S = 9;
const NP_PF_CH3R = 10;
const NP_PF_ENQ = 11;
var np_pf_on: u64;
var np_pf_us: [u64; 12];
var np_pf_n: [u64; 12];
var np_pf_il: [u64; 12];
var np_pf_bi: [u64; 8];
var np_pf_bo: [u64; 8];
var np_pf_t0: u64;
var np_pf_cns: u64;
var np_pf_tip: u64;
var np_pf_frd: u64;
var np_nq: u64;
var np_nr: u64;

var np_fd: [u64; NP_MAX];      // member i's connection id, U64_ALL: none
var np_c: [u64; NP_MAX];
var np_ro: [u64; NP_MAX];      // member i's unread bytes: [np_ro, np_rn) of its buffer
var np_rn: [u64; NP_MAX];
var np_keys: u64;
@range(16) var np_n: u64;
var np_me: u64;
@span(32) var np_sk: u64;
var np_ns: u64;
var np_nsn: u64;
var np_buf: u64;
var npv_out: u64;
var np_tx: u64;
var np_sb: u64;
var np_rb: u64;
var np_lping: u64;
@range(16) var np_rr: u64;

var np_hfd: [u64; NP_PEND];
var np_hst: [u64; NP_PEND];    // 0 the dialer's key, 1 Syn, 2 Ack
var np_hn: [u64; NP_PEND];
var np_hdl: [u64; NP_PEND];
var np_hc: u64;
var np_hb: u64;
var np_hsa: [u8; 320];
var np_hpeer: [u8; 32];

var np_from: u64;
var np_ch: u64;
var np_epoch: Epoch;
var np_msg: u64;
var np_len: Len;

var np_accepts: u64;
var np_rejects: u64;
var np_evicts: u64;
var np_drops: u64;
var np_pings: u64;
var np_msgs: u64;
var np_bad: u64;
var np_sent: u64;
var np_qdrops: u64;
var np_bytes_in: u64;
var np_bytes_out: u64;
var np_b3_n: u64;
var np_b3_ahead: u64;
var np_b3_amax: u64;
var np_b3_out: u64;
var np_b3_omax: u64;
var np_b3_done: u64;
var np_rx3_first: u64;
var np_rx3_done: u64;

@span(sk, 32, keys, NP_KEYB) fn npv_init(sk: u64, ns: u64, nsn: u64, keys: u64, n: u64, me: u64) -> u64 {
    np_sk = sk;
    np_ns = ns;
    np_nsn = nsn;
    np_keys = keys;
    if n > NP_MAX {
        np_n = NP_MAX;
    } else {
        np_n = n;
    }
    np_me = me;
    if np_buf == 0 {
        np_buf = mem_alloc8(NP_RCAP);
        npv_out = mem_alloc8(NP_RCAP);
        np_tx = mem_alloc8(NP_RCAP);
        np_sb = mem_alloc8(NP_SBUF);
        np_rb = mem_alloc8(NP_RALL);
        np_hc = mem_alloc8(NP_HCB);
        np_hb = mem_alloc8(NP_HALL);
    }
    let i = 0;
    while i < NP_MAX fuel NP_MAX {
        np_fd[i] = U64_ALL;
        if np_c[i] == 0 {
            np_c[i] = mem_alloc8(NS_BYTES);
        }
        np_ro[i] = 0;
        np_rn[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < NP_PEND fuel NP_PEND {
        np_hfd[i] = U64_ALL;
        i = i + 1;
    }
    return 0;
}

@trusted("np_c[i] is 0 or the NS_BYTES-byte mem_alloc8 block npv_init made (its only assignment); halts on 0") @span(return, NS_BYTES) @pre(i < NP_MAX) fn np_g_c(i: u64) -> u64 {
    let c = np_c[i];
    if c == 0 {
        rt_fatal(70);
        return 0;
    }
    return c;
}

@trusted("np_buf is 0 or npv_init's NP_RCAP-byte block (its only assignment); halts on 0") @span(return, NP_RCAP) fn np_g_buf() -> u64 {
    if np_buf == 0 {
        rt_fatal(70);
        return 0;
    }
    return np_buf;
}

@trusted("npv_out is 0 or npv_init's NP_RCAP-byte block (its only assignment); halts on 0") @span(return, NP_RCAP) fn np_g_out() -> u64 {
    if npv_out == 0 {
        rt_fatal(70);
        return 0;
    }
    return npv_out;
}

@trusted("np_tx is 0 or npv_init's NP_RCAP-byte block (its only assignment); halts on 0") @span(return, NP_RCAP) fn np_txbuf() -> u64 {
    if np_tx == 0 {
        rt_fatal(70);
        return 0;
    }
    return np_tx;
}

@trusted("np_sb is 0 or npv_init's NP_SBUF-byte block (its only assignment); halts on 0") @span(return, NP_SBUF) fn np_g_sb() -> u64 {
    if np_sb == 0 {
        rt_fatal(70);
        return 0;
    }
    return np_sb;
}

@trusted("np_rb is 0 or npv_init's NP_RALL-byte block (its only assignment); halts on 0") @span(return, NP_RALL) fn np_g_rall() -> u64 {
    if np_rb == 0 {
        rt_fatal(70);
        return 0;
    }
    return np_rb;
}

@trusted("np_hc is 0 or npv_init's NP_HCB-byte block (its only assignment); halts on 0") @span(return, NP_HCB) fn np_g_hc() -> u64 {
    if np_hc == 0 {
        rt_fatal(70);
        return 0;
    }
    return np_hc;
}

@trusted("np_hb is 0 or npv_init's NP_HALL-byte block (its only assignment); halts on 0") @span(return, NP_HALL) fn np_g_hall() -> u64 {
    if np_hb == 0 {
        rt_fatal(70);
        return 0;
    }
    return np_hb;
}

@trusted("np_sk is 0 or npv_init's 32-byte sk (its @span); halts on 0") @span(return, 32) fn np_g_sk() -> u64 {
    if np_sk == 0 {
        rt_fatal(70);
        return 0;
    }
    return np_sk;
}

// Member i's receive buffer.
@span(return, NP_RBUF) @pre(i < NP_MAX) fn np_g_rb(i: u64) -> u64 {
    return mem_sl(np_g_rall(), NP_RALL, i * NP_RBUF, NP_RBUF);
}

// Pending slot p's frame buffer and handshake state.
@span(return, NP_HBUF) @pre(p < NP_PEND) fn np_hslot(p: u64) -> u64 {
    return mem_sl(np_g_hall(), NP_HALL, p * NP_HBUF, NP_HBUF);
}

@span(return, NS_BYTES) @pre(p < NP_PEND) fn np_hcs(p: u64) -> u64 {
    return mem_sl(np_g_hc(), NP_HCB, p * NS_BYTES, NS_BYTES);
}

// The message np_poll returned, its first n bytes as a span (in np_buf).
@span(return, n) fn np_msg_sl(n: u64) -> u64 {
    return mem_sl(np_g_buf(), NP_RCAP, wsub(np_msg, np_buf), n);
}

@total fn np_grow(n: u64) -> u64 {
    if n > np_n && n <= NP_MAX {
        np_n = n;
    }
    return 0;
}

// No outbound connections from a Durable Object yet: every member dials us.
fn np_dial(i: u64, ip: u64, port: u64) -> u64 {
    return 0;
}

// The host listens (its tunnel's WebSockets are the accepted connections).
fn np_listen(port: u64) -> u64 {
    return 1;
}

@trusted("np_keys is 0 or npv_init's keys, which npv_init's @span(keys, NP_KEYB) proves maps NP_KEYB bytes; i < np_n <= NP_MAX is checked; halts otherwise") @span(return, 32) @pre(i < NP_MAX) fn np_key(i: u64) -> u64 {
    if np_keys == 0 || i >= np_n || i >= NP_MAX {
        rt_fatal(70);
        return 0;
    }
    return mem_at(np_keys, NP_KEYB, 32 * i);
}

@span(pk, 32) fn np_index(pk: u64) -> u64 {
    let i = 0;
    while i < np_n fuel NP_MAX {
        if ns_eq(np_key(i), pk, 32) == 1 {
            return i;
        }
        i = i + 1;
    }
    return U64_ALL;
}

// ---- actions ----

@total fn pcf_rec_le32(v: u64) -> u64 {
    tf_rec_u8(v & 255);
    tf_rec_u8((v >> 8) & 255);
    tf_rec_u8((v >> 16) & 255);
    return tf_rec_u8((v >> 24) & 255);
}

// CONN_CLOSE of conn.
fn pcf_emit_close(conn: u64) -> u64 {
    if tf_rec_open(TF_ACT_CONN_CLOSE) == 0 {
        return 0;
    }
    pcf_rec_le32(conn);
    return tf_rec_close();
}

// CONN_SEND of the n bytes at a to conn: 1 queued, 0 no room.
@span(a, n) fn pcf_emit_send(conn: u64, a: u64, n: u64) -> u64 {
    if tf_rec_open(TF_ACT_CONN_SEND) == 0 {
        return 0;
    }
    pcf_rec_le32(conn);
    tf_rec_mem(a, n);
    if tf_rec_close() == 0 {
        return 0;
    }
    np_bytes_out = wadd(np_bytes_out, n);
    return 1;
}

// ---- members ----

@span(c, NS_BYTES) @pre(i < NP_MAX) fn np_take(i: u64, c: u64, conn: u64) -> u64 {
    if np_fd[i] != U64_ALL && np_fd[i] != conn {
        pcf_emit_close(np_fd[i]);
    }
    ns_copy(np_g_c(i), c, NS_BYTES);
    np_fd[i] = conn;
    np_ro[i] = 0;
    np_rn[i] = 0;
    return 0;
}

@pre(i < NP_MAX) fn np_drop(i: u64) -> u64 {
    if np_fd[i] != U64_ALL {
        pcf_emit_close(np_fd[i]);
        np_fd[i] = U64_ALL;
        np_drops = mem_inc(np_drops);
    }
    np_ro[i] = 0;
    np_rn[i] = 0;
    return 0;
}

fn np_connected() -> u64 {
    let c = 0;
    let i = 0;
    while i < np_n fuel NP_MAX {
        if np_fd[i] != U64_ALL {
            c = mem_inc(c);
        }
        i = i + 1;
    }
    return c;
}

// The member speaking over conn, U64_ALL when none.
fn pcf_member(conn: u64) -> u64 {
    let i = 0;
    while i < NP_MAX fuel NP_MAX {
        if np_fd[i] == conn {
            return i;
        }
        i = i + 1;
    }
    return U64_ALL;
}

// The pending slot of conn, NP_PEND when none.
fn pcf_pending(conn: u64) -> u64 {
    let p = 0;
    while p < NP_PEND fuel NP_PEND {
        if np_hfd[p] == conn {
            return p;
        }
        p = p + 1;
    }
    return NP_PEND;
}

// The n bytes at s to d, ascending (d <= s or the ranges apart: a move down).
@span(d, n, s, n) fn pcf_copy(d: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < NP_RBUF fuel NP_RBUF {
        store8(d + i, load8(s + i));
        i = i + 1;
    }
    return 0;
}

// Appends the n bytes at a to member i's receive buffer (its unread bytes
// moved to the start when they would not fit after it): 0 when they still
// do not fit (the caller drops the member).
@span(a, n) @pre(i < NP_MAX) fn pcf_rx_add(i: u64, a: u64, n: u64) -> u64 {
    let b = np_g_rb(i);
    let ro = np_ro[i];
    let rn = np_rn[i];
    if ro > rn || rn > NP_RBUF {
        return 0;
    }
    if n > NP_RBUF - rn {
        let k = rn - ro;
        pcf_copy(mem_sl(b, NP_RBUF, 0, k), mem_sl(b, NP_RBUF, ro, k), k);
        ro = 0;
        rn = k;
        np_ro[i] = 0;
        np_rn[i] = k;
    }
    if n > NP_RBUF - rn {
        return 0;
    }
    pp_cpy(mem_sl(b, NP_RBUF, rn, n), n, a, n);
    np_rn[i] = rn + n;
    return 1;
}

// ---- pending handshakes (the listener side of net/conn.tl's nc_listen) ----

@pre(p < NP_PEND) fn np_hreject(p: u64) -> u64 {
    if np_hfd[p] != U64_ALL {
        pcf_emit_close(np_hfd[p]);
        np_hfd[p] = U64_ALL;
    }
    np_rejects = mem_inc(np_rejects);
    return 0;
}

// A new connection: a free pending slot, or the oldest one's.
fn pcf_open(conn: u64, now: u64) -> u64 {
    let p = NP_PEND;
    let q = 0;
    while q < NP_PEND fuel NP_PEND {
        if p == NP_PEND && np_hfd[q] == U64_ALL {
            p = q;
        }
        q = q + 1;
    }
    if p >= NP_PEND {
        p = 0;
        q = 1;
        while q < NP_PEND fuel NP_PEND {
            if np_hdl[q] < np_hdl[p] {
                p = q;
            }
            q = q + 1;
        }
        np_hreject(p);
        np_evicts = mem_inc(np_evicts);
    }
    if p >= NP_PEND {
        pcf_emit_close(conn);
        return 0;
    }
    np_hfd[p] = conn;
    np_hst[p] = 0;
    np_hn[p] = 0;
    np_hdl[p] = mem_add(now, NP_HS_MS);
    return 1;
}

// The SynAck of the 136 bytes at sa, framed after them in sa's 320.
@span(sa, 320) fn np_hframe(sa: u64) -> u64 {
    return ns_frame_s(sa + NS_SYNACK, 320 - NS_SYNACK, sa, NS_SYNACK);
}

// Drops the first k of pending slot p's buffered bytes.
@pre(p < NP_PEND) fn pcf_hshift(p: u64, k: u64) -> u64 {
    let hb = np_hslot(p);
    let n = np_hn[p];
    if k >= n || n > NP_HBUF {
        np_hn[p] = 0;
        return 0;
    }
    let m = wsub(n, k);
    pcf_copy(mem_sl(hb, NP_HBUF, 0, m), mem_sl(hb, NP_HBUF, k, m), m);
    np_hn[p] = m;
    return 0;
}

// One handshake stage of pending slot p once its frame is whole: 0 more
// bytes needed, 1 a stage done (call again), 2 the connection became a
// member's, 3 rejected.
@pre(p < NP_PEND) fn pcf_hstep(p: u64) -> u64 {
    let conn = np_hfd[p];
    if conn == U64_ALL {
        return 3;
    }
    let want = 32;
    if np_hst[p] == 1 {
        want = NS_SYN;
    }
    let w1 = want + 1;
    if np_hn[p] < w1 {
        return 0;
    }
    let hs = np_hslot(p);
    if ns_unframe(hs, w1, want) != 1 {
        np_hreject(p);
        return 3;
    }
    let c = np_hcs(p);
    if np_hst[p] == 0 {
        let i = np_index(hs + 1);
        if i >= NP_MAX || i == np_me {
            np_hreject(p);
            return 3;
        }
        ns_copy(c + NS_PEER, hs + 1, 32);
        np_hst[p] = 1;
        pcf_hshift(p, w1);
        return 1;
    }
    if np_hst[p] == 1 {
        let peer = bufaddr(np_hpeer);
        ns_copy(peer, c + NS_PEER, 32);
        nc_init(c, 0, 0, np_g_sk());
        let sa = bufaddr(np_hsa);
        if ns_listen_start(c, np_ns, np_nsn, peer, hs + 1, sa) != NsErr.None {
            np_hreject(p);
            return 3;
        }
        let k = np_hframe(sa);
        if k > 320 - NS_SYNACK {
            np_hreject(p);
            return 3;
        }
        if pcf_emit_send(conn, mem_sl(sa, 320, NS_SYNACK, k), k) == 0 {
            np_hreject(p);
            return 3;
        }
        np_hst[p] = 2;
        pcf_hshift(p, w1);
        return 1;
    }
    if ns_listen_end(c, hs + 1) != NsErr.None {
        np_hreject(p);
        return 3;
    }
    let i = np_index(c + NS_PEER);
    if i >= NP_MAX || i == np_me {
        np_hreject(p);
        return 3;
    }
    pcf_hshift(p, w1);
    np_take(i, c, conn);
    // bytes past the Ack: the member's first records
    let rest = np_hn[p];
    if rest > 0 && rest <= NP_HBUF {
        if pcf_rx_add(i, hs, rest) == 0 {
            np_drop(i);
        }
    }
    np_hn[p] = 0;
    np_hfd[p] = U64_ALL;
    np_accepts = mem_inc(np_accepts);
    return 2;
}

fn np_hexpire(now: u64) -> u64 {
    let p = 0;
    while p < NP_PEND fuel NP_PEND {
        if np_hfd[p] != U64_ALL && now >= np_hdl[p] {
            np_hreject(p);
        }
        p = p + 1;
    }
    return 0;
}

// ---- host events ----

// CONN_DATA: the len - 4 bytes at tf_in() + 4 from conn.
fn pcf_data(conn: u64, len: u64, now: u64) -> u64 {
    if len < 4 || len > TF_IN_CAP {
        return 0;
    }
    let n = len - 4;
    let a = mem_sl(tf_in(), TF_IN_CAP, 4, n);
    np_bytes_in = wadd(np_bytes_in, n);
    let i = pcf_member(conn);
    if i < NP_MAX {
        if pcf_rx_add(i, a, n) == 0 {
            np_bad = mem_inc(np_bad);
            np_drop(i);
        }
        return 0;
    }
    let p = pcf_pending(conn);
    if p >= NP_PEND {
        pcf_emit_close(conn);
        return 0;
    }
    let h = np_hn[p];
    if h > NP_HBUF || n > NP_HBUF - h {
        np_hreject(p);
        return 0;
    }
    pp_cpy(mem_sl(np_hslot(p), NP_HBUF, h, n), n, a, n);
    np_hn[p] = h + n;
    let st = 0;
    while st < 4 fuel 4 {
        let r = pcf_hstep(p);
        if r != 1 {
            break;
        }
        st = st + 1;
    }
    return 0;
}

fn pcf_close(conn: u64) -> u64 {
    let i = pcf_member(conn);
    if i < NP_MAX {
        np_fd[i] = U64_ALL;
        np_ro[i] = 0;
        np_rn[i] = 0;
        np_drops = mem_inc(np_drops);
        return 0;
    }
    let p = pcf_pending(conn);
    if p < NP_PEND {
        np_hfd[p] = U64_ALL;
        np_hn[p] = 0;
    }
    return 0;
}

// ---- inbound records ----

// pp_mux over the len bytes at mb + moff inside mb's span of mbn.
@span(mb, mbn) fn np_mux(mb: u64, mbn: u64, moff: u64, mlen: u64) -> u64 {
    if moff > mbn || mlen > mbn - moff {
        return 0;
    }
    return pp_mux(mb + moff, mlen);
}

// One whole record of member i: 1 a data message (np_*), 0 a ping or not
// usable, 2 no whole record buffered.
@pre(i < NP_MAX) fn np_read1(i: u64) -> u64 {
    let b = np_g_rb(i);
    let ro = np_ro[i];
    let rn = np_rn[i];
    if ro > rn || rn > NP_RBUF {
        np_drop(i);
        return 2;
    }
    let have = rn - ro;
    if have == 0 {
        return 2;
    }
    let r = mem_sl(b, NP_RBUF, ro, have);
    let fl = ns_v0_len(r, have);
    if fl == NS_FAIL {
        if have >= 5 {
            np_bad = mem_inc(np_bad);
            np_drop(i);
        }
        return 2;
    }
    if fl < 16 || fl > NP_CAP + 16 {
        np_bad = mem_inc(np_bad);
        np_drop(i);
        return 2;
    }
    let vl = ns_vlen;
    let total = vl + fl;
    if have < total {
        return 2;
    }
    np_ro[i] = ro + total;
    if np_ro[i] == np_rn[i] {
        np_ro[i] = 0;
        np_rn[i] = 0;
    }
    let n = ns_open1(np_g_c(i), mem_sl(r, have, vl, fl), fl, np_g_buf());
    if n == NS_FAIL || n > NP_RCAP {
        np_bad = mem_inc(np_bad);
        np_drop(i);
        return 2;
    }
    if pp_decode(np_g_buf(), n, NP_CAP) == 0 {
        np_bad = mem_inc(np_bad);
        return 0;
    }
    if pp_kind == 1 {
        np_pings = mem_inc(np_pings);
        return 0;
    }
    np_from = i;
    np_ch = pp_ch;
    np_msg = mem_add(np_buf, pp_off);
    np_len = pp_len;
    np_epoch = 0;
    if np_ch <= 2 || np_ch == 5 {
        if np_mux(np_g_buf(), NP_RCAP, pp_off, np_len) == 0 {
            np_bad = mem_inc(np_bad);
            return 0;
        }
        np_epoch = pp_sub;
        np_msg = mem_add(np_msg, pp_off);
        np_len = pp_len;
    }
    np_msgs = mem_inc(np_msgs);
    return 1;
}

fn np_ping_all(now: u64) -> u64 {
    if now < mem_add(np_lping, NP_PING) {
        return 0;
    }
    np_lping = now;
    let i = 0;
    while i < np_n fuel NP_MAX {
        if np_fd[i] != U64_ALL {
            np_send_framed(i, np_g_out(), pp_ping(np_g_out()));
        }
        i = i + 1;
    }
    return 0;
}

// The next message any member sent (round robin), never waiting: 1 with
// np_from, np_ch, np_epoch, np_msg and np_len set, 0 when none is whole.
fn np_poll(ms: Millis) -> u64 {
    let now = sk_now_ms();
    np_ping_all(now);
    np_hexpire(now);
    let j = 0;
    while j < np_n fuel NP_MAX {
        let i = (np_rr + j) % np_n;
        if i < NP_MAX && np_fd[i] != U64_ALL {
            let k = 0;
            while k < 4096 fuel 4096 {
                let r = np_read1(i);
                if r == 1 {
                    if np_n > 0 {
                        np_rr = wadd(i, 1) % np_n;
                    }
                    return 1;
                }
                if r == 2 || np_fd[i] == U64_ALL {
                    break;
                }
                k = k + 1;
            }
        }
        j = j + 1;
    }
    return 0;
}

// ---- outbound ----

// Seals plaintext m (mn bytes) to member i as one CONN_SEND: 1 sent. A
// record sealed but not queued (the step's actions full) would leave a gap
// in the stream's nonces, so the member is dropped then.
@span(m, mn) fn np_send_framed(i: u64, m: u64, mn: u64) -> u64 {
    if i >= np_n || i >= NP_MAX || np_fd[i] == U64_ALL {
        return 0;
    }
    if mn > NP_CAP {
        np_qdrops = mem_inc(np_qdrops);
        return 0;
    }
    let sb = np_g_sb();
    let z = ns_seal(np_g_c(i), m, mn, sb);
    if z > NP_SBUF {
        np_drop(i);
        return 0;
    }
    if pcf_emit_send(np_fd[i], mem_sl(sb, NP_SBUF, 0, z), z) == 0 {
        np_qdrops = mem_inc(np_qdrops);
        np_drop(i);
        return 0;
    }
    np_sent = mem_inc(np_sent);
    return 1;
}

// The lookup Data message for (ch, epoch, msg) into np_txbuf(): its length,
// 0 when it would not fit a record.
@span(msg, n) fn np_build(ch: u64, epoch: Epoch, msg: u64, n: u64) -> u64 {
    if n > NP_CAP - 32 {
        return 0;
    }
    let p = np_g_out();
    let k = 0;
    if ch <= 2 || ch == 5 {
        k = pp_put_varint(p, epoch);
    }
    if k > 10 {
        return 0;
    }
    pp_cpy(mem_sl(p, NP_RCAP, k, n), n, msg, n);
    return pp_data_s(np_txbuf(), NP_RCAP, ch, p, k + n);
}

@span(msg, n) fn np_send(i: u64, ch: u64, epoch: Epoch, msg: u64, n: u64) -> u64 {
    let mn = np_build(ch, epoch, msg, n);
    if mn == 0 || mn > NP_RCAP {
        return 0;
    }
    return np_send_framed(i, mem_sl(np_txbuf(), NP_RCAP, 0, mn), mn);
}

@span(msg, n) fn np_bcast(ch: u64, epoch: u64, msg: u64, n: u64) -> u64 {
    return np_bcast_skip(ch, epoch, msg, n, 0);
}

@span(msg, n) fn np_bcast_skip(ch: u64, epoch: Epoch, msg: u64, n: u64, skip: u64) -> u64 {
    let mn = np_build(ch, epoch, msg, n);
    if mn == 0 || mn > NP_RCAP {
        return 0;
    }
    let c = 0;
    let i = 0;
    while i < np_n fuel NP_MAX {
        if i != np_me && (i >= 64 || ((skip >> i) & 1) == 0) {
            c = mem_add(c, np_send_framed(i, mem_sl(np_txbuf(), NP_RCAP, 0, mn), mn));
        }
        i = i + 1;
    }
    return c;
}

// ---- what drivers/sx_validator.tl's stat lines read of net/peers.tl ----

fn np_pf_ib(b: u64) -> u64 { return 0; }
fn np_pf_mark() -> u64 { return 0; }
fn np_pf_iclose_mk(b: u64) -> u64 { return 0; }
fn np_nq_stat(k: u64) -> u64 { return 0; }
fn np_nr_stat(k: u64) -> u64 { return 0; }
fn np_nq_start(n: u64) -> u64 { return 0; }
fn np_minflt() -> u64 { return 0; }
