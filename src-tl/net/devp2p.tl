// devp2p over RLPx: message framing with snappy (EIP-706), the p2p
// capability's Hello, Disconnect, Ping and Pong, and eth/68's Status.
// A blocking client side for one connection (the live driver); a node's
// poll loop (net/dpeers.tl) reuses the encoders and dp_take.
//
// Build: ... net/sock.tl net/ecies.tl net/rlpx.tl net/snappy.tl
// net/forkid.tl net/devp2p.tl.
// Message ids: p2p 0x00 Hello, 0x01 Disconnect, 0x02 Ping, 0x03 Pong; the
// only other capability offered is eth/68, so its messages start at 0x10
// (Status 0x10, Transactions 0x12, NewPooledTransactionHashes 0x18,
// GetPooledTransactions 0x19, PooledTransactions 0x1a).
//   dp_dial(c, fd, rnd) -> 0 | DP_E_*      auth, ack, secrets (rnd: 48
//       ECIES bytes then 200 padding bytes)
//   dp_send(c, fd, id, data, n) -> 0 | DpErr.Io
//   dp_recv(c, fd, ms) -> 0 (dp_id, dp_msg, dp_n) | DpErr.Timeout | DP_E_*
//   dp_hello(out, pub64) -> n;  dp_read_hello(msg, n) -> 0 | DpErr.Hello
//   dp_status(out, net, head32, genesis32, fhash, fnext) -> n
//   dp_read_status(msg, n) -> 0 | DpErr.Status
// Messages are capped at DP_CAP bytes (4 MiB) after decompression; a
// larger one is an error here (devp2p allows 16 MiB).

enum DpErr {
    None,
    Io,
    Hs,
    Mac,
    Big,
    Snappy,
    Rlp,
    Hello,
    Status,
    Timeout,
}
const DP_CAP = 4194304;
const DP_HS_MS = 10000;

// The buffers' sizes (dp_bufs).
const DP_IN = 4194368;
const DP_OUT = 4893482;
const DP_TMP = 4893418;
// The span a Hello or Status is written into (at most about 150 bytes).
const DP_MSG = 512;

var dp_in: u64;
var dp_out: u64;
var dp_tmp: u64;
var dp_id: u64;
var dp_msg: u64;
var dp_n: u64;
var dp_hs: [u8; 1024];

@once fn dp_bufs() -> u64 {
    if dp_in == 0 {
        dp_in = rt_alloc(DP_CAP + 64);
        dp_out = rt_alloc(DP_CAP + DP_CAP / 6 + 128);
        dp_tmp = rt_alloc(DP_CAP + DP_CAP / 6 + 64);
    }
    return 0;
}

// The buffers dp_bufs made (their only assignments: DP_IN, DP_OUT and
// DP_TMP bytes); each halts on 0.
@span(return, DP_IN) fn dp_inb() -> u64 {
    if dp_in == 0 {
        rt_fatal(70);
        return 0;
    }
    return dp_in;
}

@trusted("dp_out is 0 or the DP_OUT-byte block dp_bufs made (its only assignment); halts on 0") @span(return, DP_OUT) fn dp_outb() -> u64 {
    if dp_out == 0 {
        rt_fatal(70);
        return 0;
    }
    return dp_out;
}

@trusted("dp_tmp is 0 or the DP_TMP-byte block dp_bufs made (its only assignment); halts on 0") @span(return, DP_TMP) fn dp_tmpb() -> u64 {
    if dp_tmp == 0 {
        rt_fatal(70);
        return 0;
    }
    return dp_tmp;
}

@span(c, RX_SIZE, rnd, RX_RND) fn dp_dial(c: u64, fd: u64, rnd: u64) -> DpErr {
    let n = rx_auth(c, rnd, 200);
    if n == 0 {
        return DpErr.Hs;
    }
    if sk_write_all(fd, rx_at(c, RX_AUTH), n) != 0 {
        return DpErr.Io;
    }
    let b = bufaddr(dp_hs);
    if sk_read_exact(fd, b, 2, DP_HS_MS) != 0 {
        return DpErr.Io;
    }
    let sz = (dp_hs[0] << 8) | dp_hs[1];
    let pn = sz + 2;
    if pn > RX_PKT {
        return DpErr.Hs;
    }
    if sk_read_exact(fd, mem_at(b, RX_PKT, 2), sz, DP_HS_MS) != 0 {
        return DpErr.Io;
    }
    if rx_read_ack(c, dp_hs, pn) != RxErr.None {
        return DpErr.Hs;
    }
    return DpErr.None;
}

// k + w for w more bytes written at dp_tmp + k (past dp_tmp the old code
// overran the buffer).
fn dp_tmp_adv(k: u64, w: u64) -> u64 {
    if k > DP_TMP || w > DP_TMP - k {
        rt_fatal(70);
        return 0;
    }
    return k + w;
}

// The message id's RLP, copied to the front of dp_tmp.
var dp_ib: [u8; 16];

@span(c, RX_SIZE, data, n) fn dp_send(c: u64, fd: u64, id: u64, data: u64, n: u64) -> DpErr {
    dp_bufs();
    let t = dp_tmpb();
    let k = rlp_put_u64_s(dp_ib, 16, 0, id);
    if k > DP_TMP {
        rt_fatal(70);
        return DpErr.None;
    }
    rx_cps(t, DP_TMP, dp_ib, 16, k);
    if rx_ld(c, RX_SNAPPY) == 1 {
        k = dp_tmp_adv(k, sn_encode_at(data, n, t, DP_TMP, k));
    } else {
        rx_cpd(t, DP_TMP, k, data, n);
        k = dp_tmp_adv(k, n);
    }
    if k > DP_TMP {
        // dp_tmp_adv keeps it inside
        rt_fatal(70);
        return DpErr.None;
    }
    let f = rx_seal(c, t, k, dp_outb(), DP_OUT);
    if sk_write_all(fd, dp_out, f) != 0 {
        return DpErr.Io;
    }
    return DpErr.None;
}

// Take the frame-data at base[0..size]: the id, then the payload
// (decompressed into dp_tmp when snappy is on).
// sn_decode of the m bytes at byte off of (base, size) into dp_tmp.
@span(base, size) fn dp_unsnap(base: u64, size: u64, off: Off, m: u64) -> u64 {
    if off > size {
        rt_fatal(70);
        return 0;
    }
    return dp_unsnap_s(base + off, size - off, m);
}

@span(p, pn) fn dp_unsnap_s(p: u64, pn: u64, m: u64) -> u64 {
    if m > pn {
        rt_fatal(70);
        return 0;
    }
    return sn_decode(p, m, dp_tmpb(), DP_CAP);
}

@span(c, RX_SIZE, base, size) fn dp_take(c: u64, base: u64, size: u64) -> DpErr {
    let e = dp_lim(base, size);
    if rlp_u64(base, e) != 0 {
        return DpErr.Rlp;
    }
    dp_id = rd_val;
    let p = rd_end;
    if p > e {
        // the old length underflowed (trapped)
        rt_fatal(70);
        return DpErr.None;
    }
    let m = e - p;
    if rx_ld(c, RX_SNAPPY) == 1 {
        if p < base {
            // rlp_u64 parsed inside [base, e)
            rt_fatal(70);
            return DpErr.None;
        }
        let u = dp_unsnap(base, size, p - base, m);
        if u == U64_ALL {
            return DpErr.Snappy;
        }
        dp_msg = dp_tmp;
        dp_n = u;
        return DpErr.None;
    }
    dp_msg = p;
    dp_n = m;
    return DpErr.None;
}

// The received message dp_msg[0..dp_n] (dp_take set both: a slot's input
// frame or dp_tmp); the RLP readers keep every item inside it.
@trusted("dp_msg maps dp_n bytes (dp_take set both to the frame or dp_tmp); a..a+n inside it is checked here; halts otherwise") @span(return, n) fn dw_in_msg(a: u64, n: u64) -> u64 {
    if a < dp_msg || n > dp_n || a - dp_msg > dp_n - n {
        rt_fatal(70);
        return 0;
    }
    return a;
}

@span(c, RX_SIZE) fn dp_recv(c: u64, fd: u64, ms: Millis) -> DpErr {
    dp_bufs();
    let ib = dp_inb();
    let w = sk_wait(fd, ms);
    if w == 0 {
        return DpErr.Timeout;
    }
    if w == 2 {
        return DpErr.Io;
    }
    if sk_read_exact(fd, dp_in, 32, DP_HS_MS) != 0 {
        return DpErr.Io;
    }
    let size = rx_open_hdr(c, ib);
    if size == U64_ALL {
        return DpErr.Mac;
    }
    if size > DP_CAP {
        return DpErr.Big;
    }
    let bl = rx_body_len(size);
    if sk_read_exact(fd, dp_in, bl, DP_HS_MS) != 0 {
        return DpErr.Io;
    }
    if rx_open_body(c, ib, size, DP_IN) != 0 {
        return DpErr.Mac;
    }
    return dp_take(c, ib, size);
}

var dp_name: [u8; 16] = "tempolang/v0.1";
var dp_eth: [u8; 4] = "eth";

// The limit p + n of a message at p, as the old code computed it (the
// span is any length: an overflow traps in mem_at's addition as it did).
fn dp_lim(p: u64, n: u64) -> u64 {
    return mem_at(p, U64_ALL, n);
}

// The writer of Hello and Status: dp_p is the offset in dp_mb (DP_MSG
// bytes) of the next byte; the list's payload starts at dp_mb + 4, and
// dp_wend copies the finished list to out.
@range(512) var dp_p: u64;
var dp_mb: [u8; 512];

fn dp_adv(w: u64) -> u64 {
    if w > DP_MSG {
        rt_fatal(70);
        return 0;
    }
    let np = dp_p + w;
    if np > DP_MSG {
        rt_fatal(70);
        return 0;
    }
    dp_p = np;
    return 0;
}

fn dp_w8(v: u64) -> u64 {
    if dp_p >= DP_MSG {
        rt_fatal(70);
        return 0;
    }
    dp_mb[dp_p] = v & 255;
    return dp_adv(1);
}

fn dp_wu64(v: u64) -> u64 {
    return dp_adv(rlp_put_u64_s(dp_mb, DP_MSG, dp_p, v));
}

@span(src, n) fn dp_wbytes(src: u64, n: u64) -> u64 {
    return dp_adv(rlp_put_bytes_s(dp_mb, DP_MSG, dp_p, src, n));
}

// The list header in front of its payload in dp_mb, the whole list copied
// to out; the length.
@span(out, DP_MSG) fn dp_wend(out: u64) -> u64 {
    if dp_p < 4 {
        rt_fatal(70);
        return 0;
    }
    let ln = dp_p - 4;
    let h = rlp_hlen(ln);
    if h > 4 {
        rt_fatal(70);
        return 0;
    }
    rlp_put_hdr_s(dp_mb, DP_MSG, 4 - h, 0xc0, ln);
    let wn = h + ln;
    if wn > DP_MSG {
        // dp_p <= DP_MSG keeps it inside
        rt_fatal(70);
        return 0;
    }
    rx_cpo(out, dp_mb, DP_MSG, 4 - h, wn);
    return h + ln;
}

@span(out, DP_MSG, pub, 64) fn dp_hello(out: u64, pub: u64) -> u64 {
    dp_p = 4;
    dp_wu64(5);
    dp_wbytes(dp_name, 14);
    // [["eth", 68]]: c6 c5 83 'e' 't' 'h' 44
    dp_w8(0xc6);
    dp_w8(0xc5);
    dp_wbytes(dp_eth, 3);
    dp_wu64(68);
    dp_wu64(0);
    dp_wbytes(pub, 64);
    return dp_wend(out);
}

// Hello with the capabilities eth/68 and tempo/1 (tempo crates/node/src/
// gossip: finalization certificates), so eth's ids start at 0x10 (17 of
// them) and tempo/1's one message, NewFinalization, is 0x21 when both are
// shared (dp_has_tempo).
var dp_tempo: [u8; 8] = "tempo";
const DP_NEW_FIN = 0x21;
@span(out, DP_MSG, pub, 64) fn dp_hello_tempo(out: u64, pub: u64) -> u64 {
    dp_p = 4;
    dp_wu64(5);
    dp_wbytes(dp_name, 14);
    // ce | c5 83 'eth' 44 | c7 85 'tempo' 01
    dp_w8(0xce);
    dp_w8(0xc5);
    dp_wbytes(dp_eth, 3);
    dp_wu64(68);
    dp_w8(0xc7);
    dp_wbytes(dp_tempo, 5);
    dp_wu64(1);
    dp_wu64(0);
    dp_wbytes(pub, 64);
    return dp_wend(out);
}

// The remote's Hello: version, client id (dp_cid, dp_cidn), whether it
// offers eth/68 (dp_has68) and tempo/1 (dp_has_tempo), its node key
// (dp_rkey); extra list elements are ignored (EIP-8).
var dp_pver: u64;
var dp_cid: u64;
var dp_cidn: u64;
var dp_has68: u64;
var dp_has_tempo: u64;
var dp_rkey: u64;

// The byte at address a + k inside the n-byte message at msg (the RLP
// readers keep every item inside it); halts outside.
@span(msg, n) @pre(k < 8) fn dp_mb8(msg: u64, n: u64, a: u64, k: u64) -> u64 {
    if a < msg {
        rt_fatal(70);
        return 0;
    }
    let o = a - msg;
    if o >= n {
        rt_fatal(70);
        return 0;
    }
    let j = o + k;
    if j >= n {
        rt_fatal(70);
        return 0;
    }
    return mem_ld8(msg, n, j);
}

@span(msg, n) fn dp_read_hello(msg: u64, n: u64) -> DpErr {
    let e = dp_lim(msg, n);
    if rlp_list(msg, e) != 0 {
        return DpErr.Hello;
    }
    let q = rd_off;
    let le = rd_end;
    if rlp_u64(q, le) != 0 {
        return DpErr.Hello;
    }
    dp_pver = rd_val;
    q = rd_end;
    if rlp_str(q, le) != 0 {
        return DpErr.Hello;
    }
    dp_cid = rd_off;
    dp_cidn = rd_len;
    q = rd_end;
    if rlp_list(q, le) != 0 {
        return DpErr.Hello;
    }
    let cq = rd_off;
    let ce = rd_end;
    q = rd_end;
    dp_has68 = 0;
    dp_has_tempo = 0;
    // every capability is read (EIP-8: unknown ones are skipped); each
    // takes at least one byte, so the message's length bounds the count
    let it = 0;
    while cq < ce && it < DP_CAP fuel 4194304 {
        it = it + 1;
        if rlp_list(cq, ce) != 0 {
            return DpErr.Hello;
        }
        let nx = rd_end;
        let iq = rd_off;
        let ie = rd_end;
        if rlp_str(iq, ie) != 0 {
            return DpErr.Hello;
        }
        let nm = rd_off;
        let nml = rd_len;
        iq = rd_end;
        if rlp_u64(iq, ie) != 0 {
            return DpErr.Hello;
        }
        if nml == 3 {
            if dp_mb8(msg, n, nm, 0) == 'e' && dp_mb8(msg, n, nm, 1) == 't' && dp_mb8(msg, n, nm, 2) == 'h' && rd_val == 68 {
                dp_has68 = 1;
            }
        }
        if nml == 5 {
            if dp_mb8(msg, n, nm, 0) == 't' && dp_mb8(msg, n, nm, 1) == 'e' && dp_mb8(msg, n, nm, 2) == 'm' && dp_mb8(msg, n, nm, 3) == 'p' && dp_mb8(msg, n, nm, 4) == 'o' && rd_val == 1 {
                dp_has_tempo = 1;
            }
        }
        cq = nx;
    }
    if cq < ce {
        // more capabilities than the message has bytes: not reached
        return DpErr.Hello;
    }
    if rlp_u64(q, le) != 0 {
        return DpErr.Hello;
    }
    q = rd_end;
    if rlp_fixed(q, le, 64) != 0 {
        return DpErr.Hello;
    }
    dp_rkey = rd_off;
    return DpErr.None;
}

// The fork id [hash as 4 bytes, next] at f (at most 15 bytes); next is
// encoded in dp_fb and copied.
var dp_fb: [u8; 16];
@span(f, 16) fn dp_forkid(f: u64, fhash: ForkHash, fnext: u64) -> u64 {
    mem_st8(f, 16, 1, 0x84);
    mem_st8(f, 16, 2, (fhash >> 24) & 255);
    mem_st8(f, 16, 3, (fhash >> 16) & 255);
    mem_st8(f, 16, 4, (fhash >> 8) & 255);
    mem_st8(f, 16, 5, fhash & 255);
    let w = rlp_put_u64_s(dp_fb, 16, 0, fnext);
    if w > 9 {
        rt_fatal(70);
        return 0;
    }
    rx_cpd(f, 16, 6, dp_fb, w);
    let fl = 5 + w;
    mem_st8(f, 16, 0, 0xc0 + fl);
    return 1 + fl;
}

// dp_forkid at byte off of (b, bl).
@span(b, bl) fn dp_forkat(b: u64, bl: u64, off: Off, fhash: ForkHash, fnext: u64) -> u64 {
    if off > bl {
        rt_fatal(70);
        return 0;
    }
    return dp_forkat_s(b + off, bl - off, fhash, fnext);
}

@span(f, fl) fn dp_forkat_s(f: u64, fl: u64, fhash: ForkHash, fnext: u64) -> u64 {
    if fl < 16 {
        rt_fatal(70);
        return 0;
    }
    return dp_forkid(f, fhash, fnext);
}

@span(out, DP_MSG, head, 32, genesis, 32) fn dp_status(out: u64, net: u64, head: u64, genesis: u64, fhash: ForkHash, fnext: u64) -> u64 {
    dp_p = 4;
    dp_wu64(68);
    dp_wu64(net);
    dp_wu64(0);
    dp_wbytes(head, 32);
    dp_wbytes(genesis, 32);
    if dp_p > DP_MSG - 16 {
        rt_fatal(70);
        return 0;
    }
    dp_adv(dp_forkat(dp_mb, DP_MSG, dp_p, fhash, fnext));
    return dp_wend(out);
}

// eth/68 Status: version, network id, total difficulty (any size),
// head and genesis hashes, fork id.
var dp_sver: u64;
var dp_snet: u64;
var dp_shead: u64;
var dp_sgen: u64;
var dp_fhash: ForkHash;
var dp_fnext: u64;

@span(msg, n) fn dp_read_status(msg: u64, n: u64) -> DpErr {
    if rlp_list(msg, dp_lim(msg, n)) != 0 {
        return DpErr.Status;
    }
    let q = rd_off;
    let le = rd_end;
    if rlp_u64(q, le) != 0 {
        return DpErr.Status;
    }
    dp_sver = rd_val;
    q = rd_end;
    if rlp_u64(q, le) != 0 {
        return DpErr.Status;
    }
    dp_snet = rd_val;
    q = rd_end;
    if rlp_uint(q, le, 32) != 0 {
        return DpErr.Status;
    }
    q = rd_end;
    if rlp_fixed(q, le, 32) != 0 {
        return DpErr.Status;
    }
    dp_shead = rd_off;
    q = rd_end;
    if rlp_fixed(q, le, 32) != 0 {
        return DpErr.Status;
    }
    dp_sgen = rd_off;
    q = rd_end;
    if rlp_list(q, le) != 0 {
        return DpErr.Status;
    }
    let fe = rd_end;
    q = rd_off;
    if rlp_fixed(q, fe, 4) != 0 {
        return DpErr.Status;
    }
    let fh = rd_off;
    dp_fhash = ((dp_mb8(msg, n, fh, 0) & 255) << 24) | ((dp_mb8(msg, n, fh, 1) & 255) << 16) | ((dp_mb8(msg, n, fh, 2) & 255) << 8) | dp_mb8(msg, n, fh, 3);
    q = rd_end;
    if rlp_u64(q, fe) != 0 {
        return DpErr.Status;
    }
    dp_fnext = rd_val;
    return DpErr.None;
}

// Disconnect's reason: [reason] or a bare reason byte (older peers);
// 255 when unreadable.
fn dp_reason(msg: u64, n: u64) -> u64 {
    if n == 0 {
        return 255;
    }
    let e = dp_lim(msg, n);
    if rlp_list(msg, e) == 0 {
        let le = rd_end;
        if rd_len == 0 {
            return 0;
        }
        if rlp_u64(rd_off, le) == 0 {
            return rd_val;
        }
        return 255;
    }
    if rlp_u64(msg, e) == 0 {
        return rd_val;
    }
    return 255;
}


@deterministic;
