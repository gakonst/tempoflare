// net/resolver.tl: the marshal resolver's wire and fetching.
//
//   net_resolver codec FILE   decodes every message of a live capture of
//       channel 4 (tests/net/resolver_p2p.txt: "Q > PEER HEX" sent by the
//       tl validator, "Q < PEER HEX" received from the Rust validators),
//       re-encodes it byte for byte, pairs responses with requests by
//       (peer, id) and checks that each Block response hashes to its
//       requested digest and its body matches its header (rv_block_hash, rv_body_ok);
//       plus malformed messages that must not decode. Prints the counts.
//   net_resolver body FILE    real Tempo blocks (FILE: "HEIGHT 0xRLP" lines,
//       debug_getRawBlock) pass rv_body_ok, and mutants keeping each one's
//       header (a transaction's byte flipped, one dropped, two swapped, one
//       appended, the ommers or the withdrawals changed) are refused.
//   net_resolver loop         two forked tl peers dial a tl resolver over
//       loopback TCP (SAKE + CUPS, channel 4): peer 1 answers Error to one
//       digest and nothing to another, peer 2 answers one block to every
//       request; the resolver fetches the block (after peer 1's Error),
//       rejects peer 2's wrong block, times out on peer 1, and serves
//       peer 1's requests from its store (a block, then Error).

const TR_MAX = 1000000;
@capacity(TR_MAX, drop) var tr_pass: u64;
@capacity(TR_MAX, drop) var tr_fail: u64;
var tr_ns: [u8; 8] = "tl-rv";

fn tr_check(ok: u64, id: u64) -> u64 {
    if ok != 0 {
        if tr_pass < TR_MAX {
            tr_pass = tr_pass + 1;
        }
        return 0;
    }
    if tr_fail < TR_MAX {
        tr_fail = tr_fail + 1;
    }
    put('F');
    put(' ');
    put_num(id);
    put(10);
    flush();
    return 0;
}

@span(s, 16) fn tr_word(s: u64, v: u64) -> u64 {
    let i = 0;
    while i < 16 && load8(s + i) != 0 fuel 16 {
        put(load8(s + i));
        i = i + 1;
    }
    put(' ');
    put_num(v);
    put(10);
    return 0;
}

// --- codec over the capture ------------------------------------------------------

const TR_MAXQ = 4096;
const TQ_DIGN = 131072;
const TR_FN = 67108864;
const TR_MN = 16777216;
var tq_peer: [u64; TR_MAXQ];
var tq_dir: [u64; TR_MAXQ];
var tq_id: [u64; TR_MAXQ];
var tq_sub: [u64; TR_MAXQ];
@capacity(TR_MAXQ, drop) var tq_n: u64;
// The capture's counts.
@capacity(TR_MAX, drop) var tq_nreq: u64;
@capacity(TR_MAX, drop) var tq_nreq_in: u64;
@capacity(TR_MAX, drop) var tq_nresp: u64;
@capacity(TR_MAX, drop) var tq_nerr: u64;
@capacity(TR_MAX, drop) var tq_hok: u64;
@capacity(TR_MAX, drop) var tq_rt: u64;
@capacity(TR_MAX, drop) var tq_bad: u64;
@capacity(TR_MAX, drop) var tq_unp: u64;
@capacity(TR_MAX, drop) var tq_nfin: u64;

var tr_m_req: [u8; 16] = "requests";
var tr_m_rq_in: [u8; 16] = "requests_in";
var tr_m_resp: [u8; 16] = "responses";
var tr_m_err: [u8; 16] = "errors";
var tr_m_hash: [u8; 16] = "hash_ok";
var tr_m_rt: [u8; 16] = "reencoded";
var tr_m_bad: [u8; 16] = "malformed";
var tr_m_unp: [u8; 16] = "unpaired";
var tr_m_fin: [u8; 16] = "finalized_in";

fn tr_hexval(c: u64) -> u64 {
    if c >= 48 && c <= 57 {
        return c - 48;
    }
    if c >= 97 && c <= 102 {
        return c - 87;
    }
    return 255;
}

// The byte that hex digits f[j], f[j + 1] spell (0 past f's n bytes).
@span(f, n) fn tr_hexbyte(f: u64, n: u64, j: u64) -> u64 {
    if j >= n || n - j < 2 {
        return 0;
    }
    return (tr_hexval(load8(f + j)) * 16 + tr_hexval(load8(f + j + 1))) & 255;
}

// The last request recorded from peer with id and not direction dir
// (U64_ALL none).
fn tq_pair(peer: u64, id: u64, dir: u64) -> u64 {
    let j = 0;
    let found = U64_ALL;
    while j < tq_n && j < TR_MAXQ fuel TR_MAXQ {
        if tq_peer[j] == peer && tq_id[j] == id && tq_dir[j] != dir {
            found = j;
        }
        j = j + 1;
    }
    return found;
}

// One decoded capture message m[0..n) (m maps TR_MN bytes) from peer in
// direction dir: re-encoded into enc, requests recorded (their digests in
// dig), responses paired and Block responses hashed (into h).
@span(m, TR_MN, enc, TR_MN, h, 32, dig, TQ_DIGN) @pre(n <= TR_MN) fn tr_msg(m: u64, n: u64, enc: u64, h: u64, dig: u64, peer: u64, dir: u64) -> u64 {
    if rv_decode(m, n) == 0 {
        if tq_bad < TR_MAX {
            tq_bad = tq_bad + 1;
        }
        return 0;
    }
    let k = 0;
    if rv_kind == 0 {
        if rv_ksub == 0 {
            k = rv_req_block(enc, rv_id, m + 10);
        } else {
            mem_put_be64(enc, rv_id);
            store8(enc + 8, 0);
            store8(enc + 9, rv_ksub & 255);
            if rv_ksub == 1 {
                k = wadd(10, pp_put_varint(enc + 10, rv_kh));
            } else {
                let k1 = wadd(10, pp_put_varint(enc + 10, rv_kep));
                k = wadd(k1, pp_put_varint(mem_sl(enc, TR_MN, k1, 10), rv_kview));
            }
        }
        if rv_ksub == 1 {
            if tq_nfin < TR_MAX {
                tq_nfin = tq_nfin + 1;
            }
        }
        if dir == '>' {
            if tq_nreq < TR_MAX {
                tq_nreq = tq_nreq + 1;
            }
        } else {
            if tq_nreq_in < TR_MAX {
                tq_nreq_in = tq_nreq_in + 1;
            }
        }
        let t = tq_n;
        if t < TR_MAXQ {
            tq_sub[t] = rv_ksub;
            tq_peer[t] = peer;
            tq_dir[t] = dir;
            tq_id[t] = rv_id;
            rv_cpy(mem_sl(dig, TQ_DIGN, 32 * t, 32), m + 10, 32);
            if tq_n < TR_MAXQ {
                tq_n = tq_n + 1;
            }
        }
    } else {
        let ro = rv_off;
        let rl = rv_len;
        let body = mem_sl(m, TR_MN, ro, rl);
        if rv_kind == 1 {
            k = rv_resp(enc, rv_id, body, rl);
            if tq_nresp < TR_MAX {
                tq_nresp = tq_nresp + 1;
            }
        } else {
            k = rv_err(enc, rv_id);
            if tq_nerr < TR_MAX {
                tq_nerr = tq_nerr + 1;
            }
        }
        // the request this answers: same peer, opposite direction
        let found = tq_pair(peer, rv_id, dir);
        if found >= TR_MAXQ {
            if tq_unp < TR_MAX {
                tq_unp = tq_unp + 1;
            }
        } else if rv_kind == 1 && tq_sub[found] == 0 {
            if rv_block_hash(body, rl, h) == 1 && rv_body_ok(body, rl) == 1 && mem_eq(h, mem_sl(dig, TQ_DIGN, 32 * found, 32), 32) == 1 {
                if tq_hok < TR_MAX {
                    tq_hok = tq_hok + 1;
                }
            }
        }
    }
    if k == n && ns_eq(enc, m, n) == 1 {
        if tq_rt < TR_MAX {
            tq_rt = tq_rt + 1;
        }
    }
    return 0;
}

// Capture line f[p..e): "Q DIR PEER HEX" decoded into m and handled.
@span(f, TR_FN, m, TR_MN, enc, TR_MN, h, 32, dig, TQ_DIGN) fn tr_line(f: u64, p: u64, e: u64, m: u64, enc: u64, h: u64, dig: u64) -> u64 {
    if e > TR_FN || e <= p || e - p <= 6 || load8(f + p) != 'Q' {
        return 0;
    }
    let dir = load8(f + p + 2);
    let q = p + 4;
    let peer = 0;
    let it = 0;
    while it < 8 && q < e && load8(f + q) != ' ' fuel 8 {
        it = it + 1;
        let d = load8(f + q);
        if d >= 48 && d <= 57 && peer < 100000000 {
            peer = peer * 10 + (d - 48);
        }
        q = q + 1;
    }
    q = q + 1;
    let n = 0;
    while q + 1 < e && n < TR_MN fuel 16777216 {
        store8(m + n, tr_hexbyte(f, TR_FN, q));
        n = n + 1;
        q = q + 2;
    }
    if n > TR_MN {
        return 0;
    }
    return tr_msg(m, n, enc, h, dig, peer, dir);
}

fn tr_codec(path: u64) -> u64 {
    let cap = TR_FN;
    let f = rt_alloc(TR_FN);
    let fn_ = sys_read_file(path, f, cap);
    if fn_ > cap {
        exit(2);
    }
    let m = rt_alloc(TR_MN);
    let enc = rt_alloc(TR_MN);
    let h = rt_alloc(32);
    let dig = rt_alloc(TQ_DIGN);
    let p = 0;
    let it = 0;
    while p < fn_ && it < 1048576 fuel 1048576 {
        it = it + 1;
        let e = p;
        while e < fn_ && e < TR_FN && load8(f + e) != 10 fuel 67108864 {
            e = e + 1;
        }
        tr_line(f, p, e, m, enc, h, dig);
        p = e + 1;
    }
    tr_word(bufaddr(tr_m_req), tq_nreq);
    tr_word(bufaddr(tr_m_rq_in), tq_nreq_in);
    tr_word(bufaddr(tr_m_resp), tq_nresp);
    tr_word(bufaddr(tr_m_err), tq_nerr);
    tr_word(bufaddr(tr_m_hash), tq_hok);
    tr_word(bufaddr(tr_m_rt), tq_rt);
    tr_word(bufaddr(tr_m_bad), tq_bad);
    tr_word(bufaddr(tr_m_unp), tq_unp);
    tr_word(bufaddr(tr_m_fin), tq_nfin);
    // malformed: each must be rejected
    let x = rt_alloc(RV_TXN);
    let d = rt_alloc(32);
    let i = 0;
    while i < 32 fuel 32 {
        store8(d + i, i);
        i = i + 1;
    }
    let k = rv_req_block(x, 7, d);
    let km = wsub(k, 1);
    let kp = wadd(k, 1);
    tr_check(rv_decode(mem_sl(x, RV_TXN, 0, k), k) == 1 && rv_id == 7 && rv_kind == 0 && rv_ksub == 0, 1);
    tr_check(rv_decode(mem_sl(x, RV_TXN, 0, km), km) == 0, 2);
    tr_check(rv_decode(mem_sl(x, RV_TXN, 0, kp), kp) == 0, 3);
    store8(x + 9, 3);
    tr_check(rv_decode(mem_sl(x, RV_TXN, 0, k), k) == 0, 4);
    store8(x + 8, 3);
    tr_check(rv_decode(x, 9) == 0, 5);
    let ke = rv_err(x, 9);
    let kep = wadd(ke, 1);
    tr_check(rv_decode(mem_sl(x, RV_TXN, 0, ke), ke) == 1 && rv_kind == 2 && rv_id == 9, 6);
    tr_check(rv_decode(mem_sl(x, RV_TXN, 0, kep), kep) == 0, 7);
    let kr = rv_resp(x, 258, d, 32);
    let krm = wsub(kr, 1);
    let krp = wadd(kr, 1);
    tr_check(kr == 42 && rv_decode(mem_sl(x, RV_TXN, 0, kr), kr) == 1 && rv_kind == 1 && rv_off == 10 && rv_len == 32, 8);
    tr_check(rv_decode(mem_sl(x, RV_TXN, 0, krm), krm) == 0, 9);
    // a non-canonical length varint (0xa0 0x00 for 32)
    store8(x + 9, 160);
    store8(x + 10, 0);
    tr_check(rv_decode(mem_sl(x, RV_TXN, 0, krp), krp) == 0, 10);
    // Finalized(300) and Notarized(epoch 2, view 129)
    mem_put_be64(x, 1);
    store8(x + 8, 0);
    store8(x + 9, 1);
    store8(x + 10, 172);
    store8(x + 11, 2);
    tr_check(rv_decode(x, 12) == 1 && rv_ksub == 1 && rv_kh == 300, 11);
    store8(x + 9, 2);
    store8(x + 10, 2);
    store8(x + 11, 129);
    store8(x + 12, 1);
    tr_check(rv_decode(x, 13) == 1 && rv_ksub == 2 && rv_kep == 2 && rv_kview == 129, 12);
    tr_check(tq_bad == 0 && tq_unp == 0 && tq_rt == tq_nreq + tq_nreq_in + tq_nresp + tq_nerr && tq_hok == tq_nresp && tq_nresp > 0, 13);
    return 0;
}

// --- loopback ---------------------------------------------------------------------

var tr_blk: [u8; 512];
var tr_blen: [u64; 4];
var tr_bdig: [u8; 128];

@span(dst, 32) @pre(seed < 16) fn tr_key(dst: u64, seed: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        store8(dst + i, (seed * 53 + i * 7 + 3) & 255);
        i = i + 1;
    }
    return 0;
}

// Synthetic block j: rlp([[0, 0, 0, ["", ommers hash, "", "", transactions
// root, j + 1]], [], []]): an empty body that matches its header
// (rv_body_ok), and its hash.
@pre(j < 4) fn tr_mkblock(j: u64) -> u64 {
    let b = mem_sl(bufaddr(tr_blk), 512, 128 * j, 128);
    let t = b + 96;
    store8(b, 0xf8);
    store8(b + 1, 79);
    store8(b + 2, 0xf8);
    store8(b + 3, 75);
    store8(b + 4, 0x80);
    store8(b + 5, 0x80);
    store8(b + 6, 0x80);
    store8(b + 7, 0xf8);
    store8(b + 8, 70);
    store8(b + 9, 0x80);
    store8(b + 10, 0xa0);
    store8(t, 0xc0);
    keccak256(t, 1, b + 11);
    store8(b + 43, 0x80);
    store8(b + 44, 0x80);
    store8(b + 45, 0xa0);
    store8(t, 0x80);
    keccak256(t, 1, b + 46);
    store8(b + 78, j + 1);
    store8(b + 79, 0xc0);
    store8(b + 80, 0xc0);
    tr_blen[j] = 81;
    if rv_body_ok(b, 81) != 1 {
        return 0;
    }
    return rv_block_hash(b, 81, mem_sl(bufaddr(tr_bdig), 128, 32 * j, 32));
}

const TC_BUF = 1048576;
var tc_fd: u64;
// What child peer 1 got back: block 0 and the Error for block 3.
@range(2) var tc_got0: u64;
@range(2) var tc_got3: u64;

// Send m[0..n) (m maps mcap bytes) on channel 4 over connection c (tx its
// scratch buffer).
@span(c, NS_BYTES, tx, TC_BUF, m, mcap) fn tc_send(c: u64, tx: u64, m: u64, mcap: u64, n: u64) -> u64 {
    let k = pp_data_s(tx, TC_BUF, RV_CH, mem_sl(m, mcap, 0, n), n);
    return nc_send(c, tc_fd, tx, k);
}

// The next channel-4 message within ms into buf (pp_off, pp_len); 0 none.
@span(c, NS_BYTES, buf, TC_BUF) fn tc_recv(c: u64, buf: u64, ms: u64) -> u64 {
    let t0 = sk_now_ms();
    let it = 0;
    while it < 1000 && sk_now_ms() < wadd(t0, ms) fuel 1000 {
        it = it + 1;
        let n = nc_recv(c, tc_fd, buf, TC_BUF, 200);
        if n == NS_FAIL {
            return 0;
        }
        if n != NC_TIMEOUT && n <= TC_BUF && pp_decode(buf, n, TC_BUF) == 1 && pp_kind == 0 && pp_ch == RV_CH {
            return 1;
        }
    }
    return 0;
}

// Child peer who's handling of the message tc_recv left in buf.
@span(c, NS_BYTES, tx, TC_BUF, out, RV_TXN, buf, TC_BUF) fn tc_on(c: u64, tx: u64, out: u64, buf: u64, who: u64) -> u64 {
    let n = pp_len;
    let m = mem_sl(buf, TC_BUF, pp_off, n);
    if rv_decode(m, n) == 1 {
        if rv_kind == 0 && rv_ksub == 0 {
            if who == 2 {
                let l1 = tr_blen[1];
                tc_send(c, tx, out, RV_TXN, rv_resp(out, rv_id, mem_sl(bufaddr(tr_blk), 512, 128, l1), l1));
            } else if mem_eq(mem_sl(m, n, 10, 32), bufaddr(tr_bdig) + 32, 32) == 1 {
                tc_send(c, tx, out, RV_TXN, rv_err(out, rv_id));
            }
            return 0;
        }
        let ro = rv_off;
        let rl = rv_len;
        if rv_id == 500 && rv_kind == 1 && rl == tr_blen[0] && ns_eq(mem_sl(m, n, ro, rl), mem_sl(bufaddr(tr_blk), 512, 0, rl), rl) == 1 {
            tc_got0 = 1;
        } else if rv_id == 501 && rv_kind == 2 {
            tc_got3 = 1;
        }
    }
    return 0;
}

// Child peer who (1 or 2): dial the resolver, answer for ms milliseconds.
@span(sk, 32, lpk, 32) fn tr_child(who: u64, port: u64, sk: u64, lpk: u64) -> ! {
    let c = rt_alloc(NS_BYTES);
    let buf = rt_alloc(TC_BUF);
    let tx = rt_alloc(TC_BUF);
    tc_fd = sk_connect(2130706433, port);
    if nc_dial(c, tc_fd, 0, 0, sk, bufaddr(tr_ns), 5, lpk) != NsErr.None {
        exit(20);
    }
    let out = rt_alloc(RV_TXN);
    let rc = 0;
    if who == 1 {
        // ask for block 0 (held) and block 3 (not held)
        sk_sleep_ms(200);
        tc_send(c, tx, out, RV_TXN, rv_req_block(out, 500, bufaddr(tr_bdig)));
        tc_send(c, tx, out, RV_TXN, rv_req_block(out, 501, bufaddr(tr_bdig) + 96));
    }
    let t0 = sk_now_ms();
    let it = 0;
    while it < 100000 && sk_now_ms() < wadd(t0, 4500) fuel 100000 {
        it = it + 1;
        if tc_recv(c, buf, 300) == 1 {
            tc_on(c, tx, out, buf, who);
        }
    }
    let got0 = tc_got0;
    let got3 = tc_got3;
    if who == 1 && (got0 == 0 || got3 == 0) {
        rc = 30 + got0 + 2 * got3;
    }
    exit(rc);
    return 0;
}

// Listen on 127.0.0.1 at a free port (getsockname is not a typed syscall):
// up to 512 ports of 10000..31999 from one the pid picks; the port in
// tr_lport, U64_ALL when none binds.
var tr_lport: u64;
fn tr_listen() -> u64 {
    let base = syscall6(39, 0, 0, 0, 0, 0, 0) % 22000;
    let k = 0;
    while k < 512 fuel 512 {
        let port = 10000 + (base + k * 43) % 22000;
        let fd = sk_listen(2130706433, port);
        if fd != U64_ALL {
            tr_lport = port;
            return fd;
        }
        k = k + 1;
    }
    return U64_ALL;
}

// The message np_poll took: 1 when the resolver fetched block 1 from it.
fn tr_onmsg() -> u64 {
    let mn = np_len;
    let m = mem_sl(np_g_buf(), NP_RCAP, wsub(np_msg, np_buf), mn);
    if rv_on_msg(np_from, m, mn, sk_now_ms()) == 2 {
        let ro = rv_off;
        let rl = rv_len;
        if rl == tr_blen[1] && ns_eq(mem_sl(m, mn, ro, rl), mem_sl(bufaddr(tr_blk), 512, 128, rl), rl) == 1 && mem_eq(rv_got_digg(), bufaddr(tr_bdig) + 32, 32) == 1 {
            return 1;
        }
    }
    return 0;
}

fn tr_loop() -> u64 {
    let j = 0;
    while j < 4 fuel 4 {
        tr_check(tr_mkblock(j), 100 + j);
        j = j + 1;
    }
    let sks = rt_alloc(96);
    let keys = rt_alloc(NP_KEYB);
    j = 0;
    while j < 3 fuel 3 {
        tr_key(mem_sl(sks, 96, 32 * j, 32), j + 1);
        ed25519_pubkey(mem_sl(sks, 96, 32 * j, 32), mem_sl(keys, NP_KEYB, 32 * j, 32));
        j = j + 1;
    }
    npv_init(sks, bufaddr(tr_ns), 5, keys, 3, 0);
    np_lfd = tr_listen();
    let port = tr_lport;
    flush();
    let pid1 = syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0);
    if pid1 == 0 {
        tr_child(1, port, mem_sl(sks, 96, 32, 32), keys);
    }
    let pid2 = syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0);
    if pid2 == 0 {
        tr_child(2, port, mem_sl(sks, 96, 64, 32), keys);
    }
    let now = sk_now_ms();
    rv_init(now);
    let l0 = tr_blen[0];
    rv_store(bufaddr(tr_bdig), mem_sl(bufaddr(tr_blk), 512, 0, l0), l0);
    let t0 = now;
    let it = 0;
    while it < 100000 && np_connected() < 2 && now < wadd(t0, 3000) fuel 100000 {
        it = it + 1;
        np_poll(50);
        now = sk_now_ms();
    }
    tr_check(np_connected() == 2, 110);
    // want block 1 (peer 1 says Error, peer 2 has it) and block 2 (peer 2
    // sends block 1 instead, peer 1 stays silent)
    rv_want(bufaddr(tr_bdig) + 32, now);
    rv_want(bufaddr(tr_bdig) + 64, now);
    let fetched = 0;
    t0 = now;
    it = 0;
    while it < 1000000 && now < wadd(t0, 4000) fuel 1000000 {
        it = it + 1;
        rv_tick(now);
        if np_poll(20) == 1 && np_ch == RV_CH {
            if tr_onmsg() == 1 {
                fetched = mem_inc(fetched);
            }
        }
        now = sk_now_ms();
    }
    tr_check(fetched == 1 && rv_got == 1, 111);
    tr_check(rv_errs >= 1, 112);
    tr_check(rv_bad >= 1, 113);
    tr_check(rv_tmos >= 1, 114);
    tr_check(rv_served == 1 && rv_serr == 1 && rv_inreq == 2, 115);
    tr_check(sys_wait(pid1) == 0, 116);
    tr_check(sys_wait(pid2) == 0, 117);
    return 0;
}

// --- body: real blocks against their headers ---------------------------------------

const TB_N = 1048576;
const TB_MB = 1048640;
const TB_FN = 16777216;
var tr_m_body: [u8; 8] = "body";
var tr_m_bblk: [u8; 16] = "blocks";
var tr_m_btx: [u8; 16] = "transactions";
var tr_m_bmut: [u8; 16] = "mutants";
var tr_m_bref: [u8; 16] = "refused";
var tr_bh: [u8; 32];
var tr_bh2: [u8; 32];
var tr_ap: [u8; 8];
@capacity(TR_MAX, drop) var tr_nblk: u64;
@capacity(TR_MAX, drop) var tr_ntx: u64;

// Bytes [p, p + k) of base (which maps cap bytes) as a span (halts outside).
@span(base, cap, return, k) fn tr_piece(base: u64, cap: u64, p: u64, k: u64) -> u64 {
    return mem_sl(base, cap, wsub(p, base), k);
}

// A block rebuilt into mb from its header h[0..hl), a transactions payload
// of the pieces a1[0..l1) and a2[0..l2), and the bytes r[0..rl) after the
// list: its length.
@span(mb, TB_MB, h, hl, a1, l1, a2, l2, r, rl) fn tr_rebuild(mb: u64, h: u64, hl: u64, a1: u64, l1: u64, a2: u64, l2: u64, r: u64, rl: u64) -> u64 {
    let tl = wadd(l1, l2);
    let bl = wadd(wadd(wadd(hl, rlp_put_hdr_len(tl)), tl), rl);
    let p = rlp_put_hdr_s(mb, 9, 0, 0xc0, bl);
    rv_cpy(mem_sl(mb, TB_MB, p, hl), h, hl);
    let p2 = wadd(p, hl);
    let p3 = wadd(p2, rlp_put_hdr_s(mem_sl(mb, TB_MB, p2, 9), 9, 0, 0xc0, tl));
    rv_cpy(mem_sl(mb, TB_MB, p3, l1), a1, l1);
    let p4 = wadd(p3, l1);
    rv_cpy(mem_sl(mb, TB_MB, p4, l2), a2, l2);
    let p5 = wadd(p4, l2);
    rv_cpy(mem_sl(mb, TB_MB, p5, rl), r, rl);
    return wadd(p5, rl);
}

// A mutant of k bytes at mb: same header hash, refused by rv_body_ok.
@capacity(TR_MAX, drop) var tr_nmut: u64;
@capacity(TR_MAX, drop) var tr_nref: u64;
@span(mb, TB_MB) fn tr_mut(mb: u64, k: u64) -> u64 {
    if tr_nmut < TR_MAX {
        tr_nmut = tr_nmut + 1;
    }
    let w = mem_sl(mb, TB_MB, 0, k);
    if rv_block_hash(w, k, bufaddr(tr_bh2)) == 1 && mem_eq(bufaddr(tr_bh), bufaddr(tr_bh2), 32) == 1 && rv_body_ok(w, k) == 0 {
        if tr_nref < TR_MAX {
            tr_nref = tr_nref + 1;
        }
    }
    return 0;
}

@span(a, n, b, n) fn tr_eqn(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 1048576 fuel 1048576 {
        if load8(a + i) != load8(b + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// Block b[0..n): it must hash and pass rv_body_ok, and its mutants (built in
// mb, with rr scratch) must each be refused.
@span(b, n, mb, TB_MB, rr, TB_N) fn tr_block(b: u64, n: u64, mb: u64, rr: u64) -> u64 {
    tr_check(rv_block_hash(b, n, bufaddr(tr_bh)) == 1 && rv_body_ok(b, n) == 1, 300 + tr_nblk);
    let be = b + n;
    rlp_list(b, be);
    let h0 = rd_off;
    rlp_list(h0, be);
    let he = rd_end;
    rlp_list(he, be);
    let tp = rd_off;
    let te = rd_end;
    rlp_list(te, be);
    let oe = rd_end;
    // the transactions: the first two and the last one
    let t1 = 0;
    let t2 = 0;
    let tl = 0;
    let x = tp;
    let it = 0;
    while it < 65536 && x < te fuel 65536 {
        it = it + 1;
        rlp_hdr(x, te);
        if t1 == 0 {
            t1 = rd_end;
        } else if t2 == 0 {
            t2 = rd_end;
        }
        tl = x;
        x = rd_end;
        if tr_ntx < TR_MAX {
            tr_ntx = tr_ntx + 1;
        }
    }
    let lh = wsub(he, h0);
    let lt = wsub(te, tp);
    let lr = wsub(be, te);
    let ph = tr_piece(b, n, h0, lh);
    let pt = tr_piece(b, n, tp, lt);
    let pr = tr_piece(b, n, te, lr);
    // a transaction appended
    let ap = bufaddr(tr_ap);
    store8(ap, 0x83);
    store8(ap + 1, 2);
    store8(ap + 2, 0xab);
    store8(ap + 3, 0xcd);
    tr_mut(mb, tr_rebuild(mb, ph, lh, pt, lt, ap, 4, pr, lr));
    // the ommers [[]] (then the withdrawals)
    store8(rr, 0xc1);
    store8(rr + 1, 0xc0);
    let lo = wsub(be, oe);
    rv_cpy(mem_sl(rr, TB_N, 2, lo), tr_piece(b, n, oe, lo), lo);
    let lro = wadd(lo, 2);
    tr_mut(mb, tr_rebuild(mb, ph, lh, pt, lt, b, 0, mem_sl(rr, TB_N, 0, lro), lro));
    if oe < be {
        // the withdrawals left out
        let lw = wsub(oe, te);
        tr_mut(mb, tr_rebuild(mb, ph, lh, pt, lt, b, 0, tr_piece(b, n, te, lw), lw));
    }
    if t1 != 0 {
        // the last transaction's last byte flipped
        let k = tr_rebuild(mb, ph, lh, pt, lt, b, 0, pr, lr);
        let at = wsub(wsub(k, lr), 1);
        if at < TB_MB {
            store8(mb + at, (load8(mb + at) ^ 1) & 255);
        }
        tr_mut(mb, k);
        // the last one dropped
        let ll = wsub(tl, tp);
        tr_mut(mb, tr_rebuild(mb, ph, lh, tr_piece(b, n, tp, ll), ll, b, 0, pr, lr));
    }
    if t2 != 0 {
        // the first two swapped, when they differ
        let la = wsub(t1, tp);
        let lb = wsub(t2, t1);
        if lb != la || tr_eqn(tr_piece(b, n, tp, la), tr_piece(b, n, t1, la), la) == 0 {
            rv_cpy(mem_sl(rr, TB_N, 0, lb), tr_piece(b, n, t1, lb), lb);
            rv_cpy(mem_sl(rr, TB_N, lb, la), tr_piece(b, n, tp, la), la);
            let ls = wsub(t2, tp);
            let lq = wsub(te, t2);
            tr_mut(mb, tr_rebuild(mb, ph, lh, mem_sl(rr, TB_N, 0, ls), ls, tr_piece(b, n, t2, lq), lq, pr, lr));
        }
    }
    return 0;
}

// FILE: lines "HEIGHT 0xRLP" of real blocks (debug_getRawBlock). Each must
// hash and pass rv_body_ok; mutants that keep the header (the last
// transaction's last byte flipped, the last transaction dropped, the first
// two swapped, a transaction appended, the ommers or the withdrawals
// changed) must each be refused.
fn tr_body(path: u64) -> u64 {
    let cap = TB_FN;
    let f = rt_alloc(TB_FN);
    let fn_ = sys_read_file(path, f, cap);
    if fn_ > cap {
        exit(2);
    }
    let b = rt_alloc(TB_N);
    let mb = rt_alloc(TB_MB);
    let rr = rt_alloc(TB_N);
    let p = 0;
    let it = 0;
    while p < fn_ && it < 1048576 fuel 1048576 {
        it = it + 1;
        let e = p;
        while e < fn_ && e < TB_FN && load8(f + e) != 10 fuel 16777216 {
            e = e + 1;
        }
        let q = p;
        let iq = 0;
        while iq < 64 && q < e && load8(f + q) != 'x' fuel 64 {
            iq = iq + 1;
            q = q + 1;
        }
        q = q + 1;
        let n = 0;
        while q + 1 < e && n < TB_N fuel 16777216 {
            store8(b + n, tr_hexbyte(f, TB_FN, q));
            n = n + 1;
            q = q + 2;
        }
        p = e + 1;
        if n == 0 || n > TB_N {
            continue;
        }
        if tr_nblk < TR_MAX {
            tr_nblk = tr_nblk + 1;
        }
        tr_block(b, n, mb, rr);
    }
    tr_word(bufaddr(tr_m_bblk), tr_nblk);
    tr_word(bufaddr(tr_m_btx), tr_ntx);
    tr_word(bufaddr(tr_m_bmut), tr_nmut);
    tr_word(bufaddr(tr_m_bref), tr_nref);
    tr_check(tr_nblk > 0 && tr_nref == tr_nmut, 399);
    // rlp([[0, 0, 0, [65 empty strings]], [], []]): an inner header of more
    // fields than rv_body_ok reads (RV_HFIELDS) is refused, not a halt
    let w = mb;
    store8(w, 0xf8);
    store8(w + 1, 74);
    store8(w + 2, 0xf8);
    store8(w + 3, 70);
    store8(w + 4, 0x80);
    store8(w + 5, 0x80);
    store8(w + 6, 0x80);
    store8(w + 7, 0xf8);
    store8(w + 8, 65);
    let i = 0;
    while i < 65 fuel 65 {
        store8(w + 9 + i, 0x80);
        i = i + 1;
    }
    store8(w + 74, 0xc0);
    store8(w + 75, 0xc0);
    tr_check(rv_body_ok(w, 76) == 0, 398);
    return 0;
}

var tr_m_codec: [u8; 8] = "codec";

fn main() -> u64 {

    keccak_init();
    // the trie the body check builds into is made once, at init (rv_init)
    mpt_init();
    if argc() > 2 && ns_eq(sys_argv(1), bufaddr(tr_m_codec), 6) == 1 {
        tr_codec(sys_argv(2));
    } else if argc() > 2 && ns_eq(sys_argv(1), bufaddr(tr_m_body), 5) == 1 {
        tr_body(sys_argv(2));
    } else {
        tr_loop();
    }
    put('n'); put('e'); put('t'); put('_'); put('r'); put('e'); put('s'); put('o'); put('l'); put('v'); put('e'); put('r'); put(' ');
    put_num(tr_pass);
    put('/');
    put_num(tr_pass + tr_fail);
    put(10);
    flush();
    return tr_fail != 0;
}
