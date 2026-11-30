// net_dpeers: net/dpeers.tl, the validator's devp2p peers, over loopback
// TCP in one process (the remote side is written here step by step with
// net/rlpx.tl and net/devp2p.tl's blocking calls, pumping dw_poll while it
// waits, so a dw_poll that blocked on a peer would hang the test):
//   key       the node key is created (mode 0600) when missing and read
//             back the same on the next start; a bad key file is refused
//   inbound   auth / ack / Hello / Status with the listener; Transactions
//             and PooledTransactions reach node_dw_tx byte for byte;
//             NewPooledTransactionHashes are requested except what the
//             pool has, and not again within 10 s; GetPooledTransactions
//             is answered from the pool (unknown hashes left out);
//             announcements go out as NewPooledTransactionHashes; Ping,
//             GetBlockHeaders answered
//   refused   a Status with another genesis is disconnected; a silent
//             connection does not hold up a poll and is dropped after the
//             handshake deadline
//   outbound  a "peer" target is dialed, the handshake runs as recipient
//             here, and the target is not dialed again while connected
//   bounds    a Hello with 1,100 capabilities before eth/68 is read whole;
//             GetBlockHeaders with a skip of 2^64 - 1 or one past the last
//             number gives the first header alone, one with a 9-byte
//             origin gets no reply; a Transactions message of DW_LOOP + 1
//             items drops the peer (Disconnect 2)

const TC_MAX = 1000000;
// tc_b's bytes, and the big Transactions buffer's
const TC_BN = 65536;
const TC_BIG = 1048576;
// the over-long Transactions message's buffer (DW_LOOP + 1 one-byte items)
const TC_HUGE = 1052672;
@capacity(TC_MAX, drop) var tc_pass: u64;
@capacity(TC_MAX, drop) var tc_fail: u64;
var tc_kpath: [u8; 64] = "/tmp/tl_net_dpeers_key_";
var tc_cfg: [u8; 512];
var tc_gen: [u8; 32];
var tc_priv: [u8; 32];
var tc_eph: [u8; 64];
var tc_rnd: [u8; 512];
var tc_b: u64;
var tc_txa: [u8; 64];     // a typed transaction (0x02 then 40 bytes)
var tc_txb: [u8; 64];     // a legacy one (an RLP list)
var tc_ha: [u8; 32];
var tc_hb: [u8; 32];
var tc_hc: [u8; 32];      // the hash the pool "has"
var tc_got: [u8; 256];
var tc_gotn: u64;
@capacity(TC_MAX, drop) var tc_ntx: u64;
var tc_port: u64;

fn tc_check(ok: u64, id: u64) -> u64 {
    if ok != 0 {
        if tc_pass < TC_MAX {
            tc_pass = tc_pass + 1;
        }
        return 0;
    }
    if tc_fail < TC_MAX {
        tc_fail = tc_fail + 1;
    }
    put('F');
    put(' ');
    put_num(id);
    put(10);
    flush();
    return 0;
}

// --- the pool hooks -----------------------------------------------------------

@span(h, 32) fn node_dw_have(h: u64) -> u64 {
    return dw_eq(h, bufaddr(tc_hc), 32);
}

@span(h, 32) fn node_dw_get(h: u64) -> u64 {
    if dw_eq(h, bufaddr(tc_ha), 32) == 1 {
        dw_gp = bufaddr(tc_txa);
        return 41;
    }
    if dw_eq(h, bufaddr(tc_hb), 32) == 1 {
        dw_gp = bufaddr(tc_txb);
        return 4;
    }
    return 0;
}

// block 5 by number: [[]] (a header that is an empty list)
var tc_blk: [u8; 8];
fn node_dw_block(h: u64, num: u64) -> u64 {
    if h == 0 && num == 5 {
        dw_gp = bufaddr(tc_blk);
        return 2;
    }
    return 0;
}

@capacity(TC_MAX, drop) var tc_nlive: u64;
fn node_dw_live(i: u64) -> u64 {
    if tc_nlive < TC_MAX {
        tc_nlive = tc_nlive + 1;
    }
    dw_ann_add(i, bufaddr(tc_txa), 41, bufaddr(tc_ha));
    return dw_ann_to(i);
}

@span(raw, n) fn node_dw_tx(raw: u64, n: u64) -> u64 {
    if tc_ntx < TC_MAX {
        tc_ntx = tc_ntx + 1;
    }
    if n <= 256 {
        rx_cp(bufaddr(tc_got), raw, n);
        tc_gotn = n;
    }
    return 1;
}

// --- helpers ------------------------------------------------------------------

// The NUL-terminated config line at s (cap bytes) through dw_config.
@span(s, cap) @pre(cap <= 512)
fn tc_line(s: u64, cap: u64) -> u64 {
    let n = 0;
    while n < cap && load8(s + n) != 0 fuel 512 {
        n = n + 1;
    }
    if n > cap {
        rt_fatal(70);
        return 0;
    }
    return dw_config(s, n);
}

// The decimal v at byte k of b (bn bytes) and a NUL after it; the NUL's
// offset. (At most 20 digits and the NUL: k + 21 < 54 <= bn.)
@span(b, bn) @pre(k <= 32)
fn tc_dec(b: u64, bn: u64, k: u64, v: u64) -> u64 {
    if bn < 54 {
        rt_fatal(70);
        return 0;
    }
    let p = 1;
    let it = 0;
    while it < 19 && p <= 1000000000000000000 && v / p >= 10 fuel 19 {
        it = it + 1;
        p = p * 10;
    }
    let j = 0;
    while j < 20 && p > 0 fuel 20 {
        store8(b + k + j, '0' + v / p % 10);
        j = j + 1;
        p = p / 10;
    }
    store8(b + k + j, 0);
    return k + j;
}

// The key file's removal and mode check run /bin/rm and /usr/bin/stat
// through sys_run_capture (argv a0..a3 then 0; stdout kept in tc_out), so
// no raw unlink(2) or stat(2) is needed here.
var tc_rm: [u8; 16] = "/bin/rm";
var tc_rmf: [u8; 8] = "-f";
var tc_st: [u8; 16] = "/usr/bin/stat";
var tc_stc: [u8; 8] = "-c";
var tc_sta: [u8; 8] = "%a";
var tc_av: [u64; 8];
var tc_out: [u8; 64];

fn tc_run(a0: u64, a1: u64, a2: u64, a3: u64) -> u64 {
    tc_av[0] = a0;
    tc_av[1] = a1;
    tc_av[2] = a2;
    tc_av[3] = a3;
    tc_av[4] = 0;
    return sys_run_capture(tc_av, bufaddr(tc_out), 64);
}

// rm -f of the NUL-terminated path at p.
fn tc_unlink(p: u64) -> u64 {
    return tc_run(bufaddr(tc_rm), bufaddr(tc_rmf), p, 0);
}

// 1 when stat -c %a of the path at p prints 600 (mode 0600).
fn tc_mode600(p: u64) -> u64 {
    let n = tc_run(bufaddr(tc_st), bufaddr(tc_stc), bufaddr(tc_sta), p);
    if sys_status == 0 && n == 4 && tc_out[0] == '6' && tc_out[1] == '0' && tc_out[2] == '0' && tc_out[3] == 10 {
        return 1;
    }
    return 0;
}

// n bytes at a inside the message dp_recv left (dp_msg, dp_n), with a + off
// computed as the old code did (halting where it wrapped).
@span(return, n)
fn tc_in(a: u64, off: u64, n: u64) -> u64 {
    return dw_in_msg(mem_add(a, off), n);
}

// Byte k of the message dp_recv left.
fn tc_byte(k: u64) -> u64 {
    let mn = dp_n;
    if k >= mn {
        rt_fatal(70);
        return 0;
    }
    let m = dw_in_msg(dp_msg, mn);
    return load8(m + k);
}

// dp_read_hello, dp_read_status and dp_reason over the message dp_recv left.
fn tc_hello_in() -> u64 {
    let mn = dp_n;
    let m = dw_in_msg(dp_msg, mn);
    return dp_read_hello(m, mn);
}

fn tc_status_in() -> u64 {
    let mn = dp_n;
    let m = dw_in_msg(dp_msg, mn);
    return dp_read_status(m, mn);
}

fn tc_reason_in() -> u64 {
    let mn = dp_n;
    let m = dw_in_msg(dp_msg, mn);
    return dp_reason(m, mn);
}

// A short length (an RLP header or item written here, a Hello or Status
// of at most DP_MSG bytes); halts past 4096.
fn tc_short(k: u64) -> u64 {
    if k > 4096 {
        rt_fatal(70);
        return 0;
    }
    return k;
}

// rx_new over rx_blk, so the connection carries its RX_SIZE span. The
// recipient's remote key is tc_nokey's zeros instead of 0: rx_keys has
// zeroed RX_RPUB already, so the copy leaves the same bytes.
var tc_nokey: [u8; 64];
@span(priv, 32, rpub, 64, return, RX_SIZE)
fn tc_conn(priv: u64, rpub: u64) -> u64 {
    let c = rx_blk();
    rx_keys(c, priv, rpub);
    return c;
}

// tc_cfg = word, then the decimal v (when v != U64_ALL)
fn tc_cfg_num(w0: u64, w1: u64, w2: u64, w3: u64, v: u64) -> u64 {
    let b = bufaddr(tc_cfg);
    store8(b, w0);
    store8(b + 1, w1);
    store8(b + 2, w2);
    store8(b + 3, w3);
    store8(b + 4, ' ');
    tc_dec(b, 512, 5, v);
    return tc_line(b, 512);
}

// Pump dw_poll until fd is readable: 1, or 0 after ~3 s.
fn tc_pump(fd: u64) -> u64 {
    let i = 0;
    while i < 3000 fuel 3000 {
        dw_poll(sk_now_ms());
        if sk_wait(fd, 1) == 1 {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// The next message on the client connection c (pumping the server):
// dp_id, else U64_ALL. Pings from the server are skipped.
fn tc_recv(c: u64, fd: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        if tc_pump(fd) == 0 {
            return U64_ALL;
        }
        if dp_recv(c, fd, 2000) != DpErr.None {
            return U64_ALL;
        }
        if dp_id != 2 {
            return dp_id;
        }
        k = k + 1;
    }
    return U64_ALL;
}

fn tc_key(dst: u64, seed: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        store8(dst + i, (seed * 37 + i * 11 + 5) & 255);
        i = i + 1;
    }
    store8(dst, 1);
    return 0;
}

// A client connection c (an rx_blk block) to the listener through auth,
// ack, both Hellos and both Statuses (genesis g): 1, fd in tc_fd; 0 on
// failure.
var tc_fd: u64;
@span(c, RX_SIZE, g, 32)
fn tc_dial(c: u64, seed: u64, g: u64) -> u64 {
    let fd = sk_connect(0x7f000001, tc_port);
    if fd == U64_ALL {
        return 0;
    }
    tc_fd = fd;
    tc_key(bufaddr(tc_priv), seed);
    rx_keys(c, bufaddr(tc_priv), bufaddr(dw_pub));
    tc_key(bufaddr(tc_eph), seed + 100);
    tc_key(bufaddr(tc_eph) + 32, seed + 200);
    rx_set_eph(c, bufaddr(tc_eph), bufaddr(tc_eph) + 32);
    tc_key(bufaddr(tc_rnd), seed + 300);
    let n = rx_auth(c, bufaddr(tc_rnd), 120);
    if n == 0 || sk_write_all(fd, c + RX_AUTH, n) != 0 {
        return 0;
    }
    if tc_pump(fd) == 0 {
        return 0;
    }
    if tc_b == 0 {
        return 0;
    }
    let b = tc_b;
    if sk_read_exact(fd, b, 2, 2000) != 0 {
        return 0;
    }
    let sz = (load8(b) << 8) | load8(b + 1);
    if sz > TC_BN - 2 || sk_read_exact(fd, b + 2, sz, 2000) != 0 || rx_read_ack(c, b, sz + 2) != RxErr.None {
        return 0;
    }
    n = tc_short(dp_hello(b, c + RX_PUB));
    dp_send(c, fd, 0, b, n);
    if tc_recv(c, fd) != 0 || tc_hello_in() != 0 || dw_eq(tc_in(dp_rkey, 0, 64), bufaddr(dw_pub), 64) == 0 {
        return 0;
    }
    store64(c + RX_SNAPPY, 1);
    let fh = fi_compute(g, 0, 0, sk_now_ms() / 1000);
    n = tc_short(dp_status(b, 4217, bufaddr(dw_head), g, fh, fi_next));
    dp_send(c, fd, 0x10, b, n);
    return 1;
}

// [rid, [hash...]] or [types, [sizes], [hashes]] helpers: a list of the
// 32-byte hashes at hs (m of them) at out; its length.
@span(out, 108, hs, 96) @pre(m <= 3)
fn tc_hashes(out: u64, hs: u64, m: u64) -> u64 {
    let h = rlp_put_hdr_s(out, 9, 0, 0xc0, 33 * m);
    if h > 9 {
        rt_fatal(70);
        return 0;
    }
    let j = 0;
    while j < m fuel 16 {
        store8(out + h + 33 * j, 0xa0);
        rx_cp(out + h + 33 * j + 1, hs + 32 * j, 32);
        j = j + 1;
    }
    return h + 33 * m;
}

// Wrap b[s..s+k] (already written at b + s) in a list header ending at s
// and send it as message id on c.
@span(c, RX_SIZE, b, TC_BN)
fn tc_wsend(c: u64, fd: u64, id: u64, b: u64, s: u64, k: u64) -> u64 {
    let h = rlp_put_hdr_len(k);
    if h > 9 || h > s || s > 64 || k > TC_BN - 128 {
        rt_fatal(70);
        return 0;
    }
    rlp_put_hdr_s(b + s - h, 9, 0, 0xc0, k);
    return dp_send(c, fd, id, b + s - h, k + h);
}

// tc_wsend on the TC_BIG-byte buffer.
@span(c, RX_SIZE, b, TC_BIG)
fn tc_wsend_big(c: u64, fd: u64, id: u64, b: u64, s: u64, k: u64) -> u64 {
    let h = rlp_put_hdr_len(k);
    if h > 9 || h > s || s > 64 || k > TC_BIG - 128 {
        rt_fatal(70);
        return 0;
    }
    rlp_put_hdr_s(b + s - h, 9, 0, 0xc0, k);
    return dp_send(c, fd, id, b + s - h, k + h);
}

// tc_wsend on the TC_HUGE-byte buffer.
@span(c, RX_SIZE, b, TC_HUGE)
fn tc_wsend_huge(c: u64, fd: u64, id: u64, b: u64, s: u64, k: u64) -> u64 {
    let h = rlp_put_hdr_len(k);
    if h > 9 || h > s || s > 64 || k > TC_HUGE - 128 {
        rt_fatal(70);
        return 0;
    }
    rlp_put_hdr_s(b + s - h, 9, 0, 0xc0, k);
    return dp_send(c, fd, id, b + s - h, k + h);
}

// GetBlockHeaders [rid, [5, 2, skip, 0]] with skip 0xffffffffffffff00 |
// last, sent on c; its reply's id.
@span(c, RX_SIZE, b, TC_BN)
fn tc_hdrs_skip(c: u64, fd: u64, b: u64, rid: u64, last: u64) -> u64 {
    let s = 64;
    let k = tc_short(rlp_put_u64_s(b + s, 9, 0, rid));
    store8(b + s + k, 0xcc);
    store8(b + s + k + 1, 5);
    store8(b + s + k + 2, 2);
    store8(b + s + k + 3, 0x88);
    let j = 0;
    while j < 7 fuel 7 {
        store8(b + s + k + 4 + j, 0xff);
        j = j + 1;
    }
    store8(b + s + k + 11, last & 255);
    store8(b + s + k + 12, 0x80);
    tc_wsend(c, fd, 0x13, b, s, k + 13);
    return tc_recv(c, fd);
}

// --- the tests ----------------------------------------------------------------

fn tc_keys() -> u64 {
    // a fresh path: /tmp/tl_net_dpeers_key_<pid>
    let pid = syscall6(39, 0, 0, 0, 0, 0, 0);
    let p = bufaddr(tc_kpath);
    let k = tc_dec(p, 64, 23, pid);
    if k > 52 {
        rt_fatal(70);
        return 0;
    }
    tc_unlink(p);
    rx_cp(bufaddr(dw_kpath), p, k + 1);
    tc_check(dw_key() == 1, 1);
    let pub1 = rt_alloc(64);
    rx_cp(pub1, bufaddr(dw_pub), 64);
    tc_check(tc_mode600(p) == 1, 2);
    store8(bufaddr(dw_pub), 0);
    tc_check(dw_key() == 0 && dw_eq(pub1, bufaddr(dw_pub), 64) == 1, 3);
    // a key file that is not a key
    let bad = rt_alloc(64);
    let i = 0;
    while i < 64 fuel 64 {
        store8(bad + i, 'z');
        i = i + 1;
    }
    sys_write_file(p, bad, 64);
    tc_check(dw_key() == 2, 4);
    // sys_write_file truncates: the next key overwrites this one
    // the zero scalar is refused too
    i = 0;
    while i < 64 fuel 64 {
        store8(bad + i, '0');
        i = i + 1;
    }
    sys_write_file(p, bad, 64);
    tc_check(dw_key() == 2, 5);
    tc_unlink(p);
    // the run's key: created again at the same path
    tc_check(dw_key() == 1, 6);
    return 0;
}

fn tc_inbound() -> u64 {
    if tc_b == 0 {
        return 0;
    }
    let b = tc_b;
    let c = rx_blk();
    let up = tc_dial(c, 1, bufaddr(tc_gen));
    tc_check(up != 0, 10);
    if up == 0 {
        return 0;
    }
    let fd = tc_fd;
    // the server's Status, then it counts us live
    tc_check(tc_recv(c, fd) == 0x10 && tc_status_in() == 0 && dw_eq(tc_in(dp_sgen, 0, 32), bufaddr(tc_gen), 32) == 1 && dp_snet == 4217, 11);
    dw_poll(sk_now_ms());
    tc_check(dw_n_live == 1, 12);
    // turned live: the pool (node_dw_live: tx a) announced to it alone
    tc_check(tc_nlive == 1 && tc_recv(c, fd) == 0x18 && dp_n > 32 && dw_eq(tc_in(dp_msg, dp_n - 32, 32), bufaddr(tc_ha), 32) == 1 && dw_n_apool == 1, 19);
    // Transactions [typed, legacy]
    let s = 16;
    let k = tc_short(rlp_put_bytes_s(b + s, 41 + 9, 0, bufaddr(tc_txa), 41));
    rx_cp(b + s + k, bufaddr(tc_txb), 4);
    k = k + 4;
    tc_wsend(c, fd, 0x12, b, s, k);
    let t = 0;
    while tc_ntx < 2 && t < 500 fuel 500 {
        dw_poll(sk_now_ms());
        sk_sleep_ms(1);
        t = t + 1;
    }
    tc_check(tc_ntx == 2 && tc_gotn == 4 && dw_eq(bufaddr(tc_got), bufaddr(tc_txb), 4) == 1, 13);
    // NewPooledTransactionHashes [types, [sizes], [a, b, c]]: a and b
    // requested (c is in the pool)
    let hs = rt_alloc(96);
    rx_cp(hs, bufaddr(tc_ha), 32);
    rx_cp(hs + 32, bufaddr(tc_hb), 32);
    rx_cp(hs + 64, bufaddr(tc_hc), 32);
    s = 64;
    store8(b + s, 0x83);
    store8(b + s + 1, 2);
    store8(b + s + 2, 0);
    store8(b + s + 3, 2);
    store8(b + s + 4, 0xc3);
    store8(b + s + 5, 41);
    store8(b + s + 6, 4);
    store8(b + s + 7, 9);
    k = 8 + tc_hashes(b + s + 8, hs, 3);
    tc_wsend(c, fd, 0x18, b, s, k);
    let id = tc_recv(c, fd);
    tc_check(id == 0x19, 14);
    let rid = 0;
    if id == 0x19 {
        let q = dw_rid_of(dp_msg, mem_add(dp_msg, dp_n));
        rid = rd_val;
        let ok = q != U64_ALL && rlp_list(q, mem_add(dp_msg, dp_n)) == 0 && rd_len == 66;
        tc_check(ok && dw_eq(tc_in(rd_off, 1, 32), bufaddr(tc_ha), 32) == 1 && dw_eq(tc_in(rd_off, 34, 32), bufaddr(tc_hb), 32) == 1, 15);
    }
    // PooledTransactions [rid, [a]]
    let n0 = tc_ntx;
    s = 64;
    k = tc_short(rlp_put_u64_s(b + s, 9, 0, rid));
    // [a]: one 42-byte item, a one-byte list header
    let k2 = tc_short(rlp_put_bytes_s(b + s + k + 1, 41 + 9, 0, bufaddr(tc_txa), 41));
    rlp_put_hdr_s(b + s + k, 9, 0, 0xc0, k2);
    k = k + 1 + k2;
    tc_wsend(c, fd, 0x1a, b, s, k);
    t = 0;
    while tc_ntx == n0 && t < 500 fuel 500 {
        dw_poll(sk_now_ms());
        sk_sleep_ms(1);
        t = t + 1;
    }
    tc_check(tc_ntx == n0 + 1 && tc_gotn == 41 && dw_eq(bufaddr(tc_got), bufaddr(tc_txa), 41) == 1, 16);
    // the same announcement again: nothing requested (asked within 10 s);
    // a Ping in between is answered with a Pong
    s = 64;
    store8(b + s, 0x83);
    store8(b + s + 1, 2);
    store8(b + s + 2, 0);
    store8(b + s + 3, 2);
    store8(b + s + 4, 0xc3);
    store8(b + s + 5, 41);
    store8(b + s + 6, 4);
    store8(b + s + 7, 9);
    k = 8 + tc_hashes(b + s + 8, hs, 3);
    let req0 = dw_n_req;
    tc_wsend(c, fd, 0x18, b, s, k);
    store8(b, 0xc0);
    dp_send(c, fd, 2, b, 1);
    tc_check(tc_recv(c, fd) == 3 && dw_n_req == req0, 17);
    // GetPooledTransactions [7, [b, unknown]] -> PooledTransactions [7, [b]]
    rx_cp(hs + 32, bufaddr(tc_priv), 32);
    rx_cp(hs, bufaddr(tc_hb), 32);
    s = 64;
    k = tc_short(rlp_put_u64_s(b + s, 9, 0, 7));
    k = k + tc_hashes(b + s + k, hs, 2);
    tc_wsend(c, fd, 0x19, b, s, k);
    id = tc_recv(c, fd);
    let e = mem_add(dp_msg, dp_n);
    let q = dw_rid_of(dp_msg, e);
    tc_check(id == 0x1a && rd_val == 7 && q != U64_ALL && rlp_list(q, e) == 0 && rd_len == 4 && dw_eq(tc_in(rd_off, 0, 4), bufaddr(tc_txb), 4) == 1, 18);
    // GetBlockHeaders [9, [...]] -> BlockHeaders [9, []]
    s = 64;
    k = tc_short(rlp_put_u64_s(b + s, 9, 0, 9));
    store8(b + s + k, 0xc4);
    store8(b + s + k + 1, 1);
    store8(b + s + k + 2, 1);
    store8(b + s + k + 3, 0x80);
    store8(b + s + k + 4, 0x80);
    k = k + 5;
    tc_wsend(c, fd, 0x13, b, s, k);
    id = tc_recv(c, fd);
    tc_check(id == 0x14 && dp_n == 3 && tc_byte(0) == 0xc2 && tc_byte(1) == 9 && tc_byte(2) == 0xc0, 19);
    // GetBlockHeaders [10, [5, 2, 2^64 - 1, 0]]: block 5's header, then no
    // number past 2^64 - 1 -> BlockHeaders [10, [[]]]
    id = tc_hdrs_skip(c, fd, b, 10, 0xff);
    tc_check(id == 0x14 && dp_n == 4 && tc_byte(0) == 0xc3 && tc_byte(1) == 10 && tc_byte(2) == 0xc1 && tc_byte(3) == 0xc0, 26);
    // [11, [5, 2, 2^64 - 6, 0]]: 5 + 2^64 - 5 is past 2^64 - 1 -> [11, [[]]]
    id = tc_hdrs_skip(c, fd, b, 11, 0xfa);
    tc_check(id == 0x14 && dp_n == 4 && tc_byte(0) == 0xc3 && tc_byte(1) == 11 && tc_byte(2) == 0xc1 && tc_byte(3) == 0xc0, 27);
    // [12, [a 9-byte origin, 1, 0, 0]]: neither a hash nor a number, no
    // reply; the Ping after it is answered
    s = 64;
    k = tc_short(rlp_put_u64_s(b + s, 9, 0, 12));
    store8(b + s + k, 0xcd);
    store8(b + s + k + 1, 0x89);
    let oi = 0;
    while oi < 9 fuel 9 {
        store8(b + s + k + 2 + oi, oi + 1);
        oi = oi + 1;
    }
    store8(b + s + k + 11, 1);
    store8(b + s + k + 12, 0x80);
    store8(b + s + k + 13, 0x80);
    tc_wsend(c, fd, 0x13, b, s, k + 14);
    store8(b, 0xc0);
    dp_send(c, fd, 2, b, 1);
    tc_check(tc_recv(c, fd) == 3, 28);
    // our announcement: NewPooledTransactionHashes [[2], [41], [a]]
    dw_announce(bufaddr(tc_txa), 41, bufaddr(tc_ha));
    id = tc_recv(c, fd);
    tc_check(id == 0x18 && dp_n == 38 && tc_byte(1) == 2 && tc_byte(3) == 41 && dw_eq(tc_in(dp_msg, 6, 32), bufaddr(tc_ha), 32) == 1, 20);
    // a big Transactions message (300 transactions of 3000 bytes, about
    // 900 KB before snappy, many frames' worth of reads) arrives whole
    let big = rt_alloc(TC_BIG);
    let bt = rt_alloc(3000);
    let i = 0;
    while i < 3000 fuel 3000 {
        store8(bt + i, (i * 7 + i / 13) & 255);
        i = i + 1;
    }
    store8(bt, 2);
    s = 16;
    k = 0;
    i = 0;
    while i < 300 fuel 300 {
        store8(bt + 1, i & 255);
        if k > TC_BIG - 8192 {
            rt_fatal(70);
            return 0;
        }
        let w = rlp_put_bytes_s(big + s + k, 3000 + 9, 0, bt, 3000);
        if w > 3009 {
            rt_fatal(70);
            return 0;
        }
        k = k + w;
        i = i + 1;
    }
    n0 = tc_ntx;
    tc_wsend_big(c, fd, 0x12, big, s, k);
    t = 0;
    while tc_ntx < n0 + 300 && t < 3000 fuel 3000 {
        dw_poll(sk_now_ms());
        sk_sleep_ms(1);
        t = t + 1;
    }
    tc_check(tc_ntx == n0 + 300, 21);
    // a second connection with the same key once the first is live: refused
    let c2 = rx_blk();
    let up2 = tc_dial(c2, 1, bufaddr(tc_gen));
    let fd2 = tc_fd;
    tc_check(up2 != 0 && tc_recv(c2, fd2) == 0x10 && tc_recv(c2, fd2) == 1 && tc_reason_in() == 5, 22);
    sys_close(fd2);
    // a Status with another genesis: Disconnect (0x10)
    let g2 = rt_alloc(32);
    rx_cp(g2, bufaddr(tc_gen), 32);
    store8(g2, load8(g2) ^ 1);
    let c3 = rx_blk();
    let up3 = tc_dial(c3, 2, g2);
    let fd3 = tc_fd;
    tc_check(up3 != 0 && tc_recv(c3, fd3) == 0x10 && tc_recv(c3, fd3) == 1 && tc_reason_in() == 0x10, 23);
    sys_close(fd3);
    tc_check(dw_n_live == 1, 24);
    // the peer leaves: Disconnect, and the server drops it
    store8(b, 0xc1);
    store8(b + 1, 8);
    dp_send(c, fd, 1, b, 2);
    t = 0;
    while dw_n_live == 1 && t < 500 fuel 500 {
        dw_poll(sk_now_ms());
        sk_sleep_ms(1);
        t = t + 1;
    }
    tc_check(dw_n_live == 0 && dw_disc_last == 8, 25);
    sys_close(fd);
    return 0;
}

// A Hello with 1,100 capabilities ahead of eth/68 (3,381 bytes): [5, "x",
// [[[], 0] x 1100, ["eth", 68]], 0, 64 key bytes]; read whole.
fn tc_hello_caps() -> u64 {
    let m = rt_alloc(4096);
    store8(m, 0xf9);
    store8(m + 1, 0x0d);
    store8(m + 2, 0x32);
    store8(m + 3, 5);
    store8(m + 4, 0x78);
    store8(m + 5, 0xf9);
    store8(m + 6, 0x0c);
    store8(m + 7, 0xea);
    let i = 0;
    while i < 1100 fuel 1100 {
        store8(m + 8 + i * 3, 0xc2);
        store8(m + 9 + i * 3, 0x80);
        store8(m + 10 + i * 3, 0x80);
        i = i + 1;
    }
    let p = m + 3308;
    store8(p, 0xc5);
    store8(p + 1, 0x83);
    store8(p + 2, 'e');
    store8(p + 3, 't');
    store8(p + 4, 'h');
    store8(p + 5, 68);
    store8(p + 6, 0x80);
    store8(p + 7, 0xb8);
    store8(p + 8, 64);
    i = 0;
    while i < 64 fuel 64 {
        store8(p + 9 + i, i + 1);
        i = i + 1;
    }
    tc_check(dp_read_hello(m, 3381) == DpErr.None && dp_has68 == 1 && dp_pver == 5, 33);
    return 0;
}

// Transactions with DW_LOOP + 1 one-byte items: the first DW_LOOP reach
// the pool hook, then the peer is dropped (Disconnect 2).
fn tc_txs_cap() -> u64 {
    let c = rx_blk();
    let up = tc_dial(c, 3, bufaddr(tc_gen));
    let fd = tc_fd;
    tc_check(up != 0 && tc_recv(c, fd) == 0x10, 34);
    if up == 0 {
        return 0;
    }
    let big = rt_alloc(TC_HUGE);
    let s = 16;
    let k = DW_LOOP + 1;
    let i = 0;
    while i < k fuel 1048577 {
        store8(big + s + i, 1);
        i = i + 1;
    }
    let n0 = dw_n_txin;
    tc_wsend_huge(c, fd, 0x12, big, s, k);
    let id = tc_recv(c, fd);
    if id == 0x18 {
        id = tc_recv(c, fd);
    }
    tc_check(id == 1 && tc_reason_in() == 2 && dw_n_txin >= n0 && dw_n_txin - n0 == DW_LOOP, 35);
    sys_close(fd);
    return 0;
}

fn tc_silent() -> u64 {
    // three connections that never send: a poll stays quick, and the
    // handshake deadline drops them
    let a = sk_connect(0x7f000001, tc_port);
    let b = sk_connect(0x7f000001, tc_port);
    let s3 = sk_connect(0x7f000001, tc_port);
    let t0 = sk_now_ms();
    let i = 0;
    while i < 50 fuel 50 {
        dw_poll(sk_now_ms());
        i = i + 1;
    }
    let t1 = sk_now_ms();
    tc_check(t1 >= t0 && t1 - t0 < 2000, 30);
    let used = 0;
    let j = 0;
    while j < DW_MAX fuel DW_MAX {
        if dw_st[j] == DwState.Authw && used < DW_MAX {
            used = used + 1;
        }
        j = j + 1;
    }
    tc_check(used == 3, 31);
    dw_poll(mem_add(mem_add(sk_now_ms(), DW_HS_MS), 1000));
    used = 0;
    j = 0;
    while j < DW_MAX fuel DW_MAX {
        if dw_st[j] != DwState.Free && used < DW_MAX {
            used = used + 1;
        }
        j = j + 1;
    }
    tc_check(used == 0, 32);
    sys_close(a);
    sys_close(b);
    sys_close(s3);
    return 0;
}

// Two free loopback ports p, p + 1 (the listener's and tc_outbound's),
// below Linux's ephemeral range (32768..60999 by default), where a busy
// host's outgoing connections took the port a pid-derived pick landed on:
// from 24000 + 2 (pid mod 3500), each pair tried with a bind, the next pair
// when either is taken.
fn tc_free_ports(pid: u64) -> u64 {
    let k = 0;
    while k < 3500 fuel 3500 {
        let p = 24000 + ((pid % 3500 + k) % 3500) * 2;
        let a = sk_listen(0x7f000001, p);
        let b = sk_listen(0x7f000001, p + 1);
        if a != U64_ALL {
            sys_close(a);
        }
        if b != U64_ALL {
            sys_close(b);
        }
        if a != U64_ALL && b != U64_ALL {
            return p;
        }
        k = k + 1;
    }
    return 24000;
}

fn tc_outbound() -> u64 {
    // a listener here, named by a "peer" line
    let port = tc_port + 1;
    let lfd = sk_listen(0x7f000001, port);
    tc_check(lfd != U64_ALL, 40);
    tc_key(bufaddr(tc_priv), 9);
    let pub = rt_alloc(64);
    ei_pub(bufaddr(tc_priv), pub);
    let cfg = bufaddr(tc_cfg);
    let p = cfg;
    let w = bufaddr(tc_rnd);
    rx_cp(p, bufaddr(dw_w_peer), 4);
    store8(p + 4, ' ');
    rx_cp(p + 5, bufaddr(dw_w_enode), 8);
    dw_tohex(pub, 64, p + 13);
    rx_cp(p + 141, w, 0);
    store8(p + 141, '@');
    rx_cp(p + 142, bufaddr(tc_ip), 9);
    store8(p + 151, ':');
    let d = 10000;
    let j = 0;
    while j < 5 && d > 0 fuel 5 {
        store8(p + 152 + j, '0' + port / d % 10);
        j = j + 1;
        d = d / 10;
    }
    store8(p + 152 + j, 0);
    tc_check(tc_line(cfg, 512) == 0 && dw_nt == 1, 41);
    let out0 = dw_n_out;
    dw_poll(sk_now_ms());
    tc_check(dw_n_out == mem_add(out0, 1), 42);
    // the dial arrives within 5 s, or the check fails (never a blocking
    // accept that no dial will end)
    if sk_wait(lfd, 5000) != 1 {
        tc_check(0, 43);
        sys_close(lfd);
        return 0;
    }
    let fd = sk_accept(lfd);
    tc_check(fd != U64_ALL, 43);
    let c = tc_conn(bufaddr(tc_priv), bufaddr(tc_nokey));
    tc_key(bufaddr(tc_eph), 77);
    tc_key(bufaddr(tc_eph) + 32, 78);
    rx_set_eph(c, bufaddr(tc_eph), bufaddr(tc_eph) + 32);
    if tc_b == 0 {
        return 0;
    }
    let b = tc_b;
    let ok = tc_pump(fd) == 1 && sk_read_exact(fd, b, 2, 2000) == 0;
    let sz = (load8(b) << 8) | load8(b + 1);
    ok = ok && sz <= TC_BN - 2 && sk_read_exact(fd, b + 2, sz, 2000) == 0 && rx_read_auth(c, b, sz + 2) == RxErr.None;
    tc_check(ok && dw_eq(c + RX_RPUB, bufaddr(dw_pub), 64) == 1, 44);
    tc_key(bufaddr(tc_rnd), 79);
    let n = rx_ack(c, bufaddr(tc_rnd), 50);
    sk_write_all(fd, c + RX_ACK, n);
    n = tc_short(dp_hello(b, c + RX_PUB));
    dp_send(c, fd, 0, b, n);
    tc_check(tc_recv(c, fd) == 0 && tc_hello_in() == 0, 45);
    store64(c + RX_SNAPPY, 1);
    let fh = fi_compute(bufaddr(tc_gen), 0, 0, sk_now_ms() / 1000);
    n = tc_short(dp_status(b, 4217, bufaddr(tc_gen), bufaddr(tc_gen), fh, fi_next));
    dp_send(c, fd, 0x10, b, n);
    tc_check(tc_recv(c, fd) == 0x10, 46);
    let t = 0;
    while dw_n_live == 0 && t < 500 fuel 500 {
        dw_poll(sk_now_ms());
        sk_sleep_ms(1);
        t = t + 1;
    }
    tc_check(dw_n_live == 1, 47);
    // connected: no second dial, even past the redial period
    dw_poll(mem_add(mem_add(sk_now_ms(), DW_DIAL_MS), 100));
    tc_check(dw_n_out == mem_add(out0, 1), 48);
    // the peer gone and its listener closed: a redial is refused, and
    // counts as a failed dial, not a bad peer
    sys_close(fd);
    sys_close(lfd);
    let f0 = dw_n_dfail;
    let b0 = dw_n_bad;
    dw_dial(0);
    t = 0;
    while dw_n_dfail == f0 && t < 500 fuel 500 {
        dw_poll(sk_now_ms());
        sk_sleep_ms(1);
        t = t + 1;
    }
    tc_check(dw_n_dfail == mem_add(f0, 1) && dw_n_bad == b0, 49);
    return 0;
}

fn tc_rate() -> u64 {
    // the listener's per-address limit: DW_RATE_N in DW_RATE_MS
    dw_now = 1000000;
    let i = 0;
    let ok = 1;
    while i < DW_RATE_N fuel DW_RATE_N {
        ok = ok & dw_rate_ok(0x0100000a);
        i = i + 1;
    }
    tc_check(ok == 1 && dw_rate_ok(0x0100000a) == 0 && dw_rate_ok(0x0200000a) == 1, 50);
    dw_now = dw_now + DW_RATE_MS;
    tc_check(dw_rate_ok(0x0100000a) == 1, 51);
    return 0;
}

var tc_ip: [u8; 16] = "127.0.0.1";

fn main() -> u64 {
    tc_b = rt_alloc(TC_BN);
    let i = 0;
    while i < 41 fuel 41 {
        tc_txa[i] = (i * 13 + 1) & 255;
        i = i + 1;
    }
    tc_txa[0] = 2;
    tc_txb[0] = 0xc3;
    tc_txb[1] = 1;
    tc_txb[2] = 2;
    tc_txb[3] = 3;
    tc_blk[0] = 0xc1;
    tc_blk[1] = 0xc0;
    keccak256(bufaddr(tc_txa), 41, bufaddr(tc_ha));
    keccak256(bufaddr(tc_txb), 4, bufaddr(tc_hb));
    tc_hc[0] = 0x77;
    tc_gen[0] = 0x42;
    tc_gen[31] = 0x24;
    tc_keys();
    let pid = syscall6(39, 0, 0, 0, 0, 0, 0);
    tc_port = tc_free_ports(pid);
    tc_cfg_num('p', 'o', 'r', 't', tc_port);
    tc_line(bufaddr(tc_fk), 32);
    tc_check(dw_start(bufaddr(tc_gen), 4217) == 0 && dw_on == 1 && dw_net == 4217, 7);
    tc_hello_caps();
    tc_inbound();
    tc_txs_cap();
    tc_silent();
    tc_outbound();
    tc_rate();
    tc_unlink(bufaddr(tc_kpath));
    put_num(tc_pass);
    put(' ');
    put('o');
    put('k');
    put(10);
    flush();
    if tc_fail != 0 {
        exit(1);
    }
    return 0;
}

var tc_fk: [u8; 32] = "forks 0 t0,t1,b0";
