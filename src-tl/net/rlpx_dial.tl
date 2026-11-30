// rlpx_dial: a live devp2p client (tests/net/rlpx_live.sh builds and runs
// it against a tempo node). Dials the enode, runs the RLPx handshake,
// exchanges Hello and eth/68 Status, checks the peer's genesis and fork id
// (EIP-2124 rules), then stays connected for SECS seconds: answers Ping,
// pings every 5 s, counts what the peer sends. With a raw transaction it
// gossips it: "tx" sends Transactions (0x12); "ann" sends
// NewPooledTransactionHashes (0x18) and answers GetPooledTransactions
// (0x19) with PooledTransactions (0x1a).
//
//   rlpx_dial IP PORT PUBHEX GENESISHEX HEADHEX NETID SECS FORKS [MODE TXHEX]
// FORKS: "-" or a comma list of bN (block) and tN (timestamp) activations.
// Prints one line per event; exits 0 when Status was exchanged and the
// connection lived SECS seconds, 1 otherwise.

var dl_rpub: [u8; 64];
var dl_gen: [u8; 32];
var dl_head: [u8; 32];
var dl_tx: [u8; 2048];
var dl_txn: u64;
var dl_txh: [u8; 32];
var dl_seen: [u64; 256];
var dl_fk: [u8; 4096];

// The NUL-terminated string in the n-byte array at s.
@pre(n <= 4096) fn dl_puts(s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4096 {
        let ch = mem_ld8(s, n, i);
        if ch == 0 {
            return 0;
        }
        put(ch);
        i = i + 1;
    }
    return 0;
}

var dl_hx: [u8; 16] = "0123456789abcdef";
@pre(n <= 64) fn dl_hex(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        let x = mem_ld8(a, n, i) & 255;
        put(dl_hx[x >> 4]);
        put(dl_hx[x & 15]);
        i = i + 1;
    }
    return 0;
}

fn dl_hex32(v: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        put(dl_hx[(v >> (28 - 4 * k)) & 15]);
        k = k + 1;
    }
    return 0;
}

var dl_s_hs: [u8; 32] = "handshake ok\n";
var dl_s_hello: [u8; 32] = "hello ";
var dl_s_status: [u8; 32] = "status net ";
var dl_s_disc: [u8; 32] = "disconnect reason ";
var dl_s_err: [u8; 32] = "error ";
var dl_s_msg: [u8; 32] = "msg 0x";
var dl_s_done: [u8; 64] = "done pings_sent pongs pings_recv ";
var dl_s_tx: [u8; 32] = "sent tx ";
var dl_s_ann: [u8; 32] = "announced tx ";
var dl_s_get: [u8; 32] = "served GetPooledTransactions\n";

fn dl_fail(code: u64) -> ! {
    dl_puts(bufaddr(dl_s_err), 32);
    put_num(code);
    put(10);
    flush();
    rt_fatal(1);
    return 0;
}

// The peer's Disconnect: its reason, then exit 1.
fn dl_disc() -> ! {
    dl_puts(bufaddr(dl_s_disc), 32);
    put_num(dp_reason(dp_msg, dp_n));
    put(10);
    flush();
    rt_fatal(1);
    return 0;
}

// x + 1, a + b, a - b, a * 1000 (each halts where the old arithmetic
// trapped).
fn dl_inc(x: u64) -> u64 {
    if x == 18446744073709551615 {
        rt_fatal(70);
        return x;
    }
    return x + 1;
}

fn dl_add(a: u64, b: u64) -> u64 {
    let s = wadd(a, b);
    if s >= a {
        return s;
    }
    rt_fatal(70);
    return a;
}

fn dl_sub(a: u64, b: u64) -> u64 {
    if a < b {
        rt_fatal(70);
        return 0;
    }
    return a - b;
}

fn dl_ms(secs: u64) -> Millis {
    if secs > 18446744073709551 {
        rt_fatal(70);
        return 0;
    }
    return secs * 1000;
}

// v * 10 + ch - 48: one decimal digit (halts where that overflowed or went
// below 0).
@pre(ch < 256) fn dl_digit(v: u64, ch: u64) -> u64 {
    if v > 1844674407370955161 {
        rt_fatal(70);
        return 0;
    }
    let t = v * 10;
    let s = wadd(t, ch);
    if s < t || s < 48 {
        rt_fatal(70);
        return 0;
    }
    return s - 48;
}

@trusted("argv: copies argument i into dl_fk, at most max bytes (max < 4096)") fn dl_arg(i: u64, max: u64) -> u64 {
    return argv(i, dl_fk, 0, max);
}

// FORKS argument -> fi_add_block / fi_add_time.
fn dl_forks() -> u64 {
    fi_reset();
    let n = dl_arg(8, 4095);
    if n == 1 && dl_fk[0] == '-' {
        return 0;
    }
    if n > 4095 {
        // never: argv copied at most 4095 bytes
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    let s = 0;
    while s < 4096 fuel 4096 {
        if i >= n {
            break;
        }
        let kind = dl_fk[i];
        i = i + 1;
        let v = 0;
        let d = 0;
        while d < 32 fuel 32 {
            if i >= n || dl_fk[i] == ',' {
                break;
            }
            v = dl_digit(v, dl_fk[i]);
            i = i + 1;
            d = d + 1;
        }
        if d == 32 && i < n && dl_fk[i] != ',' {
            // the old loop's fuel ran out
            rt_fatal(70);
            return 0;
        }
        i = i + 1;
        if kind == 't' {
            fi_add_time(v);
        } else {
            fi_add_block(v);
        }
        s = s + 1;
    }
    if s == 4096 && i < n {
        // the old loop's fuel ran out
        rt_fatal(70);
        return 0;
    }
    return 0;
}

var dl_body: [u8; 4096];
// The message buffer.
var dl_b: [u8; 8192];

// Transactions: [tx] (a typed transaction is an RLP string of its bytes,
// a legacy one its own list) at dl_b[off..].
fn dl_txlist(off: Off) -> u64 {
    let b = bufaddr(dl_body);
    let k = 0;
    if dl_tx[0] >= 0xc0 {
        rx_cp(b, bufaddr(dl_tx), dl_txn);
        k = dl_txn;
    } else {
        k = rlp_put_bytes_s(dl_body, 4096, 0, bufaddr(dl_tx), dl_txn);
    }
    let h = rlp_put_hdr_s(dl_b, 8192, off, 0xc0, k);
    rx_cp(dl_add(bufaddr(dl_b), dl_add(off, h)), b, k);
    return dl_add(h, k);
}

fn main() -> u64 {
    let ip = na_ip(1);
    let port = na_num(2);
    na_hex_s(3, bufaddr(dl_rpub), 64);
    na_hex_s(4, bufaddr(dl_gen), 32);
    na_hex_s(5, bufaddr(dl_head), 32);
    let netid = na_num(6);
    let secs = na_num(7);
    dl_forks();
    let mode = 0;
    if argc() > 10 {
        let mb = dl_arg(9, 16);
        mode = 1;
        if mb == 3 && dl_fk[0] == 'a' {
            mode = 2;
        }
        dl_txn = na_hex_s(10, bufaddr(dl_tx), 2048);
    }
    let keys = mem_alloc8(512);
    sk_random(keys, 512);
    // a scalar below n: clear the top bit of each key
    mem_st8(keys, 512, 0, mem_ld8(keys, 512, 0) & 127);
    mem_st8(keys, 512, 32, mem_ld8(keys, 512, 32) & 127);
    mem_st8(keys, 512, 96, mem_ld8(keys, 512, 96) & 127);
    let fd = sk_connect(ip, port);
    if fd == U64_ALL {
        dl_fail(100);
    }
    let t0 = sk_now_ms();
    let c = rx_new(keys, bufaddr(dl_rpub));
    rx_set_eph(c, mem_at(keys, 512, 32), mem_at(keys, 512, 64));
    let r = dp_dial(c, fd, mem_at(keys, 512, 96));
    if r != DpErr.None {
        dl_fail(r);
    }
    let t1 = sk_now_ms();
    dl_puts(bufaddr(dl_s_hs), 32);
    let b = bufaddr(dl_b);
    let n = dp_hello(b, mem_sl(c, RX_SIZE, RX_PUB, 64));
    if dp_send(c, fd, 0, b, n) != DpErr.None {
        dl_fail(101);
    }
    r = dp_recv(c, fd, 10000);
    if r != DpErr.None {
        dl_fail(r);
    }
    if dp_id == 1 {
        dl_disc();
    }
    if dp_id != 0 || dp_read_hello(dp_msg, dp_n) != DpErr.None {
        dl_fail(102);
    }
    dl_puts(bufaddr(dl_s_hello), 32);
    let i = 0;
    while i < 256 fuel 256 {
        let cn = dp_cidn;
        if i >= cn {
            break;
        }
        put(mem_ld8(dp_cid, cn, i));
        i = i + 1;
    }
    if i == 256 && i < dp_cidn {
        // the old loop's fuel ran out
        rt_fatal(70);
    }
    put(' ');
    put('v');
    put_num(dp_pver);
    put(' ');
    put('e');
    put('t');
    put('h');
    put('6');
    put('8');
    put('=');
    put_num(dp_has68);
    put(10);
    if dp_has68 == 0 {
        dl_fail(103);
    }
    if dp_pver >= 5 {
        rx_st(c, RX_SNAPPY, 1);
    }
    let fh = fi_compute(bufaddr(dl_gen), 0, 0, t0 / 1000);
    let fnx = fi_next;
    n = dp_status(b, netid, dl_head, dl_gen, fh, fnx);
    if dp_send(c, fd, 0x10, b, n) != DpErr.None {
        dl_fail(104);
    }
    // the peer's Status (skipping anything else first)
    let got = 0;
    let s = 0;
    while s < 64 fuel 64 {
        if got != 0 {
            break;
        }
        r = dp_recv(c, fd, 10000);
        if r != DpErr.None {
            dl_fail(r);
        }
        if dp_id == 1 {
            dl_disc();
        }
        if dp_id == 0x10 {
            got = 1;
        }
        s = s + 1;
    }
    if got == 0 {
        // the old loop's fuel ran out
        rt_fatal(70);
    }
    if dp_read_status(dp_msg, dp_n) != DpErr.None {
        dl_fail(105);
    }
    let t2 = sk_now_ms();
    let fv = fi_validate(bufaddr(dl_gen), 0, 0, t0 / 1000, dp_fhash, dp_fnext);
    dl_puts(bufaddr(dl_s_status), 32);
    put_num(dp_snet);
    put(' ');
    put('v');
    put_num(dp_sver);
    put(' ');
    put('f');
    put('o');
    put('r');
    put('k');
    put(' ');
    dl_hex32(dp_fhash);
    put(' ');
    put_num(dp_fnext);
    put(' ');
    put('o');
    put('u');
    put('r');
    put('s');
    put(' ');
    dl_hex32(fh);
    put(' ');
    put_num(fnx);
    put(' ');
    put('v');
    put('a');
    put('l');
    put('i');
    put('d');
    put('=');
    put_num(fv);
    put(' ');
    put('g');
    put('e');
    put('n');
    put('e');
    put('s');
    put('i');
    put('s');
    put('=');
    put_num(dl_same(dp_sgen, bufaddr(dl_gen), 32));
    put(' ');
    put('m');
    put('s');
    put('=');
    put_num(dl_sub(t1, t0));
    put('/');
    put_num(dl_sub(t2, t0));
    put(10);
    flush();
    if fv != ForkIdCheck.Ok || dl_same(dp_sgen, bufaddr(dl_gen), 32) == 0 || dp_snet != netid {
        dl_fail(106);
    }
    // gossip
    if mode != 0 {
        keccak256(bufaddr(dl_tx), dl_txn, bufaddr(dl_txh));
        if mode == 1 {
            n = dl_txlist(0);
            if dp_send(c, fd, 0x12, b, n) != DpErr.None {
                dl_fail(107);
            }
            dl_puts(bufaddr(dl_s_tx), 32);
        } else {
            // [types, [sizes], [hashes]] at byte 4 of b
            // types: one byte, below 0x80, so its own RLP
            if dl_tx[0] < 0x80 {
                mem_st8(b, 8192, 4, dl_tx[0]);
            } else {
                mem_st8(b, 8192, 4, 0);
            }
            let sz = rlp_put_u64_s(dl_b, 8192, 6, dl_txn);
            if sz > 63 {
                // never: a u64 is at most 9 bytes of RLP
                rt_fatal(70);
            }
            mem_st8(b, 8192, 5, 0xc0 + sz);
            let p = 6 + sz;
            mem_st8(b, 8192, p, 0xe1);
            let q = rlp_put_bytes_s(dl_b, 8192, p + 1, dl_txh, 32);
            if q > 64 {
                // never: 32 bytes take 33
                rt_fatal(70);
            }
            p = p + 1 + q;
            let ln = p - 4;
            let h = rlp_hlen(ln);
            if h > 4 {
                // never: a list this short has a 1-byte header
                rt_fatal(70);
            }
            rlp_put_hdr_s(dl_b, 8192, 4 - h, 0xc0, ln);
            if dp_send(c, fd, 0x18, mem_at(b, 8192, 4 - h), ln + h) != DpErr.None {
                dl_fail(108);
            }
            dl_puts(bufaddr(dl_s_ann), 32);
        }
        dl_hex(bufaddr(dl_txh), 32);
        put(10);
        flush();
    }
    let pings = 0;
    let pongs = 0;
    let rpings = 0;
    let last = sk_now_ms();
    let ping = mem_alloc8(8);
    mem_st8(ping, 8, 0, 0xc0);
    let end = dl_add(t0, dl_ms(secs));
    let w = 0;
    while w < 1099511627776 fuel 1099511627776 {
        if sk_now_ms() >= end {
            break;
        }
        if sk_now_ms() >= dl_add(last, 5000) {
            if dp_send(c, fd, 2, ping, 1) != DpErr.None {
                dl_fail(109);
            }
            pings = dl_inc(pings);
            last = sk_now_ms();
        }
        r = dp_recv(c, fd, 500);
        if r == DpErr.None {
            if dp_id == 1 {
                dl_disc();
            }
            if dp_id == 2 {
                rpings = dl_inc(rpings);
                dp_send(c, fd, 3, ping, 1);
            }
            if dp_id == 3 {
                pongs = dl_inc(pongs);
            }
            if dp_id == 0x19 && mode == 2 {
                // [request-id, [hashes]] -> [request-id, [tx]] at byte 8 of b
                if rlp_list(dp_msg, dl_add(dp_msg, dp_n)) == 0 && rlp_u64(rd_off, rd_end) == 0 {
                    let rid = rd_val;
                    let q = rlp_put_u64_s(dl_b, 8192, 8, rid);
                    if q > 64 {
                        // never: a u64 is at most 9 bytes of RLP
                        rt_fatal(70);
                    }
                    let p = 8 + q;
                    q = dl_txlist(p);
                    if q > 8192 - p {
                        // never: a transaction is at most 2048 bytes
                        rt_fatal(70);
                    }
                    p = p + q;
                    let ln = p - 8;
                    let h = rlp_hlen(ln);
                    if h > 8 {
                        // never: a length takes at most 8 bytes
                        rt_fatal(70);
                    }
                    rlp_put_hdr_s(dl_b, 8192, 8 - h, 0xc0, ln);
                    dp_send(c, fd, 0x1a, mem_at(b, 8192, 8 - h), ln + h);
                    dl_puts(bufaddr(dl_s_get), 32);
                }
            }
            let id = dp_id;
            if id < 256 {
                if dl_seen[id] == 0 {
                    dl_puts(bufaddr(dl_s_msg), 32);
                    put(dl_hx[id >> 4]);
                    put(dl_hx[id & 15]);
                    put(' ');
                    put_num(dp_n);
                    put(10);
                    flush();
                }
                dl_seen[id] = dl_inc(dl_seen[id]);
            }
        } else {
            if r != DpErr.Timeout {
                dl_fail(r);
            }
        }
        w = w + 1;
    }
    if w == 1099511627776 && sk_now_ms() < end {
        // the old loop's fuel ran out
        rt_fatal(70);
    }
    dl_puts(bufaddr(dl_s_done), 64);
    put_num(pings);
    put(' ');
    put_num(pongs);
    put(' ');
    put_num(rpings);
    put(10);
    // Disconnect [client quitting]
    mem_st8(ping, 8, 0, 0xc1);
    mem_st8(ping, 8, 1, 8);
    dp_send(c, fd, 1, ping, 2);
    flush();
    return 0;
}

@pre(n <= 64) fn dl_same(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        if mem_ld8(a, n, i) != mem_ld8(b, n, i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@deterministic;
