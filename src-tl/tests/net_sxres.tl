// net/sxres.tl: Simplex's own resolver (channel 2) wire, validation,
// serving and fetching.
//
//   net_sxres codec CAPTURE   the certificates of a live Tempo capture
//       (tests/net/devnet_p2p.txt: "I" the network identity, "1 HEX"
//       channel-1 certificates of epoch 0) wrapped in Responses: the
//       request, Error and Response bytes as commonware-resolver's wire
//       writes them (hex printed, pinned by the expected file), decoded
//       back, every certificate BLS-checked against the identity (and a
//       tampered one refused), validate()'s rules per kind and view
//       (nullification: its own view only; notarization and finalization:
//       at or above the requested view; the epoch), malformed messages
//       refused, and produce()'s choices from a store of some of them.
//   net_sxres loop            two forked tl peers dial a tl validator's
//       resolver over loopback TCP (SAKE + CUPS, channel 2 with the epoch
//       prefix): peer 1 answers Error (and nothing for one view), peer 2
//       answers one nullification, then a wrong view's, then the right one,
//       and a notarization for a third view; the resolver asks the target
//       first, settles two views, refuses the wrong answer, times out on
//       peer 1, keeps asking after the notarization, and serves peer 1's two
//       requests (a finalization, then Error).

const TR_MAX = 1000000;
@capacity(TR_MAX, drop) var tr_pass: u64;
@capacity(TR_MAX, drop) var tr_fail: u64;
var tr_ns: [u8; 8] = "tl-sr";
var tr_tempo: [u8; 8] = "TEMPO";
var tr_hexd: [u8; 16] = "0123456789abcdef";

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

// Print m[0..n) as hex (m maps cap bytes).
@span(m, cap) fn tr_hex(m: u64, cap: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < cap && i < 4096 fuel 4096 {
        let b = load8(m + i) & 255;
        put(tr_hexd[b >> 4]);
        put(tr_hexd[b & 15]);
        i = i + 1;
    }
    put(10);
    return 0;
}

@span(a, n, b, n) fn tr_eq(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 4096 fuel 4096 {
        if load8(a + i) != load8(b + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// The capture's certificates (epoch 0): bytes, lengths, kinds, views.
const TC_N = 64;
const TC_CB = 256;
const TC_BYTES = 16384;
var tc_len: [u64; TC_N];
var tc_kind: [u64; TC_N];
var tc_view: [u64; TC_N];
var tc_buf: [u8; TC_BYTES];
@capacity(TC_N, drop) var tc_n: u64;
var tc_ident: [u8; 96];

// Certificate slot i's first n bytes (halts past the buffer).
@span(return, n) fn tc_at(i: u64, n: u64) -> u64 {
    let o = TC_BYTES;
    if i < TC_N {
        o = TC_CB * i;
    }
    return mem_sl(bufaddr(tc_buf), TC_BYTES, o, n);
}

// Capture certificate i's bytes (its length tc_len[i]; halts past the buffer).
fn tc_cl(i: u64) -> u64 {
    if i < TC_N {
        return tc_len[i];
    }
    rt_fatal(70);
    return 0;
}

fn tc_load(path: u64) -> u64 {
    let cap = 16777216;
    let f = rt_alloc(16777216);
    let n = sys_read_file(path, f, cap);
    if n == U64_ALL || n > cap {
        exit(2);
    }
    let p = 0;
    let it = 0;
    while p < n && it < 1048576 fuel 1048576 {
        it = it + 1;
        let e = p;
        while e < n && e < 16777216 && load8(f + e) != 10 fuel 16777216 {
            e = e + 1;
        }
        let a = load8(f + p);
        if a == 'I' && e >= p && e - p == 2 + 192 {
            let i = 0;
            while i < 96 fuel 96 {
                tc_ident[i] = tr_hexbyte(f, n, p + 2 + 2 * i);
                i = i + 1;
            }
        }
        let t = tc_n;
        let h = p + 2;
        if a == '1' && e > h && p + 1 < n && load8(f + p + 1) == ' ' && t < TC_N {
            let k = (e - h) / 2;
            if k <= TC_CB {
                let i = 0;
                while i < k && i < TC_CB fuel 256 {
                    tc_buf[TC_CB * t + i] = tr_hexbyte(f, n, h + 2 * i);
                    i = i + 1;
                }
                if cw_decode_cert(tc_at(t, k), k) == 1 && cw_epoch == 0 {
                    tc_len[t] = k;
                    tc_kind[t] = cw_kind;
                    tc_view[t] = cw_view;
                    if tc_n < TC_N {
                        tc_n = tc_n + 1;
                    }
                }
            }
        }
        p = e + 1;
    }
    let nsb = bufaddr(tr_tempo);
    cwv_init(nsb, 5);
    return tc_n;
}

// The capture certificate of kind k at view v (U64_ALL none).
fn tc_find(k: u64, v: u64) -> u64 {
    let i = 0;
    while i < tc_n && i < TC_N fuel TC_N {
        if tc_kind[i] == k && tc_view[i] == v {
            return i;
        }
        i = i + 1;
    }
    return U64_ALL;
}

var tr_m_certs: [u8; 16] = "certs ";
var tr_m_bls: [u8; 16] = "bls_ok ";
var tr_m_kinds: [u8; 16] = "n/x/f ";

@span(s, 16) fn tr_puts(s: u64) -> u64 {
    let i = 0;
    while i < 16 && load8(s + i) != 0 fuel 16 {
        put(load8(s + i));
        i = i + 1;
    }
    return 0;
}

const TR_OUT = 1024;

// Capture certificate i wrapped in a Response into out (printed when
// show): its encoding, decoding and validate() rules; 1 when it BLS-checks.
@span(out, TR_OUT) fn tr_codec1(out: u64, i: u64, show: u64) -> u64 {
    let cl = tc_cl(i);
    let c = tc_at(i, cl);
    let v = tc_view[i & 63];
    let kd = tc_kind[i & 63];
    let k = sq_resp(out, v, c, cl);
    if show == 1 {
        tr_hex(out, TR_OUT, k);
    }
    // id, 0x01, varint length (100 and 134 bytes: 0x64, 0x86 0x01)
    let hl = 10;
    if cl >= 128 {
        hl = 11;
    }
    tr_check(k == wadd(hl, cl) && load8(out + 8) == 1 && mem_get_be64(out) == v && tr_eq(mem_sl(out, TR_OUT, hl, cl), c, cl) == 1, 10);
    tr_check(load8(out + 9) == (cl & 127) | ((cl >= 128) << 7), 11);
    tr_check(sq_decode(mem_sl(out, TR_OUT, 0, k), k) == 1 && sq_kind == 1 && sq_id == v && sq_off == hl && sq_len == cl, 12);
    // validate(): kind, view and epoch rules, then BLS
    let so = sq_off;
    let sl = sq_len;
    tr_check(sq_check(mem_sl(out, TR_OUT, so, sl), sl, 0, v) == 1, 13);
    let ok = 0;
    if cwv_cert(bufaddr(tc_ident)) == 1 {
        ok = 1;
    }
    tr_check(sq_check(c, cl, 0, wadd(v, 1)) == 0, 14);
    tr_check(sq_check(c, cl, 0, wsub(v, 1)) == (kd != VoteKind.Nullify), 15);
    tr_check(sq_check(c, cl, 1, v) == 0, 16);
    let cm = wsub(cl, 1);
    tr_check(sq_check(mem_sl(c, cl, 0, cm), cm, 0, v) == 0, 17);
    // truncated or padded Response
    let km = wsub(k, 1);
    let kp = wadd(k, 1);
    tr_check(sq_decode(mem_sl(out, TR_OUT, 0, km), km) == 0 && sq_decode(mem_sl(out, TR_OUT, 0, kp), kp) == 0, 18);
    return ok;
}

// Store capture certificate i in the resolver (sq_cert's result).
fn tr_store(i: u64) -> u64 {
    let cl = tc_cl(i);
    return sq_cert(tc_at(i, cl), cl);
}

fn tr_codec(path: u64) -> u64 {
    tc_load(path);
    tr_check(tc_n >= 10, 1);
    let out = rt_alloc(1024);
    let ref = rt_alloc(1024);
    // fixed vectors: Request, Error, Response headers
    let k = sq_req(out, 0x0102030405060708, 300);
    tr_hex(out, TR_OUT, k);
    tr_check(k == 17 && load8(out) == 1 && load8(out + 7) == 8 && load8(out + 8) == 0 && load8(out + 15) == 1 && load8(out + 16) == 44, 2);
    tr_check(sq_decode(mem_sl(out, TR_OUT, 0, k), k) == 1 && sq_kind == 0 && sq_id == 0x0102030405060708 && sq_kview == 300, 3);
    k = sq_err(out, 7);
    tr_hex(out, TR_OUT, k);
    tr_check(k == 9 && load8(out + 7) == 7 && load8(out + 8) == 2 && sq_decode(mem_sl(out, TR_OUT, 0, k), k) == 1 && sq_kind == 2 && sq_id == 7, 4);
    let nk = 0;
    let nx = 0;
    let nf = 0;
    let bls = 0;
    let i = 0;
    while i < tc_n && i < TC_N fuel TC_N {
        let kd = tc_kind[i];
        if kd == VoteKind.Notarize {
            nk = mem_inc(nk);
        } else if kd == VoteKind.Nullify {
            nx = mem_inc(nx);
        } else {
            nf = mem_inc(nf);
        }
        let show = 0;
        if i < 3 || (kd == VoteKind.Nullify && nx == 1) {
            show = 1;
        }
        if tr_codec1(out, i, show) == 1 {
            bls = mem_inc(bls);
        }
        i = i + 1;
    }
    tr_check(bls == tc_n, 19);
    // a tampered vote signature fails BLS
    let l0 = tc_len[0];
    sq_cpy(mem_sl(ref, TR_OUT, 0, l0), tc_at(0, l0), l0);
    if l0 >= 60 && l0 - 60 < TR_OUT {
        let x = l0 - 60;
        store8(ref + x, (load8(ref + x) ^ 1) & 255);
    }
    tr_check(sq_check(mem_sl(ref, TR_OUT, 0, l0), l0, 0, tc_view[0]) == 1 && cwv_cert(bufaddr(tc_ident)) == 0, 20);
    // malformed: request length, unknown kind, Error with a body,
    // non-canonical and overlong length varints
    k = sq_req(out, 1, 5);
    tr_check(sq_decode(out, 16) == 0 && sq_decode(out, 18) == 0, 21);
    store8(out + 8, 3);
    tr_check(sq_decode(out, 17) == 0, 22);
    k = sq_err(out, 1);
    tr_check(sq_decode(out, 10) == 0, 23);
    store8(out + 8, 1);
    store8(out + 9, 0x81);
    store8(out + 10, 0);
    store8(out + 11, 0);
    tr_check(sq_decode(out, 12) == 0, 24);
    store8(out + 9, 0xff);
    store8(out + 10, 0xff);
    store8(out + 11, 0xff);
    store8(out + 12, 0xff);
    store8(out + 13, 0x7f);
    tr_check(sq_decode(out, 14) == 0, 25);
    store8(out + 9, 0);
    tr_check(sq_decode(out, 10) == 1 && sq_len == 0 && sq_check(out + 10, 0, 0, 1) == 0, 26);
    // produce(): a store of the finalization of the lowest notarized view,
    // every nullification and every notarization but one
    sq_init();
    sq_select(0);
    let vlo = U64_ALL;
    let vhi = 0;
    i = 0;
    while i < tc_n && i < TC_N fuel TC_N {
        if tc_kind[i] == VoteKind.Notarize && tc_view[i] < vlo {
            vlo = tc_view[i];
        }
        if tc_view[i] > vhi {
            vhi = tc_view[i];
        }
        i = i + 1;
    }
    let fi = tc_find(VoteKind.Finalize, vlo);
    tr_check(fi != U64_ALL, 30);
    let skip = U64_ALL;
    let floor = 0;
    i = 0;
    while i < tc_n && i < TC_N fuel TC_N {
        let kd = tc_kind[i];
        if kd == VoteKind.Nullify || i == fi {
            tr_check(tr_store(i) == 1, 31);
        } else if kd == VoteKind.Notarize {
            if skip == U64_ALL && tc_view[i] > wadd(vlo, 2) && tc_find(VoteKind.Nullify, tc_view[i]) == U64_ALL {
                skip = i;
            } else {
                tr_check(tr_store(i) == 1, 32);
                if tc_view[i] > floor {
                    floor = tc_view[i];
                }
            }
        }
        i = i + 1;
    }
    tr_check(skip < TC_N && floor > tc_view[skip], 33);
    let served = 0;
    let errs = 0;
    let v = wsub(vlo, 2);
    let it = 0;
    while it < 64 && v <= wadd(vhi, 2) fuel 64 {
        it = it + 1;
        let id = wadd(1000, v);
        k = sq_req(out, id, v);
        tr_check(sq_decode(mem_sl(out, TR_OUT, 0, k), k) == 1, 34);
        k = sq_answer(0, out);
        // what produce() must choose
        let want = U64_ALL;
        let z = tc_find(VoteKind.Notarize, v);
        if v <= vlo {
            want = fi;
        } else if z != U64_ALL && z != skip {
            want = z;
        } else if tc_find(VoteKind.Nullify, v) != U64_ALL {
            want = tc_find(VoteKind.Nullify, v);
        } else if v <= floor {
            want = tc_find(VoteKind.Notarize, floor);
        }
        if want == U64_ALL {
            tr_check(k == 9 && sq_decode(mem_sl(sq_txb(), SQ_TXN, 0, k), k) == 1 && sq_kind == 2 && sq_id == id, 35);
            errs = mem_inc(errs);
        } else {
            let wl = tc_cl(want);
            let rk = sq_resp(ref, id, tc_at(want, wl), wl);
            tr_check(k == rk && tr_eq(mem_sl(sq_txb(), SQ_TXN, 0, rk), mem_sl(ref, TR_OUT, 0, rk), rk) == 1, 36);
            served = mem_inc(served);
        }
        v = wadd(v, 1);
    }
    tr_check(served >= 8 && errs >= 2 && sq_served == served && sq_serr == errs, 37);
    // another epoch: Error
    k = sq_req(out, 9, wadd(vlo, 1));
    sq_decode(mem_sl(out, TR_OUT, 0, k), k);
    k = sq_answer(1, out);
    tr_check(k == 9 && mem_ld8(sq_txb(), SQ_TXN, 8) == 2, 38);
    tr_puts(bufaddr(tr_m_certs));
    put_num(tc_n);
    put(' ');
    tr_puts(bufaddr(tr_m_kinds));
    put_num(nk);
    put('/');
    put_num(nx);
    put('/');
    put_num(nf);
    put(' ');
    tr_puts(bufaddr(tr_m_bls));
    put_num(bls);
    put(' ');
    put_num(served);
    put('/');
    put_num(errs);
    put(10);
    return 0;
}

// --- loopback --------------------------------------------------------------------

@span(dst, 32) @pre(seed < 16) fn tr_key(dst: u64, seed: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        store8(dst + i, (seed * 53 + i * 7 + 3) & 255);
        i = i + 1;
    }
    return 0;
}

const TL_BUF = 1048576;
const TL_MX = 4096;
var tl_fd: u64;
// The last channel-2 message tl_recv took: its offset and length in buf.
var tl_off: u64;
var tl_len: u64;

// Send sr message m[0..n) (m maps mcap bytes) on channel 2 with epoch 0's
// prefix, over connection c (tx and mx its scratch buffers).
@span(c, NS_BYTES, tx, TL_BUF, mx, TL_MX, m, mcap) fn tl_send(c: u64, tx: u64, mx: u64, m: u64, mcap: u64, n: u64) -> u64 {
    if n >= TL_MX {
        rt_fatal(70);
        return 0;
    }
    store8(mx, 0);
    sq_cpy(mem_sl(mx, TL_MX, 1, n), mem_sl(m, mcap, 0, n), n);
    let k = pp_data_s(tx, TL_BUF, 2, mx, n + 1);
    return nc_send(c, tl_fd, tx, k);
}

// Whether buf[0..n) is a channel-2 message with the epoch prefix (its sr
// message's offset and length in tl_off, tl_len).
@span(buf, TL_BUF) fn tl_take(buf: u64, n: u64) -> u64 {
    if n <= TL_BUF && pp_decode(buf, n, TL_BUF) == 1 && pp_kind == 0 && pp_ch == 2 {
        let off = pp_off;
        let pl = pp_len;
        if pp_mux(mem_sl(buf, TL_BUF, off, pl), pl) == 1 && pp_sub == 0 {
            tl_off = wadd(off, pp_off);
            tl_len = pp_len;
            return 1;
        }
    }
    return 0;
}

// The next channel-2 message within ms (tl_off, tl_len: after the epoch
// prefix, in buf); 0 none.
@span(c, NS_BYTES, buf, TL_BUF) fn tl_recv(c: u64, buf: u64, ms: u64) -> u64 {
    let t0 = sk_now_ms();
    let it = 0;
    while it < 1000 && sk_now_ms() < wadd(t0, ms) fuel 1000 {
        it = it + 1;
        let n = nc_recv(c, tl_fd, buf, TL_BUF, 200);
        if n == NS_FAIL {
            return 0;
        }
        if n != NC_TIMEOUT && tl_take(buf, n) == 1 {
            return 1;
        }
    }
    return 0;
}

var tl_vn1: u64;
var tl_vn2: u64;
var tl_vz: u64;
var tl_vf: u64;

// Response to request id with capture certificate x into out.
@span(out, TL_MX) fn tl_resp(out: u64, id: u64, x: u64) -> u64 {
    let xl = tc_cl(x);
    return sq_resp(out, id, tc_at(x, xl), xl);
}

// What a child saw: a second vn2 ask, peer 1's finalization and Error.
@range(2) var tl_n2: u64;
@range(2) var tl_gf: u64;
@range(2) var tl_ge: u64;

// A child's handling of sr message m[0..n) (fi: the finalization peer 1
// asked for).
@span(c, NS_BYTES, tx, TL_BUF, mx, TL_MX, out, TL_MX, m, n) fn tl_on(c: u64, tx: u64, mx: u64, out: u64, m: u64, n: u64, who: u64, fi: u64) -> u64 {
    if sq_decode(m, n) == 1 {
        if sq_kind == 0 {
            let v = sq_kview;
            let id = sq_id;
            if who == 1 {
                if v != tl_vn2 {
                    tl_send(c, tx, mx, out, TL_MX, sq_err(out, id));
                }
            } else if v == tl_vn1 {
                let x = tc_find(VoteKind.Nullify, tl_vn1);
                tl_send(c, tx, mx, out, TL_MX, tl_resp(out, id, x));
            } else if v == tl_vn2 {
                let x = tc_find(VoteKind.Nullify, tl_vn1);
                if tl_n2 > 0 {
                    x = tc_find(VoteKind.Nullify, tl_vn2);
                }
                tl_n2 = 1;
                tl_send(c, tx, mx, out, TL_MX, tl_resp(out, id, x));
            } else if v == tl_vz {
                let x = tc_find(VoteKind.Notarize, tl_vz);
                tl_send(c, tx, mx, out, TL_MX, tl_resp(out, id, x));
            }
            return 0;
        }
        let so = sq_off;
        let sl = sq_len;
        if sq_id == 500 && sq_kind == 1 && fi < TC_N && sl == tc_len[fi] && tr_eq(mem_sl(m, n, so, sl), tc_at(fi, sl), sl) == 1 {
            tl_gf = 1;
        } else if sq_id == 501 && sq_kind == 2 {
            tl_ge = 1;
        }
    }
    return 0;
}

// tl_on over the message tl_recv left in buf.
@span(c, NS_BYTES, tx, TL_BUF, mx, TL_MX, out, TL_MX, buf, TL_BUF) fn tl_onbuf(c: u64, tx: u64, mx: u64, out: u64, buf: u64, who: u64, fi: u64) -> u64 {
    let n = tl_len;
    return tl_on(c, tx, mx, out, mem_sl(buf, TL_BUF, tl_off, n), n, who, fi);
}

@span(sk, 32, lpk, 32) fn tr_child(who: u64, port: u64, sk: u64, lpk: u64) -> ! {
    let c = rt_alloc(NS_BYTES);
    let buf = rt_alloc(1048576);
    let tx = rt_alloc(1048576);
    let mx = rt_alloc(4096);
    tl_fd = sk_connect(2130706433, port);
    if nc_dial(c, tl_fd, 0, 0, sk, bufaddr(tr_ns), 5, lpk) != NsErr.None {
        exit(20);
    }
    let out = rt_alloc(4096);
    let rc = 0;
    let fi = tc_find(VoteKind.Finalize, tl_vf);
    if who == 1 {
        sk_sleep_ms(200);
        tl_send(c, tx, mx, out, TL_MX, sq_req(out, 500, tl_vf));
        tl_send(c, tx, mx, out, TL_MX, sq_req(out, 501, 5000000));
    }
    let t0 = sk_now_ms();
    let it = 0;
    while it < 100000 && sk_now_ms() < wadd(t0, 4500) fuel 100000 {
        it = it + 1;
        if tl_recv(c, buf, 300) == 1 {
            tl_onbuf(c, tx, mx, out, buf, who, fi);
        }
    }
    let got_f = tl_gf;
    let got_e = tl_ge;
    if who == 1 && (got_f == 0 || got_e == 0) {
        rc = 30 + got_f + 2 * got_e;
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

// Send sq_tx[0..k) to peer i on channel 2, epoch ep.
fn tr_sendtx(i: u64, ep: u64, k: u64) -> u64 {
    return np_send(i, 2, ep, mem_sl(sq_txb(), SQ_TXN, 0, k), k);
}

fn tr_loop(path: u64) -> u64 {
    tc_load(path);
    // the two nullified views, a notarized view, the lowest finalization
    let i = 0;
    while i < tc_n && i < TC_N fuel TC_N {
        let v = tc_view[i];
        if tc_kind[i] == VoteKind.Nullify {
            if tl_vn1 == 0 {
                tl_vn1 = v;
            } else if v != tl_vn1 && tl_vn2 == 0 {
                tl_vn2 = v;
            }
        }
        if tc_kind[i] == VoteKind.Finalize && (tl_vf == 0 || v < tl_vf) {
            tl_vf = v;
        }
        i = i + 1;
    }
    i = 0;
    while i < tc_n && i < TC_N fuel TC_N {
        if tc_kind[i] == VoteKind.Notarize && tc_view[i] > tl_vf && tc_find(VoteKind.Nullify, tc_view[i]) == U64_ALL && tl_vz == 0 {
            tl_vz = tc_view[i];
        }
        i = i + 1;
    }
    tr_check(tl_vn1 != 0 && tl_vn2 != 0 && tl_vz != 0 && tl_vf != 0, 100);
    let sks = rt_alloc(96);
    let keys = rt_alloc(NP_KEYB);
    let j = 0;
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
    sq_tmo = 500;
    sq_init();
    sq_select(0);
    let fi = tc_find(VoteKind.Finalize, tl_vf);
    let fl = tc_cl(fi);
    sq_cert(tc_at(fi, fl), fl);
    let now = sk_now_ms();
    let t0 = now;
    let it = 0;
    while it < 100000 && np_connected() < 2 && now < wadd(t0, 3000) fuel 100000 {
        it = it + 1;
        np_poll(50);
        now = sk_now_ms();
    }
    tr_check(np_connected() == 2, 110);
    // view vn1: peer 1 first (Error), then peer 2; vn2: peer 2 first (the
    // wrong view's nullification), peer 1 (silent), peer 2 again; vz: a
    // notarization, which settles no nullification ask
    sq_want(0, tl_vn1, 1, now);
    sq_want(0, tl_vn2, 2, now);
    sq_want(0, tl_vz, 2, now);
    let got = 0;
    t0 = now;
    it = 0;
    while it < 1000000 && now < wadd(t0, 4000) fuel 1000000 {
        it = it + 1;
        let up = 0;
        j = 0;
        while j < 3 fuel 3 {
            if np_fd[j] != U64_ALL {
                up = up | (1 << j);
            }
            j = j + 1;
        }
        let k = sq_tick(now, 0, up, 0, 3);
        let r = 0;
        while r < 16 && k > 0 fuel 16 {
            r = r + 1;
            tr_sendtx(sq_to, 0, k);
            k = sq_tick(now, 0, up, 0, 3);
        }
        if np_poll(20) == 1 && np_ch == 2 {
            let mn = np_len;
            let m = mem_sl(np_g_buf(), NP_RCAP, wsub(np_msg, np_buf), mn);
            if sq_decode(m, mn) == 1 {
                if sq_kind == 0 {
                    k = sq_answer(np_epoch, m);
                    tr_sendtx(np_from, np_epoch, k);
                } else if sq_on_resp(np_from, sk_now_ms()) == 3 {
                    let cl = sq_len;
                    let c = mem_sl(m, mn, sq_off, cl);
                    let ok = 0;
                    if sq_check(c, cl, sq_cep, sq_cview) == 1 && cwv_cert(bufaddr(tc_ident)) == 1 {
                        ok = 1;
                    }
                    if sq_result(sk_now_ms(), ok) == 1 {
                        sq_cert(c, cl);
                        got = mem_inc(got);
                    }
                }
            }
        }
        now = sk_now_ms();
    }
    tr_check(got == 2 && sq_got == 2, 111);
    tr_check(sq_held(0, tl_vn1) != 0 && sq_held(0, tl_vn2) != 0, 112);
    tr_check(sq_errs >= 1, 113);
    tr_check(sq_bad >= 1, 114);
    tr_check(sq_tmos >= 1, 115);
    tr_check(sq_unres >= 1, 116);
    tr_check(sq_served == 1 && sq_serr == 1 && sq_inreq == 2, 117);
    tr_check(sys_wait(pid1) == 0, 118);
    tr_check(sys_wait(pid2) == 0, 119);
    return 0;
}

var tr_m_codec: [u8; 8] = "codec";

fn main() -> u64 {
    keccak_init();
    fr_init();
    if argc() > 2 && tr_eq(sys_argv(1), bufaddr(tr_m_codec), 6) == 1 {
        tr_codec(sys_argv(2));
    } else if argc() > 2 {
        tr_loop(sys_argv(2));
    } else {
        exit(2);
    }
    put('n'); put('e'); put('t'); put('_'); put('s'); put('x'); put('r'); put('e'); put('s'); put(' ');
    put_num(tr_pass);
    put('/');
    put_num(tr_pass + tr_fail);
    put(10);
    flush();
    return tr_fail != 0;
}
