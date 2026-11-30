// Tempo devnet tooling over src-tl/net, in tl (replaces the voter lane's
// consensus/fixtures/devnet_replay.py):
//   net_devnet ident GENESIS
//       print "I <network identity>": the constant term of the DKG public
//       polynomial in genesis extraData (bytes 39..135: after a 1-byte
//       tag, a 32-byte digest, 4 bytes, the player count and the
//       polynomial's coefficient count), a compressed G2 point; then
//       "P <polynomial>" (every coefficient) and "K <keys>" (the players'
//       ed25519 keys, in participant order)
//   net_devnet share GENESIS SHAREFILE
//       check a validator's signing.share ("0x" index scalar) against the
//       genesis polynomial: its share key evaluated from the polynomial
//       equals scalar * G2; prints "share <index> ok"
//   net_devnet check RPCPORT  < capture
//       for every finalization certificate in a net_observe capture ("1
//       <hex>" lines), ask the node's JSON-RPC on 127.0.0.1:RPCPORT for
//       eth_getBlockByHash(digest) and print "<view> <digest> <height>"
//       (the expected file of the replay gate); exit 0 when every one is
//       a block
//   net_devnet replay CAPTURE EXPECTED
//       offline gate: every certificate in CAPTURE verifies with BLS
//       (consensus/verify.tl, namespace TEMPO) against its "I" line, every
//       vote decodes, and every finalization's view and digest is a line of
//       EXPECTED; a certificate with one flipped signature byte must fail.
//       With a "P" line, every vote is BLS-checked against its signer's
//       share key (consensus/sign.tl evaluates the polynomial), a vote
//       signed by consensus/sign.tl under a test share verifies against
//       that share's key, and a vote with a flipped byte must fail.

var nd_ns: [u8; 8] = "TEMPO";
var nd_ex: [u8; 16] = "extraData";
var nd_0x: [u8; 8] = "0x";
var nd_hexd: [u8; 16] = "0123456789abcdef";
var nd_req1: [u8; 128] = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByHash\",\"params\":[\"0x";
var nd_req2: [u8; 16] = "\",false]}";
var nd_h1: [u8; 64] = "POST / HTTP/1.0";
var nd_h2: [u8; 64] = "Host: 127.0.0.1";
var nd_h3: [u8; 64] = "Content-Type: application/json";
var nd_h4: [u8; 64] = "Content-Length: ";
var nd_num: [u8; 16] = "\"number\":\"0x";
var nd_lab: [u8; 16] = "net_devnet";

// The input: a file (nd_load) or stdin (nd_check), both in rt.tl's src,
// nd_n bytes; the current line is [nd_p, nd_e).
@range(16777216) var nd_n: u64;
@range(16777216) var nd_p: u64;
@range(16777216) var nd_e: u64;

// Byte i of the input buffer (0 past its end).
fn nd_c(i: u64) -> u64 {
    if i < MAX_SRC {
        return src[i];
    }
    return 0;
}

// The NUL-terminated string in the n bytes at a.
@span(a, n) fn nd_puts(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && mem_ld8(a, n, i) != 0 fuel 4096 {
        put(mem_ld8(a, n, i));
        i = i + 1;
    }
    return 0;
}

@span(a, n) @pre(n <= 32) fn nd_puthex(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 32 {
        let b = mem_ld8(a, n, i);
        put(nd_hexd[(b >> 4) & 15]);
        put(nd_hexd[b & 15]);
        i = i + 1;
    }
    return 0;
}

fn nd_line() -> u64 {
    let n = nd_n;
    let e = nd_e;
    let p = nd_p;
    if e >= n {
        return 0;
    }
    if e > 0 || p > 0 {
        p = e + 1;
    }
    if p >= n {
        nd_p = p;
        nd_e = n;
        return 0;
    }
    e = p;
    while e < n && nd_c(e) != 10 fuel 16777216 {
        e = e + 1;
    }
    nd_p = p;
    nd_e = e;
    return 1;
}

// The value of hex digit c (a byte); halts below '0'.
fn nd_nib(c: u64) -> u64 {
    let d = c & 255;
    if d >= 97 {
        return d - 87;
    }
    if d >= 65 {
        return d - 55;
    }
    if d < 48 {
        mem_bad();
        return 0;
    }
    return d - 48;
}

// The byte the hex digits a, b spell.
fn nd_hx(a: u64, b: u64) -> u64 {
    let h = nd_nib(a) & 255;
    let l = nd_nib(b) & 255;
    return h * 16 + l;
}

// The n hex digits at offset s of the span (b, bn) into dst (dn bytes);
// returns n / 2 (halts when they do not fit).
@span(b, bn, dst, dn) @pre(dn <= 1048576) fn nd_unhex(b: u64, bn: u64, s: u64, n: u64, dst: u64, dn: u64) -> u64 {
    let h = n / 2;
    if h > dn {
        mem_bad();
        return 0;
    }
    let k = 0;
    while k < h && k < dn fuel 1048576 {
        let q = wadd(s, 2 * k);
        if q >= bn {
            mem_bad();
            return 0;
        }
        let q1 = q + 1;
        if q1 >= bn {
            mem_bad();
            return 0;
        }
        mem_st8(dst, dn, k, nd_hx(mem_ld8(b, bn, q), mem_ld8(b, bn, q1)) & 255);
        k = k + 1;
    }
    return h;
}

// The current line's second token (after one space): offset nd_ts in src,
// length nd_tl.
var nd_ts: u64;
var nd_tl: u64;
fn nd_tok2() -> u64 {
    let e = nd_e;
    let q = nd_p;
    while q < e && nd_c(q) != 32 fuel 16777216 {
        q = q + 1;
    }
    q = q + 1;
    let s = q;
    while q < e && nd_c(q) != 32 fuel 16777216 {
        q = q + 1;
    }
    nd_ts = s;
    nd_tl = wsub(q, s);
    return 0;
}

// The current token as hex into dst (dn bytes); returns the bytes.
@span(dst, dn) @pre(dn <= 1048576) fn nd_tokhex(dst: u64, dn: u64) -> u64 {
    nd_tok2();
    return nd_unhex(bufaddr(src), MAX_SRC, nd_ts, nd_tl, dst, dn);
}

// First offset of the NUL-terminated literal in lit (ln bytes) in buf[0..n]
// at or after from, or U64_ALL.
@span(buf, n, lit, ln) @pre(n <= 16777216 && ln <= 256) fn nd_find(buf: u64, n: u64, from: u64, lit: u64, ln: u64) -> u64 {
    let m = 0;
    while m < ln && mem_ld8(lit, ln, m) != 0 fuel 256 {
        m = m + 1;
    }
    let i = from;
    while i < n && m <= n - i fuel 16777216 {
        let j = 0;
        while j < m && j < ln fuel 256 {
            let ij = i + j;
            if ij >= n || mem_ld8(buf, n, ij) != mem_ld8(lit, ln, j) {
                break;
            }
            j = j + 1;
        }
        if j == m {
            return i;
        }
        i = i + 1;
    }
    return U64_ALL;
}

// The file at path into src.
@span(path, 4097) fn nd_load(path: u64) -> u64 {
    let n = sys_read_file(path, bufaddr(src), MAX_SRC);
    if n > MAX_SRC {
        exit(2);
        return 0;
    }
    nd_n = n;
    nd_p = 0;
    nd_e = 0;
    return 0;
}

// The offset of genesis extraData's hex digits (after "0x") in src, or
// U64_ALL.
fn nd_extra() -> u64 {
    let k = nd_find(bufaddr(src), nd_n, 0, bufaddr(nd_ex), 16);
    if k == U64_ALL {
        return U64_ALL;
    }
    // "extraData": "0x...
    k = nd_find(bufaddr(src), nd_n, k, bufaddr(nd_0x), 8);
    if k == U64_ALL {
        return U64_ALL;
    }
    return wadd(k, 2);
}

// The byte the two hex digits at src offset o spell.
fn nd_hb(o: u64) -> u64 {
    return nd_hx(nd_c(o), nd_c(wadd(o, 1)));
}

// Input bytes [x, x + n) to stdout.
@pre(n <= 16384) fn nd_putr(x: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 16384 {
        put(nd_c(wadd(x, i)));
        i = i + 1;
    }
    return 0;
}

@span(path, 4097) fn nd_ident(path: u64) -> u64 {
    nd_load(path);
    let x = nd_extra();
    if x == U64_ALL {
        return 1;
    }
    put('I');
    put(' ');
    nd_putr(wadd(x, 78), 192);
    put(10);
    // "P <coefficients>": the whole public polynomial (byte 38 counts its
    // coefficients), then "K <keys>": the players' ed25519 keys (a count
    // byte after the polynomial, 32 bytes each, sorted)
    let t = nd_hb(wadd(x, 76));
    put('P');
    put(' ');
    // more than 16384 digits ran out of the loop's fuel
    if t > 85 {
        mem_bad();
        return 1;
    }
    nd_putr(wadd(x, 78), 192 * t);
    put(10);
    let kp = 78 + 192 * t;
    let n = nd_hb(wadd(x, kp));
    put('K');
    put(' ');
    if n > 256 {
        mem_bad();
        return 1;
    }
    nd_putr(wadd(x, kp + 2), 64 * n);
    put(10);
    flush();
    return 0;
}

// --- check: JSON-RPC over HTTP/1.0 -------------------------------------------

var nd_req: [u8; 1024];
@range(1024) var nd_rn: u64;
@pre(c <= 255) fn nd_addc(c: u64) -> u64 {
    let r = nd_rn;
    if r >= 1024 {
        mem_bad();
        return 0;
    }
    nd_req[r] = c;
    nd_rn = r + 1;
    return 0;
}
@span(lit, ln) fn nd_add(lit: u64, ln: u64) -> u64 {
    let i = 0;
    while i < ln && mem_ld8(lit, ln, i) != 0 fuel 1024 {
        nd_addc(mem_ld8(lit, ln, i) & 255);
        i = i + 1;
    }
    return 0;
}
fn nd_crlf() -> u64 {
    nd_addc(13);
    nd_addc(10);
    return 0;
}

var nd_body: [u8; 512];
var nd_resp: [u8; 1048576];

// read(2) from fd into bytes [n, cap) of buf (cap bytes): the raw result.
@span(buf, cap) fn nd_rd(fd: u64, buf: u64, cap: u64, n: u64) -> u64 {
    if n > cap || cap > 1099511627776 || buf > 140737488355328 {
        mem_bad();
        return U64_ALL;
    }
    return syscall6(SYS_READ, fd, buf + n, cap - n, 0, 0, 0);
}

// The block height of digest d, or U64_ALL when the node has no such block.
@span(d, 32) fn nd_height(port: u64, d: u64) -> u64 {
    // body
    nd_rn = 0;
    nd_add(bufaddr(nd_req1), 128);
    let i = 0;
    while i < 32 fuel 32 {
        let b = mem_ld8(d, 32, i);
        nd_addc(nd_hexd[(b >> 4) & 15]);
        nd_addc(nd_hexd[b & 15]);
        i = i + 1;
    }
    nd_add(bufaddr(nd_req2), 16);
    let bn = nd_rn;
    if bn > 512 {
        mem_bad();
        return U64_ALL;
    }
    i = 0;
    while i < bn fuel 512 {
        nd_body[i] = nd_req[i];
        i = i + 1;
    }
    // head + body
    nd_rn = 0;
    nd_add(bufaddr(nd_h1), 64);
    nd_crlf();
    nd_add(bufaddr(nd_h2), 64);
    nd_crlf();
    nd_add(bufaddr(nd_h3), 64);
    nd_crlf();
    nd_add(bufaddr(nd_h4), 64);
    if bn >= 100 {
        nd_addc(48 + bn / 100);
    }
    nd_addc(48 + (bn / 10) % 10);
    nd_addc(48 + bn % 10);
    nd_crlf();
    nd_crlf();
    i = 0;
    while i < bn fuel 512 {
        nd_addc(nd_body[i]);
        i = i + 1;
    }
    let fd = sk_connect(2130706433, port);
    if fd == U64_ALL {
        exit(3);
    }
    sk_write_all(fd, bufaddr(nd_req), nd_rn);
    let n = 0;
    let it = 0;
    while it < 100000 && n < 1048576 fuel 100000 {
        it = it + 1;
        if sk_wait(fd, 10000) != 1 {
            break;
        }
        let r = nd_rd(fd, bufaddr(nd_resp), 1048576, n);
        if sk_bad(r) || r == 0 {
            break;
        }
        if r > 1048576 - n {
            mem_bad();
            return U64_ALL;
        }
        n = n + r;
    }
    // out of the loop's fuel
    if it >= 100000 && n < 1048576 {
        mem_bad();
        return U64_ALL;
    }
    sys_close(fd);
    if n > 1048576 {
        mem_bad();
        return U64_ALL;
    }
    let k = nd_find(bufaddr(nd_resp), n, 0, bufaddr(nd_num), 16);
    if k == U64_ALL {
        return U64_ALL;
    }
    k = wadd(k, 12);
    let h = 0;
    let jt = 0;
    while jt < 16 && k < n && nd_resp[k] != 34 fuel 16 {
        jt = jt + 1;
        if h > 1152921504606846975 {
            mem_bad();
            return U64_ALL;
        }
        h = mem_add(h * 16, nd_nib(nd_resp[k]));
        k = k + 1;
    }
    // a 17th digit ran out of the loop's fuel
    if jt >= 16 && k < n && nd_resp[k] != 34 {
        mem_bad();
        return U64_ALL;
    }
    return h;
}

var nd_msg: [u8; 1048576];

fn nd_check(port: u64) -> u64 {
    read_all();
    nd_n = len;
    nd_p = 0;
    nd_e = 0;
    let fins = 0;
    let bad = 0;
    let ln = 0;
    while ln < 16777216 && nd_line() == 1 fuel 16777216 {
        ln = ln + 1;
        if wsub(nd_e, nd_p) < 3 || nd_c(nd_p) != 49 {
            continue;
        }
        let mn = nd_tokhex(bufaddr(nd_msg), 1048576);
        if mn > 1048576 {
            mem_bad();
            return 1;
        }
        if cw_decode_cert(bufaddr(nd_msg), mn) == 0 || cw_kind != VoteKind.Finalize {
            continue;
        }
        let h = nd_height(port, cw_payload_s());
        fins = mem_inc(fins);
        if h == U64_ALL {
            bad = mem_inc(bad);
            continue;
        }
        put_num(cw_view);
        put(' ');
        nd_puthex(cw_payload_s(), 32);
        put(' ');
        put_num(h);
        put(10);
    }
    flush();
    na_eputs(bufaddr(nd_lab), 16);
    na_eput(32);
    na_enum(fins);
    na_eput(32);
    na_enum(bad);
    na_eput(10);
    na_eflush();
    if fins == 0 || bad != 0 {
        return 1;
    }
    return 0;
}

// --- replay gate ---------------------------------------------------------------

// The expected file after a leading newline (for anchoring), nd_expn bytes.
var nd_exp: [u8; 1048584];
@range(1048577) var nd_expn: u64;
var nd_lb: [u8; 128];
var nd_dg: [u8; 24];

// 1 when "<view> <digest hex>" starts a line of the expected file.
@span(d, 32) fn nd_expected(view: u64, d: u64) -> u64 {
    let v = view;
    let nd = 0;
    if v == 0 {
        nd_dg[0] = 48;
        nd = 1;
    }
    while v > 0 && nd < 24 fuel 24 {
        nd_dg[nd] = 48 + v % 10;
        v = v / 10;
        nd = nd + 1;
    }
    // newline-anchored: "\n<view> <hex>"
    nd_lb[0] = 10;
    let k = 1;
    while nd > 0 && k < 32 fuel 24 {
        nd = nd - 1;
        nd_lb[k] = nd_dg[nd];
        k = k + 1;
    }
    nd_lb[k] = 32;
    k = k + 1;
    let i = 0;
    while i < 32 fuel 32 {
        let b = mem_ld8(d, 32, i);
        if k < 126 {
            nd_lb[k] = nd_hexd[(b >> 4) & 15];
            nd_lb[k + 1] = nd_hexd[b & 15];
        }
        k = k + 2;
        i = i + 1;
    }
    if k < 128 {
        nd_lb[k] = 0;
    }
    return nd_find(bufaddr(nd_exp), nd_expn, 0, bufaddr(nd_lb), 128) != U64_ALL;
}

var nd_m_sum: [u8; 64] = "net_devnet replay: certs verified ";
var nd_m_vs: [u8; 16] = ", vote sigs ";
var nd_m_sg: [u8; 16] = ", signed ";
var nd_m_vt: [u8; 16] = ", vote tamper ";
var nd_m_sh: [u8; 8] = "share ";
var nd_m_ok: [u8; 8] = " ok";
var nd_m_bad: [u8; 8] = " BAD";

var nd_poly: [u8; 16384];
var nd_shb: [u8; 256];
var nd_raw: [u8; 40];
var nd_pa: [u8; 96];
var nd_pb: [u8; 96];

// share GENESIS SHAREFILE: the share's key from the polynomial == scalar * G2.
@span(gpath, 4097, spath, 4097) fn nd_share(gpath: u64, spath: u64) -> u64 {
    nd_load(gpath);
    let x = nd_extra();
    if x == U64_ALL {
        return 1;
    }
    let t = nd_hb(wadd(x, 76));
    // cws_poly takes at most 65 coefficients
    if t > 85 {
        mem_bad();
        return 1;
    }
    nd_unhex(bufaddr(src), MAX_SRC, wadd(x, 78), 192 * t, bufaddr(nd_poly), 16384);
    let sn = sys_read_file(spath, bufaddr(nd_shb), 255);
    if sn == U64_ALL || sn < 68 {
        return 2;
    }
    nd_unhex(bufaddr(nd_shb), 256, 2, 66, bufaddr(nd_raw), 40);
    let idx = nd_raw[0];
    cwv_init(bufaddr(nd_ns), 5);
    cws_poly(bufaddr(nd_poly), 96 * t, t);
    cws_share_pk(idx, bufaddr(nd_pa));
    cws_set_share(mem_sl(bufaddr(nd_raw), 40, 1, 32));
    cws_my_pk(bufaddr(nd_pb));
    nd_puts(bufaddr(nd_m_sh), 8);
    put_num(idx);
    let ok = 1;
    let i = 0;
    while i < 96 fuel 96 {
        if nd_pa[i] != nd_pb[i] {
            ok = 0;
        }
        i = i + 1;
    }
    if ok == 1 {
        nd_puts(bufaddr(nd_m_ok), 8);
    } else {
        nd_puts(bufaddr(nd_m_bad), 8);
    }
    put(10);
    flush();
    return 1 - ok;
}

var nd_id: [u8; 96];
var nd_spk: [u8; 1536];
var nd_spk_ok: [u8; 16];
var nd_mine: [u8; 96];
var nd_out: [u8; 512];

@span(cap, 4097, expf, 4097) fn nd_replay(cap: u64, expf: u64) -> u64 {
    // the expected file, with a leading newline for anchoring
    nd_exp[0] = 10;
    let en = sys_read_file(expf, mem_sl(bufaddr(nd_exp), 1048584, 1, 1048576), 1048576);
    if en == U64_ALL {
        exit(2);
    }
    if en >= 1048576 {
        mem_bad();
        return 1;
    }
    nd_expn = en + 1;
    nd_load(cap);
    let have_ident = 0;
    cwv_init(bufaddr(nd_ns), 5);
    let certs = 0;
    let certs_ok = 0;
    let fins = 0;
    let fins_ok = 0;
    let votes = 0;
    let votes_ok = 0;
    let tampered = 0;
    let have_poly = 0;
    let vsig_ok = 0;
    let vtamper = 0;
    let signed = 0;
    let i = 0;
    while i < 32 fuel 32 {
        nd_out[i] = (17 * i + 3) & 255;
        i = i + 1;
    }
    nd_out[0] = 0;
    cws_set_share(bufaddr(nd_out));
    cws_my_pk(bufaddr(nd_mine));
    let ln = 0;
    while ln < 16777216 && nd_line() == 1 fuel 16777216 {
        ln = ln + 1;
        let t = nd_c(nd_p);
        if t == 73 {
            nd_tokhex(bufaddr(nd_id), 96);
            have_ident = 1;
            continue;
        }
        if t == 80 {
            let pn = nd_tokhex(bufaddr(nd_poly), 16384);
            if pn > 16384 {
                mem_bad();
                return 1;
            }
            cws_poly(bufaddr(nd_poly), 96 * (pn / 96), pn / 96);
            have_poly = 1;
            continue;
        }
        if t != 48 && t != 49 {
            continue;
        }
        let mn = nd_tokhex(bufaddr(nd_msg), 1048576);
        if mn > 1048576 {
            mem_bad();
            return 1;
        }
        if t == 48 {
            votes = mem_inc(votes);
            let dv = cw_decode_vote(bufaddr(nd_msg), mn);
            votes_ok = mem_add(votes_ok, dv);
            let sg = cw_signer;
            if dv == 1 && have_poly == 1 && sg < 16 {
                let pk = mem_sl(bufaddr(nd_spk), 1536, 96 * sg, 96);
                if nd_spk_ok[sg] == 0 {
                    cws_share_pk(sg, pk);
                    nd_spk_ok[sg] = 1;
                }
                let sv = cwv_vote(pk);
                vsig_ok = mem_add(vsig_ok, sv);
                if sv == 1 && vtamper == 0 {
                    let ss = cw_ssig_s();
                    mem_st8(ss, 48, 11, (mem_ld8(ss, 48, 11) ^ 4) & 255);
                    if cwv_vote(pk) == 0 {
                        vtamper = 1;
                    } else {
                        vtamper = 2;
                    }
                    // sign the same vote under the test share
                    let sl = cws_vote(bufaddr(nd_out), cw_kind, cw_epoch, cw_view, cw_parent, cw_payload_s(), 9);
                    if sl > 512 {
                        mem_bad();
                        return 1;
                    }
                    if cw_decode_vote(bufaddr(nd_out), sl) == 1 && cw_signer == 9 {
                        signed = cwv_vote(bufaddr(nd_mine));
                    }
                }
            }
            continue;
        }
        certs = mem_inc(certs);
        if cw_decode_cert(bufaddr(nd_msg), mn) == 0 || have_ident == 0 {
            continue;
        }
        let ok = cwv_cert(bufaddr(nd_id));
        certs_ok = mem_add(certs_ok, ok);
        if cw_kind == VoteKind.Finalize {
            fins = mem_inc(fins);
            fins_ok = mem_add(fins_ok, nd_expected(cw_view, cw_payload_s()));
        }
        if tampered == 0 && ok == 1 {
            // one flipped bit in the vote signature must fail
            let vs = cw_vsig_s();
            mem_st8(vs, 48, 7, (mem_ld8(vs, 48, 7) ^ 1) & 255);
            if cwv_cert(bufaddr(nd_id)) == 0 {
                tampered = 1;
            } else {
                tampered = 2;
            }
        }
    }
    nd_puts(bufaddr(nd_m_sum), 64);
    put_num(certs_ok);
    put('/');
    put_num(certs);
    put(',');
    put(' ');
    put('f');
    put('i');
    put('n');
    put(' ');
    put_num(fins_ok);
    put('/');
    put_num(fins);
    put(',');
    put(' ');
    put('v');
    put('o');
    put('t');
    put('e');
    put('s');
    put(' ');
    put_num(votes_ok);
    put('/');
    put_num(votes);
    if have_poly == 1 {
        nd_puts(bufaddr(nd_m_vs), 16);
        put_num(vsig_ok);
        put('/');
        put_num(votes);
        nd_puts(bufaddr(nd_m_sg), 16);
        put_num(signed);
        nd_puts(bufaddr(nd_m_vt), 16);
        put_num(vtamper);
    }
    put(',');
    put(' ');
    put('t');
    put('a');
    put('m');
    put('p');
    put('e');
    put('r');
    put(' ');
    put_num(tampered);
    put(10);
    flush();
    if have_poly == 1 && (vsig_ok != votes || signed != 1 || vtamper != 1) {
        return 1;
    }
    if certs == 0 || certs_ok != certs || fins == 0 || fins_ok != fins || votes_ok != votes || tampered != 1 {
        return 1;
    }
    return 0;
}

fn main() -> u64 {
    na_arg(1);
    let c = na_a[0];
    if c == 105 {
        return nd_ident(sys_argv(2));
    }
    if c == 99 {
        return nd_check(na_num(2));
    }
    if c == 115 {
        let g = sys_argv(2);
        return nd_share(g, sys_argv(3));
    }
    if c == 114 {
        let cp = sys_argv(2);
        let ep = sys_argv(3);
        return nd_replay(cp, ep);
    }
    return 2;
}
