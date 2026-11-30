// net_rlpx: devp2p RLPx offline gate. The EIP-8 handshake vectors
// (tests/net/rlpx_vectors.txt: auth and ack in EIP-8 form, with and without
// extra list elements, decrypted by the other side's static key; B's
// aes-secret, mac-secret and ingress-mac("foo")), an auth / ack round trip
// between tl peers, frames both ways (sizes 0..1000, a tampered header and
// body refused), ECIES round trip and tamper, then snappy, fork id and the
// p2p / eth messages (net/snappy.tl, net/forkid.tl, net/devp2p.tl).
// The ECDH ladder (crypto/secp256k1_ecdh.tl) matches the variable-time
// u1 G + u2 R path on small, edge and 96 pseudo-random scalars, refuses
// 0, n, 2^256 - 1 and points off the curve. 'net_rlpx bench' prints the
// ms of 2000 ladder and 2000 reference multiplications.

const TR_MAX = 1000000;
const TR_FILE = 16384;
// every vector's bytes fit (the longest, ack3, is 498)
const TR_VMAX = 1024;
const TR_EQMAX = 1099511627776;
@capacity(TR_MAX, drop) var tr_pass: u64;
@capacity(TR_MAX, drop) var tr_fail: u64;
var tr_path: [u8; 64] = "tests/net/rlpx_vectors.txt";
var tr_file: [u8; TR_FILE];
var tr_fn: u64;
var tr_n: u64;
var tr_foo: [u8; 4] = "foo";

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
    return 0;
}

@span(a, n, b, n)
fn tr_eq(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < TR_EQMAX fuel TR_EQMAX {
        if load8(a + i) != load8(b + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

fn tr_nib(c: u64) -> u64 {
    if c >= 97 {
        return (c - 87) & 15;
    }
    if c >= 65 {
        return (c - 55) & 15;
    }
    if c >= 48 {
        return (c - 48) & 15;
    }
    return 0;
}

// The n hex digits at byte off of tr_file -> fresh arena bytes (TR_VMAX
// of them); length in tr_n.
@span(return, TR_VMAX)
fn tr_hex(off: u64, n: u64) -> u64 {
    let b = rt_alloc(TR_VMAX);
    let h = n / 2;
    if off >= TR_FILE || h > TR_VMAX - 8 {
        put('?');
        put(10);
        flush();
        exit(3);
    }
    let k = 0;
    while k < h && k < TR_VMAX fuel TR_VMAX {
        let j = off + 2 * k;
        if j + 1 < TR_FILE {
            store8(b + k, tr_nib(tr_file[j]) * 16 + tr_nib(tr_file[j + 1]));
        }
        k = k + 1;
    }
    tr_n = h;
    return b;
}

// The line at byte i of tr_file starts with the nn-byte name in tr_s.
@pre(nn <= 8)
fn tr_name(i: u64, nn: u64) -> u64 {
    if i >= TR_FILE - 8 {
        return 0;
    }
    let j = 0;
    while j < nn fuel 8 {
        if tr_file[i + j] != tr_s[j] {
            return 0;
        }
        j = j + 1;
    }
    return 1;
}

// The vector named by the nn bytes in tr_s: decoded bytes, length in
// tr_n; exits 3 when missing.
@pre(nn <= 8)
@span(return, TR_VMAX)
fn tr_get(nn: u64) -> u64 {
    let fnn = tr_fn;
    let i = 0;
    let at = 0;
    let len = 0;
    let found = 0;
    let it = 0;
    while it < TR_FILE && found == 0 && i < fnn && i < TR_FILE fuel TR_FILE {
        it = it + 1;
        let e = i;
        while e < fnn && e < TR_FILE && tr_file[e] != 10 fuel TR_FILE {
            e = e + 1;
        }
        let st = TR_FILE;
        if i < TR_FILE {
            st = i + nn + 1;
        }
        if i < TR_FILE && tr_file[i] != 35 && e >= st && st <= TR_FILE && tr_file[st - 1] == 32 && tr_name(i, nn) == 1 {
            at = st;
            len = e - st;
            found = 1;
        } else {
            i = e + 1;
        }
    }
    if found == 0 {
        put('?');
        put(10);
        flush();
        exit(3);
    }
    return tr_hex(at, len);
}

var tr_s: [u8; 16];
@pre(n <= 8)
@span(return, TR_VMAX)
fn tr_v(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, n: u64) -> u64 {
    tr_s[0] = a & 255;
    tr_s[1] = b & 255;
    tr_s[2] = c & 255;
    tr_s[3] = d & 255;
    tr_s[4] = e & 255;
    tr_s[5] = f & 255;
    return tr_get(n);
}

// rx_new over rx_blk, so the connection carries its RX_SIZE span. A
// recipient's remote key is tr_nokey's zeros instead of 0: rx_keys has
// zeroed RX_RPUB already, so the copy leaves the same bytes.
var tr_nokey: [u8; 64];
@span(priv, 32, rpub, 64, return, RX_SIZE)
fn tr_conn(priv: u64, rpub: u64) -> u64 {
    let c = rx_blk();
    rx_keys(c, priv, rpub);
    return c;
}

// rx_body_len for the 2048-byte frame buffers below (sizes up to 1000).
fn tr_bl(sz: u64) -> u64 {
    let b = rx_body_len(sz);
    if b > 2016 {
        rt_fatal(70);
        return 0;
    }
    return b;
}

fn tr_rlpx() -> u64 {
    let ka = tr_v('k', 'e', 'y', 'A', 0, 0, 4);
    let kb = tr_v('k', 'e', 'y', 'B', 0, 0, 4);
    let ea = tr_v('e', 'p', 'h', 'A', 0, 0, 4);
    let eb = tr_v('e', 'p', 'h', 'B', 0, 0, 4);
    let na = tr_v('n', 'o', 'n', 'c', 'e', 'A', 6);
    let nb = tr_v('n', 'o', 'n', 'c', 'e', 'B', 6);
    let auth2 = tr_v('a', 'u', 't', 'h', '2', 0, 5);
    let auth2n = tr_n;
    let auth3 = tr_v('a', 'u', 't', 'h', '3', 0, 5);
    let auth3n = tr_n;
    let ack2 = tr_v('a', 'c', 'k', '2', 0, 0, 4);
    let ack2n = tr_n;
    let ack3 = tr_v('a', 'c', 'k', '3', 0, 0, 4);
    let ack3n = tr_n;
    let xaes = tr_v('a', 'e', 's', 0, 0, 0, 3);
    let xmac = tr_v('m', 'a', 'c', 0, 0, 0, 3);
    let xfoo = tr_v('f', 'o', 'o', 0, 0, 0, 3);
    let pa = rt_alloc(64);
    let pea = rt_alloc(64);
    let peb = rt_alloc(64);
    tr_check(ei_pub(ka, pa) == 1 && ei_pub(ea, pea) == 1 && ei_pub(eb, peb) == 1, 1);
    // B reads Auth2 and Auth3
    let b2 = tr_conn(kb, bufaddr(tr_nokey));
    rx_set_eph(b2, eb, nb);
    tr_check(rx_read_auth(b2, auth2, auth2n) == RxErr.None, 2);
    tr_check(tr_eq(b2 + RX_RPUB, pa, 64) && tr_eq(b2 + RX_RNONCE, na, 32) && tr_eq(b2 + RX_REPUB, pea, 64), 3);
    let b3 = tr_conn(kb, bufaddr(tr_nokey));
    rx_set_eph(b3, eb, nb);
    tr_check(rx_read_auth(b3, auth3, auth3n) == RxErr.None, 4);
    tr_check(tr_eq(b3 + RX_RPUB, pa, 64) && tr_eq(b3 + RX_RNONCE, na, 32) && tr_eq(b3 + RX_REPUB, pea, 64), 5);
    // B's secrets for (Auth2, Ack2), and ingress-mac("foo")
    rx_cp(b2 + RX_ACK, ack2, ack2n);
    store64(b2 + RX_ACKN, ack2n);
    tr_check(rx_derive(b2) == RxErr.None, 6);
    tr_check(tr_eq(b2 + RX_AESS, xaes, 32), 7);
    tr_check(tr_eq(b2 + RX_MACS, xmac, 32), 8);
    let d = rt_alloc(32);
    rx_kxu(rx_ld(b2, RX_IMAC), bufaddr(tr_foo), 3);
    rx_kxd(rx_ld(b2, RX_IMAC), d);
    tr_check(tr_eq(d, xfoo, 32), 9);
    // A reads Ack2 (after sending Auth2) and Ack3
    let a2 = tr_conn(ka, peb);
    rx_set_eph(a2, ea, na);
    store64(a2 + RX_INIT, 1);
    rx_cp(a2 + RX_AUTH, auth2, auth2n);
    store64(a2 + RX_AUTHN, auth2n);
    tr_check(rx_read_ack(a2, ack2, ack2n) == RxErr.None, 10);
    tr_check(tr_eq(a2 + RX_REPUB, peb, 64) && tr_eq(a2 + RX_RNONCE, nb, 32), 11);
    tr_check(tr_eq(a2 + RX_AESS, xaes, 32) && tr_eq(a2 + RX_MACS, xmac, 32), 12);
    rx_kxu(rx_ld(a2, RX_EMAC), bufaddr(tr_foo), 3);
    rx_kxd(rx_ld(a2, RX_EMAC), d);
    tr_check(tr_eq(d, xfoo, 32), 13);
    let a3 = tr_conn(ka, peb);
    rx_set_eph(a3, ea, na);
    store64(a3 + RX_INIT, 1);
    tr_check(rx_read_ack(a3, ack3, ack3n) == RxErr.None && tr_eq(a3 + RX_REPUB, peb, 64) && tr_eq(a3 + RX_RNONCE, nb, 32), 14);
    // wrong key, flipped byte
    let w = tr_conn(ka, bufaddr(tr_nokey));
    tr_check(rx_read_auth(w, auth2, auth2n) == RxErr.Ecies, 15);
    store8(auth2 + 100, load8(auth2 + 100) ^ 1);
    let b4 = tr_conn(kb, bufaddr(tr_nokey));
    tr_check(rx_read_auth(b4, auth2, auth2n) == RxErr.Ecies, 16);
    // round trip between tl peers: A's auth, B's ack, frames both ways
    let rnd = rt_alloc(512);
    let i = 0;
    while i < 512 fuel 512 {
        store8(rnd + i, (i * 37 + 11) & 255);
        i = i + 1;
    }
    store8(rnd, 1);
    let pb = rt_alloc(64);
    ei_pub(kb, pb);
    let ia = tr_conn(ka, pb);
    rx_set_eph(ia, ea, na);
    let an = rx_auth(ia, rnd, 150);
    tr_check(an == 2 + EI_OVER + 169 + 150, 17);
    let rb = tr_conn(kb, bufaddr(tr_nokey));
    rx_set_eph(rb, eb, nb);
    tr_check(rx_read_auth(rb, ia + RX_AUTH, an) == RxErr.None && tr_eq(rb + RX_RPUB, pa, 64) && tr_eq(rb + RX_REPUB, pea, 64), 18);
    let kn = rx_ack(rb, rnd, 120);
    tr_check(kn == 2 + EI_OVER + 102 + 120, 19);
    tr_check(rx_read_ack(ia, rb + RX_ACK, kn) == RxErr.None, 20);
    tr_check(tr_eq(ia + RX_AESS, rb + RX_AESS, 32) && tr_eq(ia + RX_MACS, rb + RX_MACS, 32), 21);
    let msg = rt_alloc(2048);
    let fr = rt_alloc(2048);
    let ok = 1;
    let sz = 0;
    let it = 0;
    while it < 80 && sz <= 1000 fuel 80 {
        it = it + 1;
        i = 0;
        while i < sz fuel 1000 {
            store8(msg + i, (i * 7 + sz) & 255);
            i = i + 1;
        }
        let bl = tr_bl(sz);
        let fln = rx_seal(ia, msg, sz, fr, 32 + bl);
        if fln != 32 + bl || rx_open_hdr(rb, fr) != sz || rx_open_body(rb, fr + 32, sz, bl) != 0 || tr_eq(fr + 32, msg, sz) == 0 {
            ok = 0;
        }
        rx_seal(rb, msg, sz, fr, 32 + bl);
        if rx_open_hdr(ia, fr) != sz || rx_open_body(ia, fr + 32, sz, bl) != 0 || tr_eq(fr + 32, msg, sz) == 0 {
            ok = 0;
        }
        if sz < 40 {
            sz = sz + 1;
        } else {
            sz = sz + 97;
        }
    }
    tr_check(ok, 22);
    // a tampered header MAC, then (fresh pair) a tampered body
    rx_seal(ia, msg, 20, fr, 32 + tr_bl(20));
    store8(fr + 20, load8(fr + 20) ^ 128);
    tr_check(rx_open_hdr(rb, fr) == U64_ALL, 23);
    let ia2 = tr_conn(ka, pb);
    rx_set_eph(ia2, ea, na);
    an = rx_auth(ia2, rnd, 100);
    let rb2 = tr_conn(kb, bufaddr(tr_nokey));
    rx_set_eph(rb2, eb, nb);
    rx_read_auth(rb2, ia2 + RX_AUTH, an);
    kn = rx_ack(rb2, rnd, 100);
    rx_read_ack(ia2, rb2 + RX_ACK, kn);
    rx_seal(ia2, msg, 40, fr, 32 + tr_bl(40));
    store8(fr + 40, load8(fr + 40) ^ 1);
    tr_check(rx_open_hdr(rb2, fr) == 40 && rx_open_body(rb2, fr + 32, 40, tr_bl(40)) == U64_ALL, 24);
    // ECIES: round trip with shared data, then wrong shared data and key
    let ct = rt_alloc(512);
    let pt = rt_alloc(512);
    let en = ei_encrypt(pb, msg, 300, rnd + 200, 5, rnd, ct, 300 + EI_OVER);
    tr_check(en == 300 + EI_OVER && ei_decrypt(kb, ct, en, rnd + 200, 5, pt, 300) == 300 && tr_eq(pt, msg, 300), 25);
    // (ei_encrypt writes at most its 300 + EI_OVER bytes of ct)
    if en <= 512 {
        tr_check(ei_decrypt(kb, ct, en, rnd + 201, 5, pt, 300) == U64_ALL, 26);
        tr_check(ei_decrypt(ka, ct, en, rnd + 200, 5, pt, 300) == U64_ALL, 27);
    } else {
        tr_check(0, 26);
        tr_check(0, 27);
    }
    return 0;
}

// ---- snappy ----

var tr_sv: [u8; 64];
var tr_sb: [u8; 4096];
var tr_ss: [u8; 4096];

// Decode the n bytes set in tr_sv; the result length (or U64_ALL), the
// output in tr_sb.
fn tr_sd(n: u64) -> u64 {
    return sn_decode(bufaddr(tr_sv), n, bufaddr(tr_sb), 4096);
}

fn tr_set(i: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    tr_sv[i] = a;
    tr_sv[i + 1] = b;
    tr_sv[i + 2] = c;
    tr_sv[i + 3] = d;
    return 0;
}

// sn_max(20000), the encoder buffer's size
const TR_SNMAX = 23365;

// sn_max for the TR_SNMAX-byte encoder buffer (sources up to 20000 bytes).
fn tr_snmax(n: u64) -> u64 {
    let m = sn_max(n);
    if m > TR_SNMAX {
        rt_fatal(70);
        return 0;
    }
    return m;
}

fn tr_snappy() -> u64 {
    // empty, a literal, overlapping copies with 1, 2 and 4-byte offsets
    tr_sv[0] = 0;
    tr_check(tr_sd(1) == 0, 101);
    tr_set(0, 3, 8, 'a', 'b');
    tr_sv[4] = 'c';
    tr_check(tr_sd(5) == 3 && tr_sb[0] == 'a' && tr_sb[2] == 'c', 102);
    tr_set(0, 10, 8, 'a', 'b');
    tr_set(4, 'c', 0x0d, 3, 0);
    tr_check(tr_sd(7) == 10 && tr_sb[3] == 'a' && tr_sb[8] == 'c' && tr_sb[9] == 'a', 103);
    tr_set(0, 5, 0, 'a', 0x0e);
    tr_set(4, 1, 0, 0, 0);
    tr_check(tr_sd(6) == 5 && tr_sb[4] == 'a', 104);
    tr_set(0, 5, 0, 'a', 0x0f);
    tr_set(4, 1, 0, 0, 0);
    tr_check(tr_sd(8) == 5 && tr_sb[4] == 'a', 105);
    // a 1-byte-length literal (tag 60): 61 bytes
    tr_set(0, 61, 0xf0, 60, 0);
    let i = 0;
    while i < 61 fuel 61 {
        tr_sv[3 + i] = i;
        i = i + 1;
    }
    tr_check(tr_sd(64) == 61 && tr_sb[60] == 60, 106);
    // refused: offset 0, offset past the start, short total, long total,
    // truncated literal, header over cap, varint too long
    tr_set(0, 5, 0, 'a', 0x0e);
    tr_set(4, 0, 0, 0, 0);
    tr_check(tr_sd(6) == U64_ALL, 107);
    tr_set(4, 2, 0, 0, 0);
    tr_check(tr_sd(6) == U64_ALL, 108);
    tr_set(0, 4, 8, 'a', 'b');
    tr_sv[4] = 'c';
    tr_check(tr_sd(5) == U64_ALL, 109);
    tr_set(0, 2, 8, 'a', 'b');
    tr_check(tr_sd(5) == U64_ALL, 110);
    tr_set(0, 3, 8, 'a', 'b');
    tr_check(tr_sd(4) == U64_ALL, 111);
    tr_set(0, 0x81, 0x40, 0, 0);
    tr_check(tr_sd(3) == U64_ALL, 112);
    tr_set(0, 0xff, 0xff, 0xff, 0xff);
    tr_set(4, 0xff, 0x01, 0, 0);
    tr_check(tr_sd(6) == U64_ALL, 113);
    // encoder: empty; round trips (zeros, text, a pseudo-random stream,
    // runs), each also through sn_len; 20000 zeros take under 1000 bytes
    // (64-byte copies of 3 bytes, as snappy itself)
    let src = rt_alloc(20000);
    let enc = rt_alloc(TR_SNMAX);
    let dec = rt_alloc(20000);
    tr_check(sn_encode(src, 0, enc, tr_snmax(0)) == 1 && load8(enc) == 0, 114);
    let ok = 1;
    let kind = 0;
    while kind < 4 fuel 4 {
        let x = 12345;
        i = 0;
        while i < 20000 fuel 20000 {
            let v = 0;
            if kind == 1 {
                v = 97 + (i % 26) + ((i / 260) % 3);
            }
            if kind == 2 {
                x = ((x & 2147483647) * 1103515245 + 12345) & 2147483647;
                v = (x >> 16) & 255;
            }
            if kind == 3 {
                v = (i / 100) & 7;
            }
            store8(src + i, v);
            i = i + 1;
        }
        let n = 1;
        let it = 0;
        while it < 64 && n <= 20000 fuel 64 {
            it = it + 1;
            let mx = tr_snmax(n);
            let m = sn_encode(src, n, enc, mx);
            if m > mx || sn_len(enc, m) != n || sn_decode(enc, m, dec, 20000) != n || tr_eq(dec, src, n) == 0 {
                ok = 0;
            }
            if kind == 0 && n == 20000 && m > 1000 {
                ok = 0;
            }
            n = n * 3 + 1;
            if n > 20000 && n < 60000 {
                n = 20000;
            }
        }
        kind = kind + 1;
    }
    tr_check(ok, 115);
    return 0;
}

// ---- fork id (EIP-2124's test cases) ----

var tr_mainnet: [u8; 32];
var tr_goerli: [u8; 32];

fn tr_fid(g: u64, head: u64, hash: u64, next: u64, id: u64) -> u64 {
    let h = fi_compute(g, 0, head, 0);
    tr_check(h == hash && fi_next == next, id);
    return 0;
}

fn tr_forkid() -> u64 {
    let m = bufaddr(tr_mainnet);
    tr_hex_to(m, 'd', 4);
    fi_reset();
    fi_add_block(1150000);
    fi_add_block(1920000);
    fi_add_block(2463000);
    fi_add_block(2675000);
    fi_add_block(4370000);
    fi_add_block(7280000);
    fi_add_block(7280000);
    tr_fid(m, 0, 0xfc64ec04, 1150000, 201);
    tr_fid(m, 1149999, 0xfc64ec04, 1150000, 202);
    tr_fid(m, 1150000, 0x97c2c34c, 1920000, 203);
    tr_fid(m, 1919999, 0x97c2c34c, 1920000, 204);
    tr_fid(m, 1920000, 0x91d1f948, 2463000, 205);
    tr_fid(m, 2462999, 0x91d1f948, 2463000, 206);
    tr_fid(m, 2463000, 0x7a64da13, 2675000, 207);
    tr_fid(m, 2674999, 0x7a64da13, 2675000, 208);
    tr_fid(m, 2675000, 0x3edd5b10, 4370000, 209);
    tr_fid(m, 4369999, 0x3edd5b10, 4370000, 210);
    tr_fid(m, 4370000, 0xa00bc324, 7280000, 211);
    tr_fid(m, 7279999, 0xa00bc324, 7280000, 212);
    tr_fid(m, 7280000, 0x668db0af, 0, 213);
    tr_fid(m, 7987396, 0x668db0af, 0, 214);
    // validation
    let mx = 18446744073709551615;
    tr_check(fi_validate(m, 0, 7987396, 0, 0x668db0af, 0) == ForkIdCheck.Ok, 221);
    tr_check(fi_validate(m, 0, 7987396, 0, 0x668db0af, mx) == ForkIdCheck.Ok, 222);
    tr_check(fi_validate(m, 0, 7279999, 0, 0xa00bc324, 0) == ForkIdCheck.Ok, 223);
    tr_check(fi_validate(m, 0, 7279999, 0, 0xa00bc324, 7280000) == ForkIdCheck.Ok, 224);
    tr_check(fi_validate(m, 0, 7279999, 0, 0xa00bc324, mx) == ForkIdCheck.Ok, 225);
    tr_check(fi_validate(m, 0, 7987396, 0, 0xa00bc324, 7280000) == ForkIdCheck.Ok, 226);
    tr_check(fi_validate(m, 0, 7987396, 0, 0x3edd5b10, 4370000) == ForkIdCheck.Ok, 227);
    tr_check(fi_validate(m, 0, 7279999, 0, 0x668db0af, 0) == ForkIdCheck.Ok, 228);
    tr_check(fi_validate(m, 0, 4369999, 0, 0xa00bc324, 0) == ForkIdCheck.Ok, 229);
    tr_check(fi_validate(m, 0, 7987396, 0, 0xa00bc324, 0) == ForkIdCheck.Stale, 230);
    tr_check(fi_validate(m, 0, 7987396, 0, 0x5cddc0e1, 0) == ForkIdCheck.Incompat, 231);
    tr_check(fi_validate(m, 0, 7279999, 0, 0x5cddc0e1, 0) == ForkIdCheck.Incompat, 232);
    tr_check(fi_validate(m, 0, 7987396, 0, 0xafec6b27, 0) == ForkIdCheck.Incompat, 233);
    tr_check(fi_validate(m, 0, 88888888, 0, 0x668db0af, 88888888) == ForkIdCheck.Incompat, 234);
    tr_check(fi_validate(m, 0, 7279999, 0, 0xa00bc324, 7279999) == ForkIdCheck.Incompat, 235);
    // Goerli: Petersburg at 0 (skipped), Istanbul at 1561651
    let g = bufaddr(tr_goerli);
    tr_hex_to(g, 'g', 6);
    fi_reset();
    fi_add_block(0);
    fi_add_block(1561651);
    tr_fid(g, 0, 0xa3f5ab08, 1561651, 241);
    tr_fid(g, 1561650, 0xa3f5ab08, 1561651, 242);
    tr_fid(g, 1561651, 0xc25efa5c, 0, 243);
    tr_fid(g, 2000000, 0xc25efa5c, 0, 244);
    // timestamp forks: at genesis time skipped, later ones after blocks
    fi_reset();
    fi_add_time(0);
    fi_add_time(100);
    let h0 = fi_compute(g, 0, 5, 50);
    tr_check(h0 == fi_crc(g, 32, 0) && fi_next == 100, 245);
    let h1 = fi_compute(g, 0, 5, 100);
    tr_check(h1 == fi_upd(h0, 100) && fi_next == 0, 246);
    // RLP of fork ids
    let b = rt_alloc(64);
    tr_check(dp_forkid(b, 0, 0) == 7 && load8(b) == 0xc6 && load8(b + 1) == 0x84 && load8(b + 6) == 0x80, 247);
    tr_check(dp_forkid(b, 0xdeadbeef, 0xbaddcafe) == 11 && load8(b) == 0xca && load8(b + 2) == 0xde && load8(b + 6) == 0x84 && load8(b + 10) == 0xfe, 248);
    tr_check(dp_forkid(b, 0xffffffff, mx) == 15 && load8(b) == 0xce && load8(b + 6) == 0x88 && load8(b + 14) == 0xff, 249);
    return 0;
}

// The vector named by its first letter c and length n into dst (32 bytes).
fn tr_hex_to(dst: u64, c: u64, n: u64) -> u64 {
    if c == 'd' {
        let am = tr_v('m', 'a', 'i', 'n', 0, 0, 4);
        rx_cp(dst, am, 32);
    } else {
        let ag = tr_v('g', 'o', 'e', 'r', 'l', 'i', 6);
        rx_cp(dst, ag, 32);
    }
    return 0;
}

// ---- p2p and eth messages ----

fn tr_msgs() -> u64 {
    let hv = tr_v('h', 'e', 'l', 'l', 'o', 0, 5);
    let hn = tr_n;
    tr_check(dp_read_hello(hv, hn) == DpErr.None && dp_pver == 55 && dp_cidn == 17 && dp_has68 == 0 && load8(mem_sl(hv, TR_VMAX, wsub(dp_rkey, hv), 64)) == 0xfd, 301);
    let b = rt_alloc(512);
    let pk = rt_alloc(64);
    let i = 0;
    while i < 64 fuel 64 {
        store8(pk + i, i + 1);
        i = i + 1;
    }
    let n = dp_hello(b, pk);
    tr_check(dp_read_hello(b, n) == DpErr.None && dp_pver == 5 && dp_cidn == 14 && dp_has68 == 1 && tr_eq(mem_sl(b, 512, wsub(dp_rkey, b), 64), pk, 64), 302);
    let gh = tr_v('m', 'a', 'i', 'n', 0, 0, 4);
    n = dp_status(b, 1337, pk, gh, 0xfc64ec04, 1150000);
    tr_check(dp_read_status(b, n) == DpErr.None && dp_sver == 68 && dp_snet == 1337 && tr_eq(mem_sl(b, 512, wsub(dp_shead, b), 32), pk, 32) && tr_eq(mem_sl(b, 512, wsub(dp_sgen, b), 32), gh, 32) && dp_fhash == 0xfc64ec04 && dp_fnext == 1150000, 303);
    tr_check(n >= 1 && dp_read_status(b, n - 1) != DpErr.None, 304);
    // Disconnect reasons: [0x04], bare 0x08, []
    store8(b, 0xc1);
    store8(b + 1, 4);
    tr_check(dp_reason(b, 2) == 4, 305);
    store8(b, 8);
    tr_check(dp_reason(b, 1) == 8, 306);
    store8(b, 0xc0);
    tr_check(dp_reason(b, 1) == 0, 307);
    return 0;
}

// ---- the constant-time ladder (crypto/secp256k1_ecdh.tl) against the
// variable-time u1 G + u2 R path ecies.tl used before ----

var tr_lk: [u8; 64];
var tr_lq: [u8; 64];
var tr_la: [u8; 64];
var tr_lb: [u8; 64];
var tr_ln: [u8; 32];

// k times G (onq 0) or the point in tr_lq (onq 1) into out.
@span(k, 32, out, 64)
fn tr_ref_mul(k: u64, onq: u64, out: u64) -> u64 {
    sk_init();
    ct_ecdh_load_be(EC_Z, k);
    if ct_sk_iszero(EC_Z) == 1 || ct_sk_lt(EC_Z, SK_N) == 0 {
        return 0;
    }
    if onq == 0 {
        ct_sk_copy(EC_R, SK_GX);
        ct_sk_copy(EC_S, SK_GY);
    } else {
        ct_ecdh_load_be(EC_R, bufaddr(tr_lq));
        ct_ecdh_load_be(EC_S, bufaddr(tr_lq) + 32);
    }
    ct_k6_from32(K6_RP, EC_R);
    ct_k6_from32(K6_RP + 1, EC_S);
    ct_k6_copy(K6_RP + 2, K6_ONE);
    if k6_shamir(SK_ZERO, EC_Z) == 1 {
        return 0;
    }
    let zi = K6_V + 4;
    let zi2 = K6_V + 5;
    let t = K6_V + 6;
    k6_vinv(zi, K6_ACC + 2);
    k6_vsqn(zi2, zi, 1);
    k6_vmul(t, K6_ACC, zi2);
    ct_k6_to32(EC_QX, t);
    k6_vmul(zi2, zi2, zi);
    k6_vmul(t, K6_ACC + 1, zi2);
    ct_k6_to32(EC_QY, t);
    ct_ecdh_store_be(EC_QX, out);
    ct_ecdh_store_be(EC_QY, out + 32);
    return 1;
}

// n - d as 32 big-endian bytes into tr_lk (d < 256).
fn tr_nminus(d: u64) -> u64 {
    sk_init();
    ct_ecdh_store_be(SK_N, bufaddr(tr_ln));
    let i = 0;
    while i < 32 fuel 32 {
        tr_lk[i] = tr_ln[i];
        i = i + 1;
    }
    let lo = tr_lk[31];
    if lo >= d {
        tr_lk[31] = lo - d;
    }
    return 0;
}

fn tr_set_k(v: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        tr_lk[i] = 0;
        i = i + 1;
    }
    tr_lk[31] = v & 255;
    tr_lk[30] = (v >> 8) & 255;
    return 0;
}

// The ladder against the reference on G (onq 0) or tr_lq (onq 1).
fn tr_same_mul(onq: u64, id: u64) -> u64 {
    let k = bufaddr(tr_lk);
    let a = bufaddr(tr_la);
    let b = bufaddr(tr_lb);
    let p = 0;
    if onq != 0 {
        p = bufaddr(tr_lq);
    }
    let ra = ecdh_mul(k, p, a);
    let rb = tr_ref_mul(k, onq, b);
    tr_check(ra == rb && (ra == 0 || tr_eq(a, b, 64)), id);
    return ra;
}

fn tr_ladder() -> u64 {
    let k = bufaddr(tr_lk);
    let q = bufaddr(tr_lq);
    // small scalars, n - 1 and n - 2, on G
    let v = 1;
    while v < 9 fuel 8 {
        tr_set_k(v);
        tr_same_mul(0, 400 + v);
        v = v + 1;
    }
    tr_nminus(1);
    tr_same_mul(0, 410);
    tr_nminus(2);
    tr_same_mul(0, 411);
    // (n - 1) G = -G
    tr_nminus(1);
    ecdh_mul(k, 0, bufaddr(tr_la));
    tr_set_k(1);
    ecdh_mul(k, 0, bufaddr(tr_lb));
    tr_check(tr_eq(bufaddr(tr_la), bufaddr(tr_lb), 32) && tr_eq(bufaddr(tr_la) + 32, bufaddr(tr_lb) + 32, 32) == 0, 412);
    // out of range: 0, n, n + 1 (as 2^256 - small), all ones
    tr_set_k(0);
    tr_check(ecdh_mul(k, 0, bufaddr(tr_la)) == 0, 413);
    tr_nminus(0);
    tr_check(ecdh_mul(k, 0, bufaddr(tr_la)) == 0, 414);
    let i = 0;
    while i < 32 fuel 32 {
        tr_lk[i] = 255;
        i = i + 1;
    }
    tr_check(ecdh_mul(k, 0, bufaddr(tr_la)) == 0, 415);
    // pseudo-random scalars (keccak chain) on G and on a second point
    tr_set_k(77);
    ecdh_mul(k, 0, q);
    let ok = 0;
    let j = 0;
    while j < 48 fuel 48 {
        tr_lk[0] = j;
        keccak256(k, 32, k);
        let r0 = tr_same_mul(0, 420);
        if ok < TR_MAX && r0 < TR_MAX {
            ok = ok + r0;
        }
        let r1 = tr_same_mul(1, 421);
        if ok < TR_MAX && r1 < TR_MAX {
            ok = ok + r1;
        }
        j = j + 1;
    }
    tr_check(ok == 96, 422);
    // 2^255 and 2^255 + 1 (one top bit set, the rest of the ladder zeros)
    tr_set_k(0);
    tr_lk[0] = 128;
    tr_same_mul(1, 423);
    tr_lk[31] = 1;
    tr_same_mul(1, 424);
    // a point off the curve and one with x >= p are refused
    i = 0;
    while i < 64 fuel 64 {
        tr_la[i] = tr_lq[i];
        i = i + 1;
    }
    tr_la[63] = tr_la[63] ^ 1;
    tr_set_k(5);
    tr_check(ecdh_mul(k, bufaddr(tr_la), bufaddr(tr_lb)) == 0, 425);
    i = 0;
    while i < 32 fuel 32 {
        tr_la[i] = 255;
        i = i + 1;
    }
    tr_check(ecdh_mul(k, bufaddr(tr_la), bufaddr(tr_lb)) == 0, 426);
    // ECDH agrees both ways: a (b G) = b (a G)
    let x1 = rt_alloc(64);
    let x2 = rt_alloc(64);
    let pa = rt_alloc(64);
    let pb = rt_alloc(64);
    let sa = rt_alloc(32);
    let sb = rt_alloc(32);
    tr_set_k(1234);
    keccak256(k, 32, sa);
    tr_set_k(4321);
    keccak256(k, 32, sb);
    ecdh_mul(sa, 0, pa);
    ecdh_mul(sb, 0, pb);
    tr_check(ei_ecdh(sa, pb, x1) == 1 && ei_ecdh(sb, pa, x2) == 1 && tr_eq(x1, x2, 32), 427);
    // k6 slots 37..39 (secp256k1_jit.tl's p, n and argument words) are
    // left alone: a cleared p sent the JIT's inversion in ecrecover into an
    // endless loop
    i = 0;
    while i < 12 fuel 12 {
        k6v[37 * 4 + i] = 0x5a5a0000 + i;
        i = i + 1;
    }
    ecdh_mul(sa, pb, x1);
    let kept = 1;
    i = 0;
    while i < 12 fuel 12 {
        if k6v[37 * 4 + i] != 0x5a5a0000 + i {
            kept = 0;
        }
        k6v[37 * 4 + i] = 0;
        i = i + 1;
    }
    tr_check(kept, 428);
    return 0;
}

// Ladder and reference multiplications per second (stderr-free: printed
// only by "net_rlpx bench").
fn tr_bench() -> u64 {
    let k = bufaddr(tr_lk);
    tr_set_k(99);
    keccak256(k, 32, k);
    let t0 = sk_now_ms();
    let i = 0;
    while i < 2000 fuel 2000 {
        ecdh_mul(k, 0, bufaddr(tr_la));
        i = i + 1;
    }
    let t1 = sk_now_ms();
    i = 0;
    while i < 2000 fuel 2000 {
        tr_ref_mul(k, 0, bufaddr(tr_lb));
        i = i + 1;
    }
    let t2 = sk_now_ms();
    put_num(tr_dt(t0, t1));
    put(' ');
    put_num(tr_dt(t1, t2));
    put(10);
    return 0;
}

fn tr_dt(a: u64, b: u64) -> u64 {
    if b < a {
        return 0;
    }
    return b - a;
}

fn main() -> u64 {
    tr_fn = sys_read_file(bufaddr(tr_path), bufaddr(tr_file), TR_FILE);
    if tr_fn == U64_ALL {
        exit(3);
    }
    if argc() > 1 {
        tr_bench();
        flush();
        return 0;
    }
    tr_rlpx();
    tr_ladder();
    tr_snappy();
    tr_forkid();
    tr_msgs();
    put_num(tr_pass);
    put(' ');
    put('o');
    put('k');
    put(10);
    flush();
    if tr_fail != 0 {
        exit(1);
    }
    return 0;
}
