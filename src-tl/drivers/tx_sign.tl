// Signs Ethereum and Tempo transactions for tests (tests/node/tlnet/rpc.sh),
// so they need no cast. Built from rt.tl node/hex.tl crypto/keccak.tl
// crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl
// crypto/secp256k1_sign.tl drivers/tx_sign.tl. Each stdin line is one
// transaction; numbers are decimal (u64), key the sender's secret (64 hex),
// to an address (40 hex, or "0x" for a contract creation), data hex ("0x" for none), every hex field with or
// without 0x:
//
//   L <key> <chain> <nonce> <gas price> <gas> <to> <value> <data>
//       legacy, EIP-155 (v = 35 + 2 chain + parity)
//   A <key> <chain> <nonce> <gas price> <gas> <to> <value> <data>
//       EIP-2930 (0x1), empty access list
//   E <key> <chain> <nonce> <priority fee> <max fee> <gas> <to> <value> <data>
//       EIP-1559 (0x2), empty access list
//   T <key> <chain> <nonce key> <nonce> <priority fee> <max fee> <gas>
//     <fee token> <valid before> <to> <value> <data>
//       Tempo (0x76), one call: nonce key "max" is the expiring nonce key
//       2^256-1, 0 the protocol nonce; fee token "-" for none; valid before
//       0 for none; no access list, fee payer or authorizations; the
//       signature 65 bytes r || s || 27 + parity
//   K <access key> <user> <version> <chain> ... (T's fields after the key)
//       Tempo as T, signed by an access key on behalf of user (40 hex):
//       version 4 a V2 keychain signature (0x04 || user || r || s || v over
//       keccak256(0x04 || signature hash || user)), 3 a V1 one (0x03 ||
//       user || r || s || v over the signature hash)
//   Z <key> <chain> ... <data> (T's fields) <access key id> <expiry>
//     <limit token> <limit> [<limit token> <limit> ...]
//       Tempo as T carrying a key authorization the sender signs itself
//       ([[chain, 0 (secp256k1), access key id (40 hex), expiry, limits],
//       r || s || v over keccak256 of the inner list]): spending limits of
//       <limit> units on each <limit token> (up to 4), or "-" for no limits
//       list
//   Q <key> <chain> <nonce key> <nonce> <priority fee> <max fee> <gas>
//     <fee token> <valid before> <token> <permit key> <owner> <spender>
//     <value> <permit nonce> <deadline> <token name>
//       Tempo calling EIP-2612 permit(owner, spender, value, deadline, v,
//       r, s) on token, signed by permit key over the token's EIP-712
//       domain (name, version "1", chain, token) and the permit nonce
//
// and prints "0x<signed EIP-2718 bytes>" per line (signatures are RFC 6979,
// so the bytes are cast mktx's for the same fields). Exit 2 on a bad line.

const TS_CAP = 65536;
const TS_DATA = 8388608;      // data bytes at most: half of MAX_SRC hex digits
@range(MAX_SRC) var ts_pos: u64;
var eb: [u8; TS_CAP];
@capacity(TS_CAP, trusted) var ep: u64;   // trusted: lists rewind it to a saved mark (eend), like node/rlp.tl wp
var ts_hash: [u8; 32];
var ts_sig: [u8; 72];

// A line's hex fields: the key, the keychain user, the fee token, to (or
// the permit's token), the data (or the permit's calldata), the access key
// id, the limit tokens, and the permit's key, owner and spender.
var ts_key: [u8; 32];
var ts_user: [u8; 20];
var ts_ftok: [u8; 20];
var ts_to: [u8; 20];
var ts_data: [u8; TS_DATA];
var ts_akid: [u8; 20];
var ts_lt: [u8; 80];      // Z's limit tokens (4 of 20 bytes)
var ts_lv: [u64; 4];      // and amounts
var ts_pkey: [u8; 32];
var ts_owner: [u8; 20];
var ts_spender: [u8; 20];

fn ts_die(c: u64) -> ! {
    flush();
    exit(c);
    return 0;
}

// a + b, halting (as an overflow trap would) when it does not fit.
fn ts_add(a: u64, b: u64) -> u64 {
    let s = wadd(a, b);
    if s < a {
        rt_fatal(1);
    }
    return s;
}

fn ts_skip() -> u64 {
    let p = ts_pos;
    while p < len fuel MAX_SRC {
        let c = src[p];
        if c != ' ' && c != '\t' {
            break;
        }
        p = p + 1;
    }
    ts_pos = p;
    return 0;
}

fn ts_num() -> u64 {
    ts_skip();
    let p = ts_pos;
    let v = 0;
    let n = 0;
    while n < 20 && p < len fuel 20 {
        let c = src[p];
        if c < '0' || c > '9' {
            break;
        }
        let d = c - '0';
        if v >= 1844674407370955161 {
            if v > 1844674407370955161 || d > 5 {
                rt_fatal(1);
            }
            v = 18446744073709551610 + d;
        } else {
            v = v * 10 + d;
        }
        p = p + 1;
        n = n + 1;
    }
    ts_pos = p;
    if n == 0 {
        ts_die(2);
    }
    return v;
}

// 1 (and skips it) when the next field is the word w (n bytes).
@span(w, n) @pre(n <= 8) fn ts_word(w: u64, n: u64) -> u64 {
    ts_skip();
    let p = ts_pos;
    let e = p + n;
    if e > len {
        return 0;
    }
    let i = 0;
    while i < n fuel 8 {
        let q = p + i;
        if q >= len {
            return 0;
        }
        if src[q] != load8(w + i) {
            return 0;
        }
        i = i + 1;
    }
    ts_pos = e;
    return 1;
}

// A hex field (an optional 0x first) into dst; returns its byte count.
// Exit 2 on an odd digit count, a bad digit or more than cap bytes.
@span(dst, cap) fn ts_hex(dst: u64, cap: u64) -> u64 {
    ts_skip();
    let p = ts_pos;
    if p < len && src[p] == '0' {
        let p1 = p + 1;
        if p1 < len && src[p1] == 'x' {
            p = p1 + 1;
        }
    }
    let j = 0;
    let odd = 0;
    let h = 0;
    while p < len fuel MAX_SRC {
        let c = src[p];
        if c == ' ' || c == '\t' || c == '\n' || c == 13 {
            break;
        }
        let v = hex_val(c);
        if v > 15 {
            ts_die(2);
        }
        if odd == 0 {
            h = v;
            odd = 1;
        } else {
            if j >= cap {
                ts_die(2);
            }
            store8(dst + j, h * 16 + v);
            j = j + 1;
            odd = 0;
        }
        p = p + 1;
    }
    ts_pos = p;
    if odd != 0 {
        ts_die(2);
    }
    return j;
}

// A hex field of exactly n bytes into dst.
@span(dst, n) fn ts_hexn(dst: u64, n: u64) -> u64 {
    if ts_hex(dst, n) != n {
        ts_die(2);
    }
    return 0;
}

// The to field of L, A, E and T into ts_to: an address (40 hex) or "0x"
// (none: a contract creation); returns its byte count (20 or 0).
fn ts_tofield() -> u64 {
    let n = ts_hex(bufaddr(ts_to), 20);
    if n > 20 || (n != 20 && n != 0) {
        ts_die(2);
    }
    return n;
}

// The data field into ts_data; returns its byte count.
fn ts_datafield() -> u64 {
    let n = ts_hex(bufaddr(ts_data), TS_DATA);
    if n > TS_DATA {
        ts_die(2);
    }
    return n;
}

fn ts_eol() -> u64 {
    let p = ts_pos;
    while p < len fuel MAX_SRC {
        if src[p] == '\n' {
            break;
        }
        p = p + 1;
    }
    if p < len {
        p = p + 1;
    }
    ts_pos = p;
    return 0;
}

// ---- RLP into eb ----

fn e8(b: u64) -> u64 {
    let i = ep;
    if i >= TS_CAP {
        ts_die(4);
    }
    eb[i] = b & 255;
    ep = i + 1;
    return 0;
}

// e8 dies once eb is full, so no more than TS_CAP bytes are ever copied.
@span(a, n) fn ecopy(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < TS_CAP fuel TS_CAP {
        e8(load8(a + i));
        i = i + 1;
    }
    return 0;
}

fn ts_belen(v: u64) -> u64 {
    let n = 0;
    while v > 0 && n < 8 fuel 8 {
        n = n + 1;
        v = v >> 8;
    }
    return n;
}

@pre(base <= 192) fn ehdr(base: u64, l: u64) -> u64 {
    if l <= 55 {
        return e8(base + l);
    }
    let n = ts_belen(l);
    e8(base + 55 + n);
    let c = 0;
    while n > 0 && c < 8 fuel 8 {
        c = c + 1;
        n = n - 1;
        e8((l >> (n * 8)) & 255);
    }
    return 0;
}

fn eu64(v: u64) -> u64 {
    if v == 0 {
        return e8(0x80);
    }
    if v < 0x80 {
        return e8(v);
    }
    let n = ts_belen(v);
    e8(0x80 + n);
    let c = 0;
    while n > 0 && c < 8 fuel 8 {
        c = c + 1;
        n = n - 1;
        e8((v >> (n * 8)) & 255);
    }
    return 0;
}

@span(a, n) fn estr(a: u64, n: u64) -> u64 {
    if n == 1 && load8(a) < 0x80 {
        return e8(load8(a));
    }
    ehdr(0x80, n);
    return ecopy(a, n);
}

@span(a, 32) fn eint32(a: u64) -> u64 {
    let i = 0;
    while i < 32 && load8(a + i) == 0 fuel 32 {
        i = i + 1;
    }
    if i == 31 && load8(a + 31) < 0x80 {
        return e8(load8(a + 31));
    }
    ehdr(0x80, 32 - i);
    while i < 32 fuel 32 {
        e8(load8(a + i));
        i = i + 1;
    }
    return 0;
}

// Lists: begin reserves 3 header bytes (payloads under 65536); end writes
// the header and moves the payload down.
fn ebegin() -> u64 {
    let s = ep;
    e8(0); e8(0); e8(0);
    return s;
}

fn eend(s: u64) -> u64 {
    let e = ep;
    if s > e {
        ts_die(4);
    }
    let d = e - s;
    if d < 3 {
        ts_die(4);
    }
    let pay = d - 3;
    ep = s;
    ehdr(0xc0, pay);
    let e2 = ep;
    if e2 < s {
        ts_die(4);
    }
    let h = e2 - s;
    let i = 0;
    while i < pay fuel TS_CAP {
        let to = s + h + i;
        let from = s + 3 + i;
        if to >= TS_CAP || from >= TS_CAP {
            ts_die(4);
        }
        eb[to] = eb[from];
        i = i + 1;
    }
    let ne = s + h + pay;
    if ne > TS_CAP {
        ts_die(4);
    }
    ep = ne;
    return 0;
}

// eend's inverse for the outermost list at s, so fields can be appended.
fn ereopen(s: u64) -> u64 {
    if s >= TS_CAP {
        ts_die(4);
    }
    let b = eb[s];
    let h = 1;
    if b > 0xf7 {
        h = 1 + b - 0xf7;
    }
    let e = ep;
    if s > e {
        ts_die(4);
    }
    let d = e - s;
    if d < h {
        ts_die(4);
    }
    let pay = d - h;
    let i = pay;
    let c = 0;
    while i > 0 && c < TS_CAP fuel TS_CAP {
        c = c + 1;
        i = i - 1;
        let to = s + 3 + i;
        let from = s + h + i;
        if to >= TS_CAP || from >= TS_CAP {
            ts_die(4);
        }
        eb[to] = eb[from];
    }
    let ne = s + 3 + pay;
    if ne > TS_CAP {
        ts_die(4);
    }
    ep = ne;
    return 0;
}

// Signs keccak256(eb[0..ep]) with key32; returns the y parity.
@span(key32, 32) fn ts_sign(key32: u64) -> u64 {
    keccak256(bufaddr(eb), ep, bufaddr(ts_hash));
    if sign_hash(bufaddr(ts_hash), key32, bufaddr(ts_sig)) != 0 {
        ts_die(5);
    }
    return ts_sig[64] & 1;
}

fn ts_out() -> u64 {
    put('0'); put('x');
    put_hex(bufaddr(eb), ep);
    put('\n');
    return 0;
}

// L and A: legacy (ty 0) or 0x1 (ty 1).
fn ts_legacy(ty: u64) -> u64 {
    let key = bufaddr(ts_key);
    ts_hexn(key, 32);
    let chain = ts_num(); let nonce = ts_num(); let gp = ts_num(); let gas = ts_num();
    let to = bufaddr(ts_to);
    let ton = ts_tofield();
    let value = ts_num();
    let data = bufaddr(ts_data);
    let dn = ts_datafield();
    ep = 0;
    if ty == 1 {
        e8(1);
    }
    let s = ebegin();
    if ty == 1 {
        eu64(chain);
    }
    eu64(nonce); eu64(gp); eu64(gas); estr(to, ton); eu64(value); estr(data, dn);
    if ty == 1 {
        e8(0xc0);
    } else {
        eu64(chain); eu64(0); eu64(0);
    }
    eend(s);
    let par = ts_sign(key);
    if ty == 1 {
        ereopen(s);
        eu64(par);
    } else {
        // without EIP-155's (chain, 0, 0), signed with v
        ep = 0;
        s = ebegin();
        eu64(nonce); eu64(gp); eu64(gas); estr(to, ton); eu64(value); estr(data, dn);
        eu64(ts_add(ts_add(35, ts_add(chain, chain)), par));
    }
    eint32(bufaddr(ts_sig)); eint32(bufaddr(ts_sig) + 32);
    eend(s);
    return ts_out();
}

fn ts_1559() -> u64 {
    let key = bufaddr(ts_key);
    ts_hexn(key, 32);
    let chain = ts_num(); let nonce = ts_num(); let prio = ts_num(); let mf = ts_num(); let gas = ts_num();
    let to = bufaddr(ts_to);
    let ton = ts_tofield();
    let value = ts_num();
    let data = bufaddr(ts_data);
    let dn = ts_datafield();
    ep = 0;
    e8(2);
    let s = ebegin();
    eu64(chain); eu64(nonce); eu64(prio); eu64(mf); eu64(gas);
    estr(to, ton); eu64(value); estr(data, dn); e8(0xc0);
    eend(s);
    let par = ts_sign(key);
    ereopen(s);
    eu64(par); eint32(bufaddr(ts_sig)); eint32(bufaddr(ts_sig) + 32);
    eend(s);
    return ts_out();
}

var ts_w_max: [u8; 8] = "max";
var ts_w_none: [u8; 8] = "-";

var ts_kb: [u8; 96];     // 86: a keychain signature; also the V2 hash input (53)
var ts_pb: [u8; 256];    // permit hashing scratch
var ts_dom: [u8; 72];

@span(d, n, a, n) @pre(n <= 256) fn ts_cp(d: u64, a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 256 {
        store8(d + i, load8(a + i));
        i = i + 1;
    }
    return 0;
}
@span(d, n) @pre(n <= 256) fn ts_z(d: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 256 {
        store8(d + i, 0);
        i = i + 1;
    }
    return 0;
}
// v as a 32-byte big-endian word at d.
@span(d, 32) fn ts_w64(d: u64, v: u64) -> u64 {
    ts_z(d, 24);
    let i = 0;
    while i < 8 fuel 8 {
        store8(d + 24 + i, (v >> ((7 - i) * 8)) & 255);
        i = i + 1;
    }
    return 0;
}
@span(d, 8) fn ts_be64(d: u64, v: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        store8(d + i, (v >> ((7 - i) * 8)) & 255);
        i = i + 1;
    }
    return 0;
}
// Signs the 32-byte hash h with key32; returns the y parity.
@span(h, 32, key32, 32) fn ts_signh(h: u64, key32: u64) -> u64 {
    if sign_hash(h, key32, bufaddr(ts_sig)) != 0 {
        ts_die(5);
    }
    return ts_sig[64] & 1;
}
// Q's permit fields after <valid before>: the token into ts_to, the
// calldata into ts_data (228 bytes).
fn ts_permit(chain: u64) -> u64 {
    let tok = bufaddr(ts_to);
    ts_hexn(tok, 20);
    let pkey = bufaddr(ts_pkey);
    ts_hexn(pkey, 32);
    let owner = bufaddr(ts_owner);
    ts_hexn(owner, 20);
    let spender = bufaddr(ts_spender);
    ts_hexn(spender, 20);
    let value = ts_num(); let pn = ts_num(); let dl = ts_num();
    ts_skip();
    let ns = ts_pos;
    let p = ns;
    while p < len fuel MAX_SRC {
        let c = src[p];
        if c == ' ' || c == '\t' || c == '\n' || c == 13 {
            break;
        }
        p = p + 1;
    }
    ts_pos = p;
    if p < ns {
        ts_die(2);
    }
    let b = bufaddr(ts_pb);
    ts_z(b, 192);
    ts_be64(b, 0x8b73c3c69bb8fe3d); ts_be64(b + 8, 0x512ecc4cf759cc79);
    ts_be64(b + 16, 0x239f7b179b0ffaca); ts_be64(b + 24, 0xa9a75d522b39400f);
    keccak256(bufaddr(src) + ns, p - ns, b + 32);
    ts_be64(b + 64, 0xc89efdaa54c0f20c); ts_be64(b + 72, 0x7adf612882df0950);
    ts_be64(b + 80, 0xf5a951637e0307cd); ts_be64(b + 88, 0xcb4c672f298b8bc6);
    ts_w64(b + 96, chain);
    ts_cp(b + 140, tok, 20);
    let dom = bufaddr(ts_dom);
    keccak256(b, 160, dom + 2);
    ts_z(b, 192);
    ts_be64(b, 0x6e71edae12b1b97f); ts_be64(b + 8, 0x4d1f60370fef1010);
    ts_be64(b + 16, 0x5fa2faae0126114a); ts_be64(b + 24, 0x169c64845d6126c9);
    ts_cp(b + 44, owner, 20);
    ts_cp(b + 76, spender, 20);
    ts_w64(b + 96, value); ts_w64(b + 128, pn); ts_w64(b + 160, dl);
    keccak256(b, 192, dom + 34);
    ts_dom[0] = 0x19; ts_dom[1] = 1;
    keccak256(dom, 66, bufaddr(ts_hash));
    let par = ts_signh(bufaddr(ts_hash), pkey);
    let d = bufaddr(ts_data);
    ts_z(d, 228);
    ts_data[0] = 0xd5; ts_data[1] = 0x05; ts_data[2] = 0xac; ts_data[3] = 0xcf;
    ts_cp(d + 16, owner, 20);
    ts_cp(d + 48, spender, 20);
    ts_w64(d + 68, value); ts_w64(d + 100, dl); ts_w64(d + 132, 27 + par);
    ts_cp(d + 164, bufaddr(ts_sig), 64);
    return 0;
}
// mode 0 T, 1 K (keychain), 2 Z (key authorization), 3 Q (permit).
fn ts_tempo(mode: u64) -> u64 {
    let key = bufaddr(ts_key);
    ts_hexn(key, 32);
    let user = bufaddr(ts_user);
    let ver = 0;
    if mode == 1 {
        ts_hexn(user, 20);
        ver = ts_num();
        if ver != 3 && ver != 4 {
            ts_die(2);
        }
    }
    let chain = ts_num();
    let nmax = ts_word(bufaddr(ts_w_max), 3);
    let nkey = 0;
    if nmax == 0 {
        nkey = ts_num();
    }
    let nonce = ts_num(); let prio = ts_num(); let mf = ts_num(); let gas = ts_num();
    let ftok = bufaddr(ts_ftok);
    let hasf = 0;
    if ts_word(bufaddr(ts_w_none), 1) == 0 {
        ts_hexn(ftok, 20);
        hasf = 1;
    }
    let vb = ts_num();
    let to = bufaddr(ts_to);
    let data = bufaddr(ts_data);
    let ton = 0; let value = 0; let dn = 0;
    if mode == 3 {
        ts_permit(chain);
        dn = 228;
        ton = 20;
    } else {
        ton = ts_tofield();
        value = ts_num();
        dn = ts_datafield();
    }
    let akid = bufaddr(ts_akid);
    let aexp = 0; let nlim = 0;
    if mode == 2 {
        ts_hexn(akid, 20);
        aexp = ts_num();
        if ts_word(bufaddr(ts_w_none), 1) == 0 {
            ts_skip();
            while nlim < 4 fuel 4 {
                let p = ts_pos;
                if p >= len || src[p] == '\n' {
                    break;
                }
                ts_hexn(bufaddr(ts_lt) + nlim * 20, 20);
                ts_lv[nlim] = ts_num();
                nlim = nlim + 1;
                ts_skip();
            }
            if nlim == 0 {
                ts_die(2);
            }
        }
    }
    ep = 0;
    e8(0x76);
    let s = ebegin();
    eu64(chain); eu64(prio); eu64(mf); eu64(gas);
    let c = ebegin();
    let ci = ebegin();
    estr(to, ton); eu64(value); estr(data, dn);
    eend(ci);
    eend(c);
    e8(0xc0);
    if nmax == 1 {
        e8(0xa0);
        let i = 0;
        while i < 32 fuel 32 {
            e8(0xff);
            i = i + 1;
        }
    } else {
        eu64(nkey);
    }
    eu64(nonce); eu64(vb); eu64(0);
    if hasf != 0 {
        estr(ftok, 20);
    } else {
        e8(0x80);
    }
    e8(0x80);     // no fee payer signature
    e8(0xc0);     // no authorizations
    if mode == 2 {
        let ska = ebegin();
        let ka = ebegin();
        eu64(chain); eu64(0); estr(akid, 20); eu64(aexp);
        if nlim != 0 {
            let ls = ebegin();
            let li = 0;
            while li < nlim && li < 4 fuel 4 {
                let l1 = ebegin();
                estr(bufaddr(ts_lt) + li * 20, 20); eu64(ts_lv[li]);
                eend(l1);
                li = li + 1;
            }
            eend(ls);
        }
        eend(ka);
        let e = ep;
        if ka > e {
            ts_die(4);
        }
        keccak256(bufaddr(eb) + ka, e - ka, bufaddr(ts_hash));
        let kp = ts_signh(bufaddr(ts_hash), key);
        ts_sig[64] = 27 + kp;
        estr(bufaddr(ts_sig), 65);
        eend(ska);
    }
    eend(s);
    if mode == 1 {
        keccak256(bufaddr(eb), ep, bufaddr(ts_hash));
        let kb = bufaddr(ts_kb);
        if ver == 4 {
            ts_kb[0] = 4;
            ts_cp(kb + 1, bufaddr(ts_hash), 32);
            ts_cp(kb + 33, user, 20);
            keccak256(kb, 53, bufaddr(ts_hash));
        }
        let kpar = ts_signh(bufaddr(ts_hash), key);
        ts_kb[0] = ver & 255;
        ts_cp(kb + 1, user, 20);
        ts_cp(kb + 21, bufaddr(ts_sig), 64);
        ts_kb[85] = 27 + kpar;
        ereopen(s);
        estr(kb, 86);
        eend(s);
        return ts_out();
    }
    let par = ts_sign(key);
    ereopen(s);
    ts_sig[64] = 27 + par;
    estr(bufaddr(ts_sig), 65);
    eend(s);
    return ts_out();
}
fn main() -> u64 {
    read_all();
    ts_pos = 0;
    let it = 0;
    while it < MAX_SRC fuel MAX_SRC {
        it = it + 1;
        ts_skip();
        let p = ts_pos;
        if p >= len {
            break;
        }
        let c = src[p];
        ts_pos = p + 1;
        if c == 'L' {
            ts_legacy(0);
        } else if c == 'A' {
            ts_legacy(1);
        } else if c == 'E' {
            ts_1559();
        } else if c == 'T' {
            ts_tempo(0);
        } else if c == 'K' {
            ts_tempo(1);
        } else if c == 'Z' {
            ts_tempo(2);
        } else if c == 'Q' {
            ts_tempo(3);
        } else if c != '\n' && c != '#' {
            ts_die(2);
        }
        if c != '\n' {
            ts_eol();
        }
    }
    flush();
    return 0;
}

