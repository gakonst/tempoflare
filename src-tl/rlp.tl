// RLP (Ethereum's Recursive Length Prefix) in tl0, shared by the node and
// tl-store: one strict decoder and in-place encoders over arena bytes.
// Prefixes rlp_ (functions), rd_ (decoder results), RLP_E_ (errors).
//
// Decoder (from the node lane's rlp.tl, unchanged): mirrors alloy_rlp's
// canonical rules, so a decode followed by an encode of the decoded fields
// gives the input bytes back exactly, and anything alloy_rlp rejects is
// rejected here:
// - a single byte below 0x80 must be encoded as itself (0x81 0x05 is an error);
// - a long-form length must be above 55 and have no leading zero bytes;
// - an item must fit in its enclosing list;
// - an integer has no leading zero bytes (0x00 is not zero: zero is 0x80).
// Every decoder function returns 0 or an error code (RLP_E_*); results go to
// rd_*. Addresses are absolute: an item at p must end by lim.
//   rlp_hdr / rlp_list / rlp_str / rlp_fixed / rlp_uint / rlp_u64 / rlp_bool
//   rlp_check(buf, off, end): buf[off..end) is exactly one well-formed item,
//   every nested item too (depth at most 1024)
//
// Encoders (rlp_put_*) write at an arena address and return the number of
// bytes written: rlp_put_hdr, rlp_put_bytes, rlp_put_uint_be, rlp_put_u64,
// with helpers rlp_copy, rlp_be_len, rlp_wr_be, rlp_put_hdr_len; they are
// @trusted, for callers without a span. Checked callers use the span writers
// rlp_put_*_s(buf, cap, off, ...), which write the same bytes and halt (a trap) past
// cap (see "checked encoders over spans"). The node's
// stream encoder (enc_*, with fault injection) stays in src-tl/node/rlp.tl.

const RLP_E_SHORT = 1;      // input too short
const RLP_E_NONCANON1 = 2;  // single byte < 0x80 wrapped as a string
const RLP_E_NONCANONSZ = 3; // long form for a short length, or leading zero in a length
const RLP_E_OVERFLOW = 4;   // length does not fit
const RLP_E_LIST = 5;       // expected a string, found a list
const RLP_E_STRING = 6;     // expected a list, found a string
const RLP_E_LEADZERO = 7;   // integer with a leading zero byte
const RLP_E_TOOBIG = 8;     // integer or fixed field longer than allowed
const RLP_E_LENGTH = 9;     // fixed-size field of the wrong length, or trailing bytes
const RLP_E_CUSTOM = 10;    // a type-level check failed (Tempo validation, bad tag)

// The last item read: its payload span, whether it is a list, where the item
// ends (the next item's start) and, for integers, its value.
var rd_off: u64;
@untrusted var rd_len: u64;
var rd_list: u64;
var rd_end: u64;
@untrusted var rd_val: u64;

// The n bytes at p as a span: [p, p + n) is bytes the caller holds.
@trusted("[p, p + n) is the caller's buffer: rlp_hdr's callers decode inside bytes they hold and pass its end as lim") @span(return, n) fn rlp_at(p: u64, n: u64) -> u64 {
    return p;
}

// Reads the item header at p (items must end by lim): on 0, [rd_off,
// rd_end) lies inside [p, lim).
fn rlp_hdr(p: u64, lim: u64) -> u64 {
    if p >= lim {
        return RLP_E_SHORT;
    }
    let n = lim - p;
    let q = rlp_at(p, n);
    if n == 0 {
        return RLP_E_SHORT;
    }
    let b = load8(q);
    if b < 0x80 {
        rd_off = q;
        rd_len = 1;
        rd_list = 0;
        rd_end = q + 1;
        return 0;
    }
    let list = 0;
    let len = b - 0x80;
    if b >= 0xc0 {
        list = 1;
        len = b - 0xc0;
    }
    let off = 1;
    if len <= 55 {
        if list == 0 && len == 1 {
            if n < 2 {
                return RLP_E_SHORT;
            }
            if load8(q + 1) < 0x80 {
                return RLP_E_NONCANON1;
            }
        }
    } else {
        let nl = len - 55;
        if nl > 7 {
            return RLP_E_OVERFLOW;
        }
        if nl >= n {
            return RLP_E_SHORT;
        }
        if load8(q + 1) == 0 {
            return RLP_E_NONCANONSZ;
        }
        len = 0;
        while off <= nl && off < n fuel 8 {
            len = (len << 8) | load8(q + off);
            off = off + 1;
        }
        if len <= 55 {
            return RLP_E_NONCANONSZ;
        }
    }
    if off > n || len > n - off {
        return RLP_E_SHORT;
    }
    rd_off = q + off;
    rd_len = len;
    rd_list = list;
    // off + len <= n (above), so this add stays inside [q, q + n]
    rd_end = wadd(q + off, len);
    return 0;
}

@total fn rlp_list(p: u64, lim: u64) -> u64 {
    let e = rlp_hdr(p, lim);
    if e != 0 {
        return e;
    }
    if rd_list == 0 {
        return RLP_E_STRING;
    }
    return 0;
}

@total fn rlp_str(p: u64, lim: u64) -> u64 {
    let e = rlp_hdr(p, lim);
    if e != 0 {
        return e;
    }
    if rd_list != 0 {
        return RLP_E_LIST;
    }
    return 0;
}

// A string of exactly n bytes (an address, a hash, a bloom).
@total fn rlp_fixed(p: u64, lim: u64, n: u64) -> u64 {
    let e = rlp_str(p, lim);
    if e != 0 {
        return e;
    }
    if rd_len != n {
        return RLP_E_LENGTH;
    }
    return 0;
}

// A canonical unsigned integer of at most maxb bytes; the span stays in
// rd_off/rd_len (empty for zero), and rd_val holds it when it fits in u64.
@trusted("raw byte loads of rd_off..rd_off+rd_len, which rlp_str checked against lim") fn rlp_uint(p: u64, lim: u64, maxb: u64) -> u64 {
    let e = rlp_str(p, lim);
    if e != 0 {
        return e;
    }
    if rd_len > maxb {
        return RLP_E_TOOBIG;
    }
    if rd_len > 0 && load8(rd_off) == 0 {
        return RLP_E_LEADZERO;
    }
    rd_val = 0;
    if rd_len <= 8 {
        let i = 0;
        while i < rd_len fuel 8 {
            rd_val = (rd_val << 8) | load8(rd_off + i);
            i = i + 1;
        }
    }
    return 0;
}

@total fn rlp_u64(p: u64, lim: u64) -> u64 {
    return rlp_uint(p, lim, 8);
}

// A bool as alloy encodes it: 0x80 (false) or 0x01 (true).
@total fn rlp_bool(p: u64, lim: u64) -> u64 {
    let e = rlp_uint(p, lim, 1);
    if e != 0 {
        return e;
    }
    if rd_val > 1 {
        return RLP_E_CUSTOM;
    }
    return 0;
}

// ---- in-place encoders ----

// Copy n bytes (32 then 8 bytes at a time; regions must not overlap).
@total @span(dst, n, src, n) fn rlp_copy(dst: u64, src: u64, n: u64) -> u64 {
    return rlp_copy_s(dst, src, n);
}

@span(dst, n, src, n) fn rlp_copy_s(dst: u64, src: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4398046511104 {
        if n - i < 32 {
            break;
        }
        // the chunk's four words loaded before any is stored, as vcopy
        vcopy(dst + i, src + i, 32);
        i = i + 32;
    }
    while i < n fuel 17592186044416 {
        if n - i < 8 {
            break;
        }
        store64(dst + i, load64(src + i));
        i = i + 8;
    }
    while i < n fuel 140737488355328 {
        store8(dst + i, load8(src + i));
        i = i + 1;
    }
    return n;
}

// Bytes needed for v big-endian with no leading zeros (0 for v == 0).
@total fn rlp_be_len(v: u64) -> u64 {
    // v >> 8 reaches 0 within 8 steps, so n < 8 never stops the loop early
    let n = 0;
    while v > 0 && n < 8 fuel 9 {
        n = n + 1;
        v = v >> 8;
    }
    return n;
}

@total fn rlp_put_hdr_len(len: u64) -> u64 {
    if len <= 55 {
        return 1;
    }
    return wadd(1, rlp_be_len(len));
}

// ---- checked encoders over spans ----
//
// buf[0..cap) is the caller's output span. Each writer puts its item at
// buf[off..] and returns the bytes written, the same bytes as the raw writers
// tests/rlp_enc keeps as its reference (it compares them); an item that
// would end past cap halts (rlp_bad: a trap, with rlp_bad_code RLP_BAD) before
// it writes. src[0..n] is the caller's input span.

const RLP_BAD = 70;

// The halt: records RLP_BAD and traps, as src-tl/spf/rt_core.tl's rt_fatal
// does (the SPF core links this file and may not call exit, and the store
// builds link no runtime).
var rlp_bad_code: u64;

@trusted("traps: it never returns") fn rlp_bad() -> ! {
    rlp_bad_code = RLP_BAD;
    let z = 0;
    return RLP_BAD / z;
}

// src[i..i + n] to buf[o..o + n]: buf is a cap-byte span and src an sn-byte
// span, and both ranges are checked against them (halts otherwise).
@trusted("copies src[i..i + n] to buf[o..o + n]: buf and src are spans of cap and sn bytes, and o + n <= cap and i + n <= sn are checked (halts otherwise)") @span(buf, cap, src, sn) fn rlp_copy_from(buf: u64, cap: u64, o: u64, src: u64, sn: u64, i: u64, n: u64) -> u64 {
    if o > cap || n > cap - o || i > sn || n > sn - i {
        return rlp_bad();
    }
    return rlp_copy(buf + o, src + i, n);
}

// rlp_be_len for checked callers: at most 8.
fn rlp_blen(v: u64) -> u64 {
    let n = 0;
    while n < 8 fuel 9 {
        if v == 0 {
            break;
        }
        n = n + 1;
        v = v >> 8;
    }
    return n;
}

// rlp_put_hdr_len for checked callers: at most 9.
fn rlp_hlen(len: u64) -> u64 {
    if len <= 55 {
        return 1;
    }
    return 1 + rlp_blen(len);
}

// v as n big-endian bytes at buf[off..].
@span(buf, cap) @pre(n <= 8) fn rlp_wr_be_s(buf: u64, cap: u64, off: u64, v: u64, n: u64) -> u64 {
    if off > cap {
        return rlp_bad();
    }
    if cap - off < n {
        return rlp_bad();
    }
    let i = n;
    while i > 0 fuel 9 {
        i = i - 1;
        let j = off + i;
        if j >= cap {
            return rlp_bad();
        }
        store8(buf + j, v & 0xff);
        v = v >> 8;
    }
    return n;
}

// Header for a payload of len bytes; base is 0x80 (string) or 0xc0 (list).
@span(buf, cap) @pre(base <= 0xc0) fn rlp_put_hdr_s(buf: u64, cap: u64, off: u64, base: u64, len: u64) -> u64 {
    if off >= cap {
        return rlp_bad();
    }
    if len <= 55 {
        store8(buf + off, base + len);
        return 1;
    }
    let ll = rlp_blen(len);
    if cap - off < 1 + ll {
        return rlp_bad();
    }
    store8(buf + off, base + 55 + ll);
    rlp_wr_be_s(buf, cap, off + 1, len, ll);
    return 1 + ll;
}

// The string src[0..n].
@span(buf, cap, src, n) fn rlp_put_bytes_s(buf: u64, cap: u64, off: u64, src: u64, n: u64) -> u64 {
    if off >= cap {
        return rlp_bad();
    }
    if n > cap {
        return rlp_bad();
    }
    if n == 1 {
        let b = load8(src);
        if b < 0x80 {
            store8(buf + off, b);
            return 1;
        }
    }
    let h = rlp_hlen(n);
    if cap - off < h + n {
        return rlp_bad();
    }
    let o2 = off + h;
    if o2 > cap {
        return rlp_bad();
    }
    rlp_put_hdr_s(buf, cap, off, 0x80, n);
    rlp_copy_from(buf, cap, o2, src, n, 0, n);
    return h + n;
}

// A big-endian unsigned integer src[0..n]: leading zero bytes are dropped
// (zero encodes as the empty string 0x80).
@span(buf, cap, src, n) fn rlp_put_uint_be_s(buf: u64, cap: u64, off: u64, src: u64, n: u64) -> u64 {
    if off >= cap {
        return rlp_bad();
    }
    if n > 140737488355328 {
        return rlp_bad();
    }
    let s = 0;
    while s < n fuel 140737488355328 {
        if load8(src + s) != 0 {
            break;
        }
        s = s + 1;
    }
    if s > n {
        return rlp_bad();
    }
    let m = n - s;
    if m == 1 {
        if s < n {
            let b = load8(src + s);
            if b < 0x80 {
                store8(buf + off, b);
                return 1;
            }
        }
    }
    let h = rlp_hlen(m);
    if cap - off < h + m {
        return rlp_bad();
    }
    let o2 = off + h;
    if o2 > cap {
        return rlp_bad();
    }
    rlp_put_hdr_s(buf, cap, off, 0x80, m);
    rlp_copy_from(buf, cap, o2, src, n, s, m);
    return h + m;
}

// The integer v (zero is 0x80).
@span(buf, cap) fn rlp_put_u64_s(buf: u64, cap: u64, off: u64, v: u64) -> u64 {
    if off >= cap {
        return rlp_bad();
    }
    if v == 0 {
        store8(buf + off, 0x80);
        return 1;
    }
    if v < 0x80 {
        store8(buf + off, v);
        return 1;
    }
    let n = rlp_blen(v);
    if cap - off < 1 + n {
        return rlp_bad();
    }
    store8(buf + off, 0x80 + n);
    rlp_wr_be_s(buf, cap, off + 1, v, n);
    return 1 + n;
}

// ---- whole-item validation ----

const RLP_E_TRAILING = 11;  // bytes after the item
const RLP_E_DEPTH = 12;     // lists nested deeper than 1024

// The walk's stack: at depth d (1..1025), the next item rlp_ck_q[d] of the
// list ending at rlp_ck_e[d].
var rlp_ck_q: [u64; 1026];
var rlp_ck_e: [u64; 1026];

// p[0..lim) is exactly one item, every nested item too; an item 1025 lists
// deep is RLP_E_DEPTH (the nesting depth 1024 at most).
fn rlp_check_at(p: u64, lim: u64) -> u64 {
    let e = rlp_hdr(p, lim);
    if e != 0 {
        return e;
    }
    if rd_end != lim {
        return RLP_E_TRAILING;
    }
    if rd_list == 0 {
        return 0;
    }
    let d = 1;
    rlp_ck_q[1] = rd_off;
    rlp_ck_e[1] = rd_end;
    let k = 0;
    while k < 4398046511104 fuel 4398046511104 {
        k = k + 1;
        if d == 0 || d > 1025 {
            return RLP_E_DEPTH;
        }
        let q = rlp_ck_q[d];
        let qe = rlp_ck_e[d];
        if q >= qe {
            d = d - 1;
            if d == 0 {
                return 0;
            }
        } else {
            let e2 = rlp_hdr(q, qe);
            if e2 != 0 {
                return e2;
            }
            rlp_ck_q[d] = rd_end;
            if d > 1024 {
                return RLP_E_DEPTH;
            }
            if rd_list == 1 {
                d = d + 1;
                rlp_ck_q[d] = rd_off;
                rlp_ck_e[d] = rd_end;
            }
        }
    }
    return RLP_E_DEPTH;
}

@trusted("buf + off and buf + end are addresses in the caller's buffer") fn rlp_check(buf: u64, off: u64, end: u64) -> u64 {
    return rlp_check_at(buf + off, buf + end);
}
