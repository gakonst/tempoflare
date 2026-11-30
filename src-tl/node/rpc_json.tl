// JSON for the node's Ethereum JSON-RPC (node/rpc.tl): a response writer
// (rj_*) and a tolerant request reader (rq_*). Nothing here exits on bad
// input: a malformed request gets a JSON-RPC error, never a dead node.
// Keys and literals are NUL-terminated global arrays ("var k: [u8; 8] =
// "hash";", passed by name).

@deterministic;

const RJ_CAP = 167772160;       // one response (a batch included): reth's default --rpc.max-response-size, 160 MiB

var rj: u64;                    // mmap RJ_CAP
var rj_n: u64;
var rj_need: u64;               // the next element of the open container needs a comma
var rj_afterkey: u64;           // a key was written; its value follows
var rj_full: u64;               // the response outgrew RJ_CAP (dropped, error sent)

var rj_buf: u64;                // the first buffer (rpc_writer swaps rj)

@total @once fn rj_buf_once() -> u64 {
    if rj_buf == 0 {
        rj_buf = nd_mmap(RJ_CAP);
        nd_pool_note(rj_buf, RJ_CAP, ND_P_RJ_BUF);
    }
    return 0;
}

@total fn rj_init() -> u64 {
    if rj == 0 {
        rj_buf_once();
        rj = rj_buf;
    }
    rj_n = 0;
    rj_need = 0;
    rj_afterkey = 0;
    rj_full = 0;
    return 0;
}

// The response buffer: rj_buf, or rpc_ws.tl's notification buffer while a
// notification is written (both RJ_CAP-byte mappings); halts on 0.
@halts("unreviewed") @span(return, RJ_CAP) fn rj_mem() -> u64 {
    if rj == 0 {
        rt_fatal(92);
    }
    return mem_sl(rj, RJ_CAP, 0, RJ_CAP);
}

@pre(c <= 255) fn rj_b(c: u64) -> u64 {
    let o = rj_n;
    if o >= RJ_CAP - 16 {
        rj_full = 1;
        return 0;
    }
    let m = rj_mem();
    store8(m + o, c);
    rj_n = o + 1;
    return 0;
}

// a[0..n] raw: a forward copy (a at or above rj + rj_n when they overlap,
// as rpc_ws.tl's tail copy), eight bytes at a time. The first guard keeps
// o + n below RJ_CAP - 16; the ones in the loops never fire and state the
// bound for the checker.
@span(a, n) @pre(n <= 167772160) fn rj_raw(a: u64, n: u64) -> u64 {
    let o = rj_n;
    if o >= RJ_CAP - 16 || n >= RJ_CAP - 16 - o {
        rj_full = 1;
        return 0;
    }
    let m = rj_mem();
    let i = 0;
    while i < n && n - i >= 8 fuel 167772160 {
        let q = o + i;
        if q >= RJ_CAP - 16 {
            break;
        }
        store64(m + q, load64(a + i));
        i = i + 8;
    }
    while i < n fuel 167772160 {
        let q = o + i;
        if q >= RJ_CAP - 16 {
            break;
        }
        store8(m + q, load8(a + i));
        i = i + 1;
    }
    rj_n = o + n;
    return 0;
}

// A NUL-terminated literal, raw.
@trusted("raw loads of a NUL-terminated literal in the program image") fn rj_lit(s: u64) -> u64 {
    let i = 0;
    while load8(s + i) != 0 fuel 4096 {
        rj_b(load8(s + i));
        i = i + 1;
    }
    return 0;
}

// Before a value: the comma between elements (not after a key).
@total fn rj_pre() -> u64 {
    if rj_afterkey == 1 {
        rj_afterkey = 0;
    } else if rj_need == 1 {
        rj_b(',');
    }
    rj_need = 1;
    return 0;
}

@total fn rj_obj() -> u64 {
    rj_pre();
    rj_b('{');
    rj_need = 0;
    return 0;
}

@total fn rj_end_obj() -> u64 {
    rj_b('}');
    rj_need = 1;
    rj_afterkey = 0;
    return 0;
}

@total fn rj_arr() -> u64 {
    rj_pre();
    rj_b('[');
    rj_need = 0;
    return 0;
}

@total fn rj_end_arr() -> u64 {
    rj_b(']');
    rj_need = 1;
    rj_afterkey = 0;
    return 0;
}

// "k": (k a NUL-terminated literal).
@total fn rj_key(k: u64) -> u64 {
    if rj_need == 1 {
        rj_b(',');
    }
    rj_b('"');
    rj_lit(k);
    rj_b('"');
    rj_b(':');
    rj_afterkey = 1;
    rj_need = 1;
    return 0;
}

@total @pre(d <= 15) fn rj_nib(d: u64) -> u64 {
    return rj_b(hex_nib(d));
}

// "0x" + the n bytes at a, as data (every byte, leading zeros kept).
// The guard before the loop keeps q + 2 below RJ_CAP - 16 for every
// digit pair; the one in the loop never fires and states it for the checker.
@span(a, n) @pre(n <= 268435456) fn rj_hex(a: u64, n: u64) -> u64 {
    rj_pre();
    let o = rj_n;
    if o >= RJ_CAP - 16 || 2 * n + 4 >= RJ_CAP - 16 - o {
        rj_full = 1;
        return 0;
    }
    let m = rj_mem();
    store8(m + o, '"');
    store8(m + o + 1, '0');
    store8(m + o + 2, 'x');
    let q = o + 3;
    let i = 0;
    while i < n fuel 268435456 {
        if q >= RJ_CAP - 16 {
            break;
        }
        let b = load8(a + i);
        let h = b >> 4;
        let l = b & 15;
        if h < 10 {
            store8(m + q, '0' + h);
        } else {
            store8(m + q, 'a' + h - 10);
        }
        if l < 10 {
            store8(m + q + 1, '0' + l);
        } else {
            store8(m + q + 1, 'a' + l - 10);
        }
        q = q + 2;
        i = i + 1;
    }
    if q >= RJ_CAP - 16 {
        rj_full = 1;
        return 0;
    }
    store8(m + q, '"');
    rj_n = o + 2 * n + 4;
    return 0;
}

// A quantity from big-endian bytes: "0x" + hex without leading zeros, "0x0"
// for zero.
@span(a, n) @pre(n <= 4096) @total fn rj_qty_be(a: u64, n: u64) -> u64 {
    rj_pre();
    rj_b('"');
    rj_b('0');
    rj_b('x');
    let i = 0;
    while i < n && load8(a + i) == 0 fuel 4096 {
        i = i + 1;
    }
    if i >= n {
        rj_b('0'); // i == n
    } else {
        let b = load8(a + i);
        if b >= 16 {
            rj_nib(b >> 4);
        }
        rj_nib(b & 15);
        i = i + 1;
        while i < n fuel 4096 {
            b = load8(a + i);
            rj_nib(b >> 4);
            rj_nib(b & 15);
            i = i + 1;
        }
    }
    rj_b('"');
    return 0;
}

var rj_w8: [u8; 8];
@total fn rj_qty(v: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        rj_w8[i] = (v >> (56 - 8 * i)) & 255;
        i = i + 1;
    }
    return rj_qty_be(rj_w8, 8);
}

// A decimal number (unquoted).
var rj_dd: [u8; 24];
@total fn rj_num(v: u64) -> u64 {
    rj_pre();
    let k = 0;
    if v == 0 {
        return rj_b('0');
    }
    while v > 0 && k < 24 fuel 24 {
        rj_dd[k] = '0' + v % 10;
        v = v / 10;
        k = k + 1;
    }
    while k > 0 fuel 24 {
        k = k - 1;
        if k < 24 {
            rj_b(rj_dd[k]);
        }
    }
    return 0;
}

var rj_lnull: [u8; 8] = "null";
var rj_ltrue: [u8; 8] = "true";
var rj_lfalse: [u8; 8] = "false";

@total fn rj_null() -> u64 {
    rj_pre();
    return rj_lit(rj_lnull);
}

@total fn rj_bool(v: u64) -> u64 {
    rj_pre();
    if v != 0 {
        return rj_lit(rj_ltrue);
    }
    return rj_lit(rj_lfalse);
}

// A string value of raw bytes (escaping '"', '\' and control bytes).
@total @span(a, n) @pre(n <= 268435456) fn rj_str(a: u64, n: u64) -> u64 {
    rj_pre();
    rj_b('"');
    let i = 0;
    while i < n fuel 268435456 {
        let c = load8(a + i);
        if c == '"' || c == 92 {
            rj_b(92);
            rj_b(c);
        } else if c < 32 {
            rj_b(92);
            rj_b('u');
            rj_b('0');
            rj_b('0');
            rj_nib(c >> 4);
            rj_nib(c & 15);
        } else {
            rj_b(c);
        }
        i = i + 1;
    }
    rj_b('"');
    return 0;
}

// A string value from a NUL-terminated literal.
@total fn rj_strz(s: u64) -> u64 {
    rj_pre();
    rj_b('"');
    rj_lit(s);
    rj_b('"');
    return 0;
}

// A raw JSON value copied as is (an id).
@span(a, n) @pre(n <= 167772160) fn rj_json(a: u64, n: u64) -> u64 {
    rj_pre();
    return rj_raw(a, n);
}

// ---- request reader -------------------------------------------------------
// The reader works on a span b[0..n] by index; the pointer forms the node
// calls (rq_ws, rq_str_end, rq_skip, rq_get, rq_elems over p..e) are
// one-line @trusted wrappers that pass p..e as the span p[0..e - p].

@span(b, n) @pre(n <= 268435456) fn rq_ws_i(b: u64, n: u64, i: u64) -> u64 {
    while i < n fuel 268435456 {
        let c = load8(b + i);
        if c != ' ' && c != 9 && c != 10 && c != 13 {
            return i;
        }
        i = i + 1;
    }
    return i;
}

// 1 when none of the eight bytes of v is a quote or a backslash (the
// zero-byte test on v xor each): string scans step over such words whole,
// as a raw transaction's hex is all of them.
@total fn rq_plain8(v: u64) -> u64 {
    let q = v ^ 2459565876494606882;     // 0x22 in every byte
    let s = v ^ 6655295901103053916;     // 0x5c
    let t = (wsub(q, 72340172838076673) & (q ^ 18446744073709551615)) | (wsub(s, 72340172838076673) & (s ^ 18446744073709551615));
    if (t & 9259542123273814144) == 0 {
        return 1;
    }
    return 0;
}

// i at the opening quote: the index after the closing one, or 0.
@span(b, n) @pre(n <= 268435456 && i < n) fn rq_str_end_i(b: u64, n: u64, i: u64) -> u64 {
    let j = i + 1;
    let esc = 0;                 // the previous byte was an unescaped backslash
    let k = 0;                   // iterations (each moves j on): the fuel's bound
    while j < n && k < n fuel 268435456 {
        k = k + 1;
        if esc == 0 && n - j >= 8 {
            if rq_plain8(load64(b + j)) == 1 {
                j = j + 8;
                continue;
            }
        }
        if j >= n {
            return 0;
        }
        let c = load8(b + j);
        if esc == 1 {
            esc = 0;
        } else if c == '"' {
            return j + 1;
        } else if c == 92 {
            esc = 1;
        }
        j = j + 1;
    }
    return 0;
}

// Containers by a depth counter over strings (no recursion).
@span(b, n) @pre(n <= 268435456) fn rq_skip_i(b: u64, n: u64, i: u64) -> u64 {
    let p = rq_ws_i(b, n, i);
    if p >= n {
        return 0;
    }
    let c = load8(b + p);
    if c == '"' {
        return rq_str_end_i(b, n, p);
    }
    if c == '{' || c == '[' {
        let d = 0;
        let s = 0;               // inside a string
        let esc = 0;             // the previous string byte was an unescaped backslash
        let k = 0;               // iterations (each moves p on): the fuel's bound
        while p < n && k < n fuel 268435456 {
            k = k + 1;
            if s == 1 && esc == 0 && n - p >= 8 {
                if rq_plain8(load64(b + p)) == 1 {
                    p = p + 8;
                    continue;
                }
            }
            if p >= n {
                return 0;
            }
            c = load8(b + p);
            if s == 1 {
                if esc == 1 {
                    esc = 0;
                } else if c == '"' {
                    s = 0;
                } else if c == 92 {
                    esc = 1;
                }
            } else if c == '"' {
                s = 1;
            } else if c == '{' || c == '[' {
                if d >= 64 {
                    return 0;
                }
                d = d + 1;
            } else if c == '}' || c == ']' {
                if d == 0 {
                    return 0;
                }
                d = d - 1;
                if d == 0 {
                    return p + 1;
                }
            }
            p = p + 1;
        }
        return 0;
    }
    if c == '}' || c == ']' || c == ',' || c == ':' {
        return 0;
    }
    // number, true, false, null
    let q = p;
    while q < n fuel 268435456 {
        c = load8(b + q);
        if c == ',' || c == '}' || c == ']' || c == ' ' || c == 9 || c == 10 || c == 13 {
            break;
        }
        q = q + 1;
    }
    if q == p {
        return 0;
    }
    return q;
}

// The address of b[i]: the index readers hand out pointers into their span.
@trusted("b + i for an index i of the caller's span b (no wrap)") fn rq_at(b: u64, i: u64) -> u64 {
    return b + i;
}

// rq_ws(p, n) -> p past the whitespace at the start of p[0..n]. An n of 0 or
// past 256 MiB (an end before p) is an empty span.
@span(p, n) fn rq_ws(p: u64, n: u64) -> u64 {
    if n == 0 {
        return p;
    }
    if n > 268435456 {
        return p;
    }
    return rq_at(p, rq_ws_i(p, n, 0));
}

// rq_str_end(p, n) -> the end of the JSON string at p in p[0..n], or 0.
@span(p, n) fn rq_str_end(p: u64, n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    if n > 268435456 {
        return 0;
    }
    let r = rq_str_end_i(p, n, 0);
    if r == 0 {
        return 0;
    }
    return rq_at(p, r);
}

// rq_skip(p, n) -> the end of the JSON value at p (after whitespace), or 0
// when it is malformed or runs past p + n.
@span(p, n) fn rq_skip(p: u64, n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    if n > 268435456 {
        return 0;
    }
    let r = rq_skip_i(p, n, 0);
    if r == 0 {
        return 0;
    }
    return rq_at(p, r);
}

// Whether b[o..o+l] equals the NUL-terminated literal s (0 when o..o+l is
// not inside b[0..n] or l > 65536).
@trusted("raw loads of the NUL-terminated literal s, stopping at its NUL, and of b[o + i] for o + i < o + l <= n (checked here)") @span(b, n) fn rq_eq_at(b: u64, n: u64, o: u64, l: u64, s: u64) -> u64 {
    if o > n || l > n - o || l > 65536 {
        return 0;
    }
    let i = 0;
    while i < l fuel 65536 {
        let c = load8(s + i);
        if c == 0 || c != load8(b + o + i) {
            return 0;
        }
        i = i + 1;
    }
    return load8(s + l) == 0;
}

// Whether the span a..a+n equals the NUL-terminated literal s.
@span(a, n) @pre(n <= 65536) fn rq_eq(a: u64, n: u64, s: u64) -> u64 {
    return rq_eq_at(a, n, 0, n, s);
}

// In the object spanning o..oe, the value of key k (a literal): sets
// rq_vo/rq_vn (the raw value span; for a string, quotes included) and
// returns 1, or 0 when absent or malformed. rq_voff: the value's offset
// in the object (rq_vo - o), for checked callers that pass the value on as
// a sub-span of the object's.
var rq_vo: u64;
var rq_vn: u64;
var rq_voff: u64;
@span(b, n) @pre(n <= 268435456) fn rq_get_i(b: u64, n: u64, k: u64) -> u64 {
    let p = rq_ws_i(b, n, 0);
    if p >= n || load8(b + p) != '{' {
        return 0;
    }
    p = rq_ws_i(b, n, p + 1);
    if p < n && load8(b + p) == '}' {
        return 0;
    }
    let it = 0;                  // iterations: each takes at least one byte of b
    while it < n && p < n fuel 268435456 {
        it = it + 1;
        p = rq_ws_i(b, n, p);
        if p >= n || load8(b + p) != '"' {
            return 0;
        }
        let ke = rq_str_end_i(b, n, p);
        if ke <= p || ke > n {
            return 0;
        }
        let kl = ke - p;         // the key with its quotes
        if kl < 2 {
            return 0;
        }
        let hit = rq_eq_at(b, n, p + 1, kl - 2, k);
        p = rq_ws_i(b, n, ke);
        if p >= n || load8(b + p) != ':' {
            return 0;
        }
        let vs = rq_ws_i(b, n, p + 1);
        let ve = rq_skip_i(b, n, vs);
        if ve == 0 || ve < vs {
            return 0;
        }
        if hit == 1 {
            rq_vo = rq_at(b, vs);
            rq_vn = ve - vs;
            rq_voff = vs;
            return 1;
        }
        p = rq_ws_i(b, n, ve);
        if p >= n || load8(b + p) != ',' {
            return 0;
        }
        p = p + 1;
    }
    return 0;
}

// rq_get(o, n, k): rq_get_i over the object at o[0..n].
@span(o, n) fn rq_get(o: u64, n: u64, k: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    if n > 268435456 {
        return 0;
    }
    return rq_get_i(o, n, k);
}

// The elements of the array spanning a..ae into rq_eo/rq_en (the first 64);
// returns the count, or 0xffffffff when malformed.
var rq_eo: [u64; 64];
var rq_en: [u64; 64];
@span(b, n) @pre(n <= 268435456) fn rq_elems_i(b: u64, n: u64) -> u64 {
    let p = rq_ws_i(b, n, 0);
    if p >= n || load8(b + p) != '[' {
        return 4294967295;
    }
    p = rq_ws_i(b, n, p + 1);
    if p < n && load8(b + p) == ']' {
        return 0;
    }
    let k = 0;
    while k < n && p < n fuel 268435456 {
        let vs = rq_ws_i(b, n, p);
        let ve = rq_skip_i(b, n, vs);
        if ve == 0 || ve < vs {
            return 4294967295;
        }
        if k < 64 {
            rq_eo[k] = rq_at(b, vs);
            rq_en[k] = ve - vs;
        }
        k = k + 1;
        p = rq_ws_i(b, n, ve);
        if p >= n {
            return 4294967295;
        }
        if load8(b + p) == ']' {
            return k;
        }
        if load8(b + p) != ',' {
            return 4294967295;
        }
        p = p + 1;
    }
    return 4294967295;
}

// rq_elems(a, n): rq_elems_i over the array at a[0..n].
@untrusted @span(a, n) fn rq_elems(a: u64, n: u64) -> u64 {
    if n == 0 {
        return 4294967295;
    }
    if n > 268435456 {
        return 4294967295;
    }
    return rq_elems_i(a, n);
}

// Eight hex digits (the bytes of v, the first lowest, all below 0x80) as
// four bytes, the first lowest: the in-range tests per byte without
// borrows between them (0x2f < c < 0x3a, or 0x60 < (c | 0x20) < 0x67),
// then each byte's value and the pairs packed. 2^64 - 1 when any byte is
// not a hex digit (the caller decodes those bytes one at a time).
@total fn rq_hex8(v: u64) -> u64 {
    let hb = 0x8080808080808080;
    if (v & hb) != 0 {
        return 18446744073709551615;
    }
    let nv = v ^ 18446744073709551615;
    let dig = wsub(0xb9b9b9b9b9b9b9b9, v) & nv & wadd(v, 0x5050505050505050) & hb;
    let lo = v | 0x2020202020202020;
    let let6 = wsub(0xe6e6e6e6e6e6e6e6, lo) & (lo ^ 18446744073709551615) & wadd(lo, 0x1f1f1f1f1f1f1f1f) & hb;
    if (dig | let6) != hb {
        return 18446744073709551615;
    }
    let x = wadd(v & 0x0f0f0f0f0f0f0f0f, (let6 >> 7) * 9);
    let t = ((x << 4) | (x >> 8)) & 0x00ff00ff00ff00ff;
    t = (t | (t >> 8)) & 0x0000ffff0000ffff;
    return (t | (t >> 16)) & 0xffffffff;
}

// A JSON string "0x<hex>" at a..a+n as bytes into dst (at most max bytes,
// an odd digit count left-padded); returns the byte count, or 0xffffffff
// when it is not such a string or too long. rq_hex_digits: its digit count.
// The guards inside the loop never fire (i + 1 < d = n - 4 and o < nb <= max)
// and state those bounds for the checker.
var rq_hex_digits: u64;
@span(a, n, dst, max) @pre(n <= 268435456) fn rq_hex(a: u64, n: u64, dst: u64, max: u64) -> u64 {
    if n < 4 {
        return 4294967295;
    }
    let last = n - 1;
    if last >= n {
        return 4294967295; // never: n >= 4
    }
    if load8(a) != '"' || load8(a + last) != '"' || load8(a + 1) != '0' {
        return 4294967295;
    }
    if load8(a + 2) != 'x' && load8(a + 2) != 'X' {
        return 4294967295;
    }
    let d = n - 4;
    rq_hex_digits = d;
    let nb = (d + 1) / 2;
    if nb > max {
        return 4294967295;
    }
    let p = a + 3;
    let i = 0;
    let o = 0;
    if d % 2 == 1 {
        let v = hex_val(load8(p));
        if v > 15 || max == 0 {
            return 4294967295;
        }
        store8(dst, v);
        i = 1;
        o = 1;
    }
    // sixteen digits at a time (rq_hex8), then one pair at a time
    while i < d && d - i >= 16 && o < max && max - o >= 8 fuel 16777216 {
        // never taken (d = n - 4): states the loads' and the store's bounds
        if i > n || n - i < 19 || o > max || max - o < 8 {
            break;
        }
        let w1 = rq_hex8(load64(a + i + 3));
        let w2 = rq_hex8(load64(a + i + 11));
        if w1 > 4294967295 || w2 > 4294967295 {
            break;
        }
        store64(dst + o, w1 | (w2 << 32));
        o = o + 8;
        i = i + 16;
    }
    while i < d fuel 268435456 {
        // never taken: i and d have the same parity, and o < nb <= max
        if i + 5 >= n {
            return 4294967295; // i + 1 >= d
        }
        if o >= max {
            return 4294967295;
        }
        let h = hex_val(load8(a + i + 3));
        let l = hex_val(load8(a + i + 4));
        if h > 15 || l > 15 {
            return 4294967295;
        }
        store8(dst + o, h * 16 + l);
        o = o + 1;
        i = i + 2;
    }
    return nb;
}

// A quantity "0x.." into a u64; rq_bad = 1 when malformed or above 2^64-1.
var rq_bad: u64;
var rq_qb: [u8; 40];
@untrusted @span(a, n) @pre(n <= 268435456) fn rq_qty(a: u64, n: u64) -> u64 {
    rq_bad = 0;
    let nb = rq_hex(a, n, rq_qb, 32);
    if nb == 4294967295 || rq_hex_digits == 0 {
        rq_bad = 1;
        return 0;
    }
    let v = 0;
    let i = 0;
    while i < nb && i < 32 fuel 32 {
        if nb - i > 8 && rq_qb[i] != 0 {
            rq_bad = 1;
            return 0;
        }
        v = (v << 8) | rq_qb[i];
        i = i + 1;
    }
    return v;
}

// A quantity "0x.." as a 32-byte big-endian word at dst; 1 when malformed.
@span(a, n, dst, 32) @pre(n <= 268435456) fn rq_word(a: u64, n: u64, dst: u64) -> u64 {
    let nb = rq_hex(a, n, rq_qb, 32);
    if nb == 4294967295 || rq_hex_digits == 0 || rq_hex_digits > 64 {
        return 1;
    }
    if nb > 32 {
        return 1; // never: rq_hex returns at most its max
    }
    let off = 32 - nb;
    let k = 0;
    while k < 32 fuel 32 {
        if k >= off {
            store8(dst + k, rq_qb[k - off]);
        } else {
            store8(dst + k, 0);
        }
        k = k + 1;
    }
    return 0;
}

// Whether the raw value a..a+n is the JSON string of the literal s.
@span(a, n) @pre(n <= 268435456) fn rq_is_str(a: u64, n: u64, s: u64) -> u64 {
    if n < 2 {
        return 0;
    }
    let last = n - 1;
    if last >= n {
        return 0; // never: n >= 2
    }
    if load8(a) != '"' || load8(a + last) != '"' {
        return 0;
    }
    return rq_eq_at(a, n, 1, n - 2, s);
}
