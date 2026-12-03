// The tempoflare host ABI (README.md, "The host ABI" and "The ABI in
// detail (host branch)") as tl0: the limits, the event and action kinds,
// little-endian helpers, the action record encoder and decoder, the event
// payload decoders and encoders, the config lines, and the host's
// functions as a determinism world (tl0c/det.tl).
//
// The core is a step machine. The host writes one event into the static
// input buffer (tf_in(), TF_IN_CAP bytes) and calls tf_step(kind, len); the
// core appends action records to the static output buffer (tf_out(),
// TF_OUT_CAP bytes) and returns their length. Everything else the core
// does goes through the world below, whose functions are the wasm imports
// of module "tf": on x86 under the DST, src-tl/cf/sim.tl defines them; on
// wasm the build list links a file whose functions are those imports. The
// build list, not the source, picks the world (det.tl: "the interface swap
// Zig does at comptime done here by the build list").
//
//   tl0 function                          wasm import tf.<name>
//   tf_log(ptr, len) -> 0                 log
//   tf_now() -> ns                        now
//   tf_rand(ptr, len) -> 0                rand
//   pg_get(t, kptr, klen, vptr, vcap)     pg_get   value length, TF_NONE absent
//   pg_put(t, kptr, klen, vptr, vlen)     pg_put
//   pg_del(t, kptr, klen)                 pg_del
//   pg_sync() -> 0                        pg_sync  the commit point
//   tf_halt(code) -> 0                    halt     never returns on wasm; the
//                                                  sim returns, so a caller
//                                                  returns right after it
//
// Byte order is little-endian everywhere (wasm's own order). Every limit
// below is checked by the host; a breach traps the step (rolled back), but
// for TF_FETCH_MAX, past which the host drops the FETCH (actions are at
// most once). pg_sync may be called once per step: a second call traps.

const TF_IN_CAP = 4194304;
const TF_OUT_CAP = 4194304;
const TF_TABLES = 16;
const TF_KEY_CAP = 1024;
const TF_VAL_CAP = 1048576;
const TF_URL_CAP = 2048;
const TF_ALARM_FLOOR_MS = 1000;
const TF_ACTIONS_MAX = 4096;           // records in one step: more trap it
const TF_FETCH_MAX = 16;                // FETCHes in flight: more are dropped

const TF_NONE = 18446744073709551615;  // pg_get's -1, and "none" here
const TF_HDR = 8;                       // [u32 kind][u32 len]

// Events (tf_step's kind).
const TF_EV_TICK = 1;                   // 8 bytes: the host's clock in ns
const TF_EV_FETCHED = 2;                // [u32 status][u32 ulen][url][body]
const TF_EV_BLOB = 3;                   // [u32 found][u32 klen][key][bytes]
const TF_EV_RPC = 4;                    // a JSON-RPC request body

// FETCHED status words that are not HTTP statuses, and BLOB found words.
const TF_ST_NETERR = 0;                 // network error or timeout
const TF_ST_TOOBIG = 1;                 // body over TF_IN_CAP (body empty)
const TF_BLOB_ABSENT = 0;
const TF_BLOB_FOUND = 1;
const TF_BLOB_TOOBIG = 2;

// Actions (record kinds).
const TF_ACT_FETCH = 1;                 // url NUL body (empty body: GET)
const TF_ACT_BLOB_PUT = 2;              // key NUL bytes
const TF_ACT_BLOB_GET = 3;              // key
const TF_ACT_REPLY = 4;                 // bytes: the answer to this step's RPC
const TF_ACT_ALARM = 5;                 // u64 ns, absolute on now()'s clock
// The Validator DO's connections (src-tl/cf/peers_cf.tl): a peer's byte
// stream, one WebSocket of the host's tunnel per TCP connection.
const TF_EV_CONN_OPEN = 5;              // [u32 conn]
const TF_EV_CONN_DATA = 6;              // [u32 conn][bytes]
const TF_EV_CONN_CLOSE = 7;             // [u32 conn]
const TF_ACT_CONN_SEND = 6;             // [u32 conn][bytes]
const TF_ACT_CONN_CLOSE = 7;            // [u32 conn]

// Tables of the toy follower (src-tl/cf/toy.tl, and tests/cf/toycore.mjs's
// hand-written wasm toy, which shares 1 and 2); a table id is 0..15.
const TF_T_META = 1;                    // "h" height, "x" hash, "a" archived: le64
const TF_T_BLOCK = 2;                   // le64 n: block n's bytes
const TF_T_STASH = 4;                   // le64 n: a block that came early

world tf {
    clock: tf_now;
    rand: tf_rand;
    disk: pg_get, pg_put, pg_del, pg_sync;
    out: tf_log;
    host: tf_halt;
}

// The two static buffers the host and the core share.
var tf_inb: [u8; 4194304];              // TF_IN_CAP
// The core's action buffer: TF_OUT_CAP, or 1 MiB in a wasm-tf core (the
// Chain DO's actions are fetch requests and replies far below it).
const TF_OUT_BUF = 4194304 - TL_WASM_TF * (4194304 - 1048576);
var tf_outb: [u8; TF_OUT_BUF];
@range(TF_OUT_BUF) var tf_outn: u64;    // bytes of records written
var tf_rec: u64;                        // the open record's header, TF_NONE
var tf_over: u64;                       // the open record ran out of room

@total fn tf_in() -> u64 {
    return bufaddr(tf_inb);
}

@total fn tf_out() -> u64 {
    return bufaddr(tf_outb);
}

// ---- little-endian helpers over memory ----

@total @span(a, 4) fn tf_le32(a: u64) -> u64 {
    return load8(a) | (load8(a + 1) << 8) | (load8(a + 2) << 16) | (load8(a + 3) << 24);
}

@total @span(a, 8) fn tf_le64(a: u64) -> u64 {
    return tf_le32(a) | (tf_le32(a + 4) << 32);
}

@total @span(a, 4) fn tf_put_le32(a: u64, v: u64) -> u64 {
    store8(a, v & 255);
    store8(a + 1, (v >> 8) & 255);
    store8(a + 2, (v >> 16) & 255);
    store8(a + 3, (v >> 24) & 255);
    return 0;
}

@total @span(a, 8) fn tf_put_le64(a: u64, v: u64) -> u64 {
    tf_put_le32(a, v & 4294967295);
    tf_put_le32(a + 4, v >> 32);
    return 0;
}

// ---- the input buffer ----

@total fn tf_in8(off: u64) -> u64 {
    if off >= TF_IN_CAP {
        return 0;
    }
    return tf_inb[off];
}

@total fn tf_in_le32(off: u64) -> u64 {
    if off > TF_IN_CAP - 4 {
        return 0;
    }
    return tf_inb[off] | (tf_inb[off + 1] << 8) | (tf_inb[off + 2] << 16) | (tf_inb[off + 3] << 24);
}

@total fn tf_in_le64(off: u64) -> u64 {
    if off > TF_IN_CAP - 8 {
        return 0;
    }
    return tf_in_le32(off) | (tf_in_le32(off + 4) << 32);
}

@total fn tf_in_set8(off: u64, v: u64) -> u64 {
    if off >= TF_IN_CAP {
        return 0;
    }
    tf_inb[off] = v & 255;
    return 1;
}

@total fn tf_in_set_le32(off: u64, v: u64) -> u64 {
    if off > TF_IN_CAP - 4 {
        return 0;
    }
    tf_inb[off] = v & 255;
    tf_inb[off + 1] = (v >> 8) & 255;
    tf_inb[off + 2] = (v >> 16) & 255;
    tf_inb[off + 3] = (v >> 24) & 255;
    return 1;
}

@total fn tf_in_set_le64(off: u64, v: u64) -> u64 {
    if off > TF_IN_CAP - 8 {
        return 0;
    }
    tf_in_set_le32(off, v & 4294967295);
    tf_in_set_le32(off + 4, v >> 32);
    return 1;
}

// 1 when the n bytes at a equal the input buffer's bytes at off.
@total @span(a, n) fn tf_in_eq(off: u64, a: u64, n: u64) -> u64 {
    if off > TF_IN_CAP || n > TF_IN_CAP - off {
        return 0;
    }
    let i = 0;
    while i < n && i < TF_IN_CAP fuel TF_IN_CAP {
        if tf_in8(wadd(off, i)) != load8(a + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// The offset of the first copy of the n bytes at a in the input buffer's
// first len bytes, TF_NONE when there is none (n of 1..64).
@total @span(a, n) fn tf_in_find(len: u64, a: u64, n: u64) -> u64 {
    if len > TF_IN_CAP || n == 0 || n > 64 || n > len {
        return TF_NONE;
    }
    let i = 0;
    while i <= len - n && i < TF_IN_CAP fuel TF_IN_CAP {
        if tf_in_eq(i, a, n) == 1 {
            return i;
        }
        i = i + 1;
    }
    return TF_NONE;
}

// The decimal number in the input buffer's bytes [off, end): TF_NONE when
// a byte is not a digit, it is empty, or it has more than 19 digits.
@total fn tf_in_dec(off: u64, end: u64) -> u64 {
    if end <= off || end > TF_IN_CAP || end - off > 19 {
        return TF_NONE;
    }
    let n = end - off;
    let v = 0;
    let k = 0;
    while k < n && k < 19 fuel 19 {
        let c = tf_in8(wadd(off, k));
        if c < '0' || c > '9' {
            return TF_NONE;
        }
        v = wadd(wmul(v, 10), c - '0');
        k = k + 1;
    }
    return v;
}

// ---- event payloads (the host writes them; the core reads them) ----

// TICK: the clock in ns, TF_NONE when the payload is not 8 bytes.
@total fn tf_ev_tick_ns(len: u64) -> u64 {
    if len != 8 {
        return TF_NONE;
    }
    return tf_in_le64(0);
}

// FETCHED and BLOB share a shape: [u32 word][u32 n][n bytes][rest]. The
// word is the status (FETCHED) or found (BLOB); the n bytes are the url or
// the key. 1 when a payload of len bytes has that shape with n at most cap.
@total fn tf_ev_shape(len: u64, cap: u64) -> u64 {
    if len < 8 || len > TF_IN_CAP {
        return 0;
    }
    let n = tf_in_le32(4);
    if n > cap || n > len - 8 {
        return 0;
    }
    return 1;
}

@total fn tf_ev_fetched_ok(len: u64) -> u64 {
    return tf_ev_shape(len, TF_URL_CAP);
}

@total fn tf_ev_blob_ok(len: u64) -> u64 {
    if tf_ev_shape(len, TF_KEY_CAP) == 0 {
        return 0;
    }
    return tf_in_le32(0) <= TF_BLOB_TOOBIG;
}

// The fields of a payload tf_ev_shape accepted: the word, the name's
// length (it starts at 8), and the rest's offset and length.
@total fn tf_ev_word(len: u64) -> u64 {
    return tf_in_le32(0);
}

@total fn tf_ev_nlen(len: u64) -> u64 {
    return tf_in_le32(4);
}

@total fn tf_ev_body_off(len: u64) -> u64 {
    return wadd(8, tf_in_le32(4));
}

@total fn tf_ev_body_len(len: u64) -> u64 {
    let b = tf_ev_body_off(len);
    if b > len {
        return 0;
    }
    return len - b;
}

// Host side: the header of a FETCHED or BLOB payload whose name is the n
// bytes at a. Returns the offset where the rest goes, TF_NONE when the name
// is over TF_URL_CAP.
@total @span(a, n) fn tf_ev_put_head(word: u64, a: u64, n: u64) -> u64 {
    if n > TF_URL_CAP {
        return TF_NONE;
    }
    tf_in_set_le32(0, word);
    tf_in_set_le32(4, n);
    let i = 0;
    while i < n fuel TF_URL_CAP {
        tf_in_set8(8 + i, load8(a + i));
        i = i + 1;
    }
    return 8 + n;
}

// ---- config: key=value lines at tf_in() ----

// The offset of the value of the key that is the n bytes at k, in a config
// of len bytes: TF_NONE when no line has it.
@total @span(k, n) fn tf_cfg_find(len: u64, k: u64, n: u64) -> u64 {
    if len > TF_IN_CAP || n == 0 || n > len {
        return TF_NONE;
    }
    let ln = 0;
    let it = 0;
    while ln < len && it < TF_IN_CAP fuel TF_IN_CAP {
        it = it + 1;
        if n < len - ln && tf_in_eq(ln, k, n) == 1 && tf_in8(ln + n) == '=' {
            return ln + n + 1;
        }
        // the next line
        let e = tf_cfg_end(ln, len);
        if e >= len {
            return TF_NONE;
        }
        ln = e + 1;
    }
    return TF_NONE;
}

// The end of the line that starts at off: the offset of its newline, or len.
@total fn tf_cfg_end(off: u64, len: u64) -> u64 {
    if len > TF_IN_CAP {
        return len;
    }
    let i = off;
    while i < len && i < TF_IN_CAP fuel TF_IN_CAP {
        if tf_inb[i] == 10 {
            return i;
        }
        i = i + 1;
    }
    return len;
}

// The key's decimal value, d when the key is absent, TF_NONE when its
// value is not a number.
@total @span(k, n) fn tf_cfg_num(len: u64, k: u64, n: u64, d: u64) -> u64 {
    let v = tf_cfg_find(len, k, n);
    if v == TF_NONE {
        return d;
    }
    let e = tf_cfg_end(v, len);
    return tf_in_dec(v, e);
}

// ---- action records (the core writes them) ----

@total fn tf_out_reset() -> u64 {
    tf_outn = 0;
    tf_rec = TF_NONE;
    tf_over = 0;
    return 0;
}

@total fn tf_out_len() -> u64 {
    return tf_outn;
}

// Opens a record of the kind: 1, or 0 when one is open, the kind is not an
// action, or the header does not fit.
@total fn tf_rec_open(kind: u64) -> u64 {
    if tf_rec != TF_NONE || kind < TF_ACT_FETCH || kind > TF_ACT_CONN_CLOSE {
        return 0;
    }
    let n = tf_outn;
    if n > TF_OUT_BUF - TF_HDR {
        return 0;
    }
    tf_outb[n] = kind;
    tf_outb[n + 1] = 0;
    tf_outb[n + 2] = 0;
    tf_outb[n + 3] = 0;
    tf_outb[n + 4] = 0;
    tf_outb[n + 5] = 0;
    tf_outb[n + 6] = 0;
    tf_outb[n + 7] = 0;
    tf_rec = n;
    tf_over = 0;
    tf_outn = n + TF_HDR;
    return 1;
}

// Appends a byte to the open record: 1, or 0 (and the record is marked
// over, so tf_rec_close drops it) when none is open or it is full.
@total fn tf_rec_u8(v: u64) -> u64 {
    if tf_rec == TF_NONE || tf_over == 1 {
        return 0;
    }
    let n = tf_outn;
    if n >= TF_OUT_BUF {
        tf_over = 1;
        return 0;
    }
    tf_outb[n] = v & 255;
    tf_outn = n + 1;
    return 1;
}

@total @span(a, n) fn tf_rec_mem(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < TF_OUT_BUF fuel TF_OUT_BUF {
        if tf_rec_u8(load8(a + i)) == 0 {
            return 0;
        }
        i = i + 1;
    }
    return tf_over == 0;
}

// Appends the input buffer's bytes [off, off + n).
@total fn tf_rec_in(off: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < TF_IN_CAP fuel TF_IN_CAP {
        if tf_rec_u8(tf_in8(wadd(off, i))) == 0 {
            return 0;
        }
        i = i + 1;
    }
    return tf_over == 0;
}

var tf_digits: [u8; 20];

@total fn tf_rec_dec(v: u64) -> u64 {
    let n = 0;
    let x = v;
    while n < 20 fuel 20 {
        tf_digits[19 - n] = '0' + x % 10;
        n = n + 1;
        x = x / 10;
        if x == 0 {
            break;
        }
    }
    if n > 20 {
        return 0;
    }
    let i = 20 - n;
    while i < 20 fuel 20 {
        tf_rec_u8(tf_digits[i]);
        i = i + 1;
    }
    return tf_over == 0;
}

// "0x" and v in lowercase hex without leading zeros (0x0 for 0), as
// tests/cf/toycore.mjs writes quantities.
@total fn tf_rec_hex(v: u64) -> u64 {
    tf_rec_u8('0');
    tf_rec_u8('x');
    let sh = 64;
    let lead = 1;
    while sh >= 4 fuel 16 {
        sh = sh - 4;
        let d = (v >> sh) & 15;
        if d != 0 || sh == 0 {
            lead = 0;
        }
        if lead == 0 {
            if d < 10 {
                tf_rec_u8('0' + d);
            } else {
                tf_rec_u8('a' + d - 10);
            }
        }
    }
    return tf_over == 0;
}

@total fn tf_rec_le64(v: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        tf_rec_u8((v >> (8 * i)) & 255);
        i = i + 1;
    }
    return tf_over == 0;
}

// Closes the open record: writes its length and returns 1; a record that
// ran out of room is dropped whole (the buffer is back where it was before
// tf_rec_open) and 0 returned.
@total fn tf_rec_close() -> u64 {
    let h = tf_rec;
    if h == TF_NONE || h > TF_OUT_BUF - TF_HDR {
        tf_rec = TF_NONE;
        return 0;
    }
    tf_rec = TF_NONE;
    let e = tf_outn;
    let b = h + TF_HDR;
    if tf_over == 1 || e < b {
        tf_outn = h;
        tf_over = 0;
        return 0;
    }
    let n = e - b;
    tf_outb[h + 4] = n & 255;
    tf_outb[h + 5] = (n >> 8) & 255;
    tf_outb[h + 6] = (n >> 16) & 255;
    tf_outb[h + 7] = (n >> 24) & 255;
    return 1;
}

// One ALARM record at t ns.
@total fn tf_emit_alarm(t: u64) -> u64 {
    if tf_rec_open(TF_ACT_ALARM) == 0 {
        return 0;
    }
    tf_rec_le64(t);
    return tf_rec_close();
}

// ---- action records (the host reads them) ----

@total fn tf_out8(off: u64) -> u64 {
    if off >= TF_OUT_BUF {
        return 0;
    }
    return tf_outb[off];
}

@total fn tf_out_le32(off: u64) -> u64 {
    if off > TF_OUT_BUF - 4 {
        return 0;
    }
    return tf_outb[off] | (tf_outb[off + 1] << 8) | (tf_outb[off + 2] << 16) | (tf_outb[off + 3] << 24);
}

@total fn tf_out_le64(off: u64) -> u64 {
    if off > TF_OUT_BUF - 8 {
        return 0;
    }
    return tf_out_le32(off) | (tf_out_le32(off + 4) << 32);
}

@total fn tf_rec_kind(off: u64) -> u64 {
    return tf_out_le32(off);
}

@total fn tf_rec_len(off: u64) -> u64 {
    return tf_out_le32(wadd(off, 4));
}

// The offset of the first NUL in the record at off's bytes (relative to
// them), TF_NONE when there is none.
@total fn tf_rec_nul(off: u64) -> u64 {
    let n = tf_rec_len(off);
    let b = wadd(off, TF_HDR);
    if b > TF_OUT_BUF || n > TF_OUT_BUF - b {
        return TF_NONE;
    }
    let i = 0;
    while i < n && i < TF_OUT_BUF fuel TF_OUT_BUF {
        if tf_out8(b + i) == 0 {
            return i;
        }
        i = i + 1;
    }
    return TF_NONE;
}

// The end of the record at off in the first total bytes of the out buffer,
// TF_NONE when the record is malformed: a header or bytes past total, an
// unknown kind, or bytes that break its kind's shape and limits.
@total fn tf_rec_next(off: u64, total: u64) -> u64 {
    if total > TF_OUT_BUF || off > total {
        return TF_NONE;
    }
    let room = total - off;
    if room < TF_HDR {
        return TF_NONE;
    }
    room = room - TF_HDR;
    let k = tf_rec_kind(off);
    let n = tf_rec_len(off);
    if n > room {
        return TF_NONE;
    }
    if k == TF_ACT_FETCH {
        let u = tf_rec_nul(off);
        if u == TF_NONE || u == 0 || u > TF_URL_CAP {
            return TF_NONE;
        }
    } else if k == TF_ACT_BLOB_PUT {
        let u = tf_rec_nul(off);
        if u == TF_NONE || u == 0 || u > TF_KEY_CAP {
            return TF_NONE;
        }
        if u >= n {
            return TF_NONE;
        }
        // the value is the n - u - 1 bytes after the NUL
        if n - u > TF_VAL_CAP + 1 {
            return TF_NONE;
        }
    } else if k == TF_ACT_BLOB_GET {
        if n == 0 || n > TF_KEY_CAP {
            return TF_NONE;
        }
    } else if k == TF_ACT_REPLY {
        // any bytes
    } else if k == TF_ACT_ALARM {
        if n != 8 {
            return TF_NONE;
        }
    } else {
        return TF_NONE;
    }
    return off + TF_HDR + n;
}

// The number of records in the first total bytes, TF_NONE when a record is
// malformed or total is over TF_OUT_BUF.
@total fn tf_acts_count(total: u64) -> u64 {
    if total > TF_OUT_BUF {
        return TF_NONE;
    }
    let off = 0;
    let c = 0;
    while off < total && c < 524288 fuel 524288 {
        let e = tf_rec_next(off, total);
        if e == TF_NONE || e <= off {
            return TF_NONE;
        }
        off = e;
        c = c + 1;
    }
    if off != total {
        return TF_NONE;
    }
    return c;
}

@deterministic;
@kinds("the host ABI's wire numbers: event and action kinds compared as the u32s the host reads and writes");
