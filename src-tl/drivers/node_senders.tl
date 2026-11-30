// Sender recovery worker for the replay (scripts/node-replay/run.sh with
// SENDERS=<n>): n of these run beside the follower, each on every n-th
// "R <raw block hex>" line of the stream, and print for each one
//
//   N <hints hex> <raw block hex>
//
// hints: per tx, a status byte (0: recovered, 1: recover_sender failed or
// gave unavailable here) and the 20-byte sender recover_sender gave (zero
// unless the status is 0). drivers/node_follow.tl takes a block's senders
// from its N line instead of recovering them (import.tl imp_hint) and
// recovers every tx whose status is not 0 itself. A block that does not
// decode, or has no txs or more than MAX_TX, passes through as its R line;
// so do all other lines. Built from the follower's codec and crypto (rt,
// hex, crypto, rlp, node/rlp, codec, tempo, sig, vectors, sighash, authhash)
// by scripts/node-replay/run.sh.

// A decoded block's txs: its field 1 (import.tl B_TXS).
const SW_TXS = 1;
// MAX_TX hints of 21 bytes
const SW_HINTS = 1376256;

var sw_hints: [u8; SW_HINTS];
var w_eof: u64;

// The first newline in inb[max(from, ip) .. in_len), or IN_CAP + 1 when
// there is none.
fn w_find(from: u64) -> u64 {
    let len = in_len;
    let p = ip;
    if len > IN_CAP || p > len {
        exit(3);
    }
    let e = from;
    if e < p {
        e = p;
    }
    while e < len fuel IN_CAP {
        if inb[e] == '\n' {
            return e;
        }
        e = e + 1;
    }
    return IN_CAP + 1;
}

// Consumed input compacted away (inb[ip..in_len) moved to inb[0..)), then
// one read appended (w_eof set at EOF or on an error): how far the
// unconsumed bytes moved. A full buffer (a line of IN_CAP bytes) exits 3.
fn w_fill() -> u64 {
    let len = in_len;
    let p = ip;
    if len > IN_CAP || p > len {
        exit(3);
    }
    if p > 0 {
        let n = len - p;
        let i = 0;
        while i < n fuel IN_CAP {
            let s = p + i;
            if s >= IN_CAP {
                exit(3);
            }
            inb[i] = inb[s];
            i = i + 1;
        }
        len = n;
        in_len = n;
        ip = 0;
    }
    if len == IN_CAP {
        exit(3);
    }
    let r = vec_read(len);
    if r == 0 || r > IN_CAP - len {
        w_eof = 1;
    } else {
        in_len = len + r;
    }
    return p;
}

// inb[ip..] up to its newline (or to EOF): returns the line's end, or
// in_len + 1 at EOF with nothing left. Consumed input is compacted away so
// a stream of any length fits in inb.
fn w_line() -> u64 {
    let e = ip;
    let it = 0;
    while it < 1000000000 fuel 1000000000 {
        it = it + 1;
        let f = w_find(e);
        if f <= IN_CAP {
            return f;
        }
        let len = in_len;
        if len > IN_CAP {
            exit(3);
        }
        if w_eof == 1 {
            if ip < len {
                return len;
            }
            return len + 1;
        }
        e = wsub(len, w_fill());
    }
    exit(3);
    return 0;
}

// The R line's block, n bytes at rb (a span of RAW_CAP bytes): its N line,
// or the R line again when it does not decode or has no txs or more than
// MAX_TX.
@span(rb, RAW_CAP) @pre(n <= RAW_CAP) fn do_r(rb: u64, n: u64) -> u64 {
    pn = 1;
    codec_err = 0;
    let e = dec_field(DEC_DEP, FieldKind.Struct, S_BLOCK, 0, rb, n);
    let nt = 0;
    let t0 = 0;
    let txs = fld(0, SW_TXS);
    if e == 0 && rd_end == rb + n && txs < POOL {
        nt = pl[txs];
        t0 = pv[txs];
    }
    if nt == 0 || nt > MAX_TX {
        put('R');
        put(' ');
        put_hex(rb, n);
        put('\n');
        return 0;
    }
    let k = 0;
    while k < nt fuel MAX_TX {
        let o = k * 21;
        sw_hints[o] = 0;
        if recover_sender(wadd(t0, k), mem_sl(bufaddr(sw_hints), SW_HINTS, o + 1, 20)) != 0 {
            let i = 0;
            while i < 21 fuel 21 {
                sw_hints[o + i] = 0;
                i = i + 1;
            }
            sw_hints[o] = 1;
        }
        k = k + 1;
    }
    put('N');
    put(' ');
    put_hex(bufaddr(sw_hints), nt * 21);
    put(' ');
    put_hex(rb, n);
    put('\n');
    return 0;
}

fn main() -> u64 {
    hash_use_jit();                  // crypto/hash_jit.tl: generated keccak and sha256
    tempo_schemas();
    let rb = nd_alloc(RAW_CAP);
    raw = rb;
    tmp = nd_alloc(64);
    let it = 0;
    while it < 1000000000 fuel 1000000000 {
        it = it + 1;
        skip_sp();
        let e = w_line();
        let len = in_len;
        let p = ip;
        if len > IN_CAP {
            exit(3);
        }
        if e > len {
            break;
        }
        if p < e && inb[p] == 'R' {
            ip = p + 1;
            let n = get_hex(rb, RAW_CAP);
            ip = e;
            if n > RAW_CAP {
                exit(5);
            }
            do_r(rb, n);
        } else {
            while p < e fuel IN_CAP {
                put(inb[p]);
                p = p + 1;
            }
            ip = p;
            put('\n');
        }
        flush();
    }
    flush();
    return 0;
}

