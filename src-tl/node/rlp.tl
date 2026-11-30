// Node RLP encoder (stream encoder with fault injection). The strict decoder
// (rlp_hdr/rlp_list/rlp_str/rlp_fixed/rlp_uint/rlp_u64/rlp_bool, rd_*,
// RLP_E_*) is the shared src-tl/rlp.tl, linked ahead of this file.

@deterministic;

// A decode table full: past the shared decoder's codes (RLP_E_TRAILING 11,
// RLP_E_DEPTH 12).
const RLP_E_CAP = 13;

// Capacity limits. A fixed-size table, pool or buffer that a block (or the
// input stream) would overflow sets cap_full to the first CAP_* hit instead
// of ending the process: the caller gets an error or a sink, and the block
// is reported unavailable (ImpErr.UnavCap), never valid or invalid. Drivers clear
// cap_full before each block.
enum CapKind {
    Input = 1,     // an input line longer than the input buffer
    Pool,      // codec pool slots
    Enc,       // RLP encoder buffer
    Journal,   // state journal entries
    Accounts,  // accounts touched by one block
    Slots,     // storage slots touched by one block
}
var cap_full: u64;

@total fn cap_hit(c: CapKind) -> u64 {
    if cap_full == 0 {
        cap_full = c;
    }
    return 0;
}

// ---- encoder ----

const ENC_CAP = 33554432;
var wb: u64;    // arena address of the output buffer
// trusted: a byte cursor moved by variable lengths (each room check is
// wp + n > ENC_CAP, which the interval prover does not relate)
@capacity(ENC_CAP, trusted) var wp: u64;    // bytes written

// Fault injection for the canonicality canaries: when enc_fault = k > 0,
// the k-th header or integer the encoder writes is written in a
// non-canonical form (long form for a short length, a leading zero, a
// single byte wrapped as a string). Decoding such output must fail.
var enc_fault: u64;
var enc_nh: u64;

@total fn fault_now() -> u64 {
    enc_nh = wadd(enc_nh, 1);
    if enc_nh == enc_fault {
        return 1;
    }
    return 0;
}

@total @once fn enc_init() -> u64 {
    if wb == 0 {
        wb = nd_alloc(ENC_CAP);
    }
    wp = 0;
    return 0;
}

// Bytes [p, p + k) of the output buffer, as a span.
@trusted("wb is 0 or the ENC_CAP-byte arena block enc_init allocated (its only assignment; the arena never frees); halts on 0 and unless p + k <= ENC_CAP") @span(return, k) fn enc_at(p: u64, k: u64) -> u64 {
    if wb == 0 || k > ENC_CAP - p { exit(72); }   // (p > ENC_CAP traps; 22 tokens, under tl0c's inline budget)
    return wb + p;
}

// Copy n bytes from s to d, forward, 32 and 8 bytes at a time then the tail: safe
// when they overlap with d below s.
@span(d, n, s, n) @pre(n <= ENC_CAP) fn enc_mv(d: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    // 32 bytes read before any is written: still a forward copy when d is
    // below s
    while i < n fuel 16777216 {
        if n - i < 32 {
            break;
        }
        let a = load64(s + i);
        let b = load64(s + i + 8);
        let c = load64(s + i + 16);
        let e = load64(s + i + 24);
        store64(d + i, a);
        store64(d + i + 8, b);
        store64(d + i + 16, c);
        store64(d + i + 24, e);
        i = i + 32;
    }
    while i < n fuel 67108864 {
        if n - i < 8 {
            break;
        }
        store64(d + i, load64(s + i));
        i = i + 8;
    }
    while i < n fuel ENC_CAP {
        store8(d + i, load8(s + i));
        i = i + 1;
    }
    return 0;
}

@halts("unreviewed") fn enc_byte(b: u64) -> u64 {
    let p = wp;
    if p >= ENC_CAP {
        return cap_hit(CapKind.Enc);
    }
    if b > 255 {
        exit(72);
    }
    store8(enc_at(p, 1), b);
    wp = p + 1;
    return 0;
}

@span(a, n) fn enc_copy(a: u64, n: u64) -> u64 {
    let p = wp;
    if n > ENC_CAP || p > ENC_CAP - n {
        return cap_hit(CapKind.Enc);
    }
    enc_mv(enc_at(p, n), a, n);
    wp = p + n;
    return 0;
}

// Bytes needed for v in big-endian without leading zeros (0 for 0).
@total fn be_len(v: u64) -> Len {
    let n = 0;
    while n < 8 && v > 0 fuel 8 {
        n = n + 1;
        v = v >> 8;
    }
    return n;
}

@halts("unreviewed") fn enc_be(v: u64, n: u64) -> u64 {
    if n > 8 {
        exit(72);
    }
    while n > 0 fuel 8 {
        n = n - 1;
        enc_byte((v >> (n * 8)) & 255);
    }
    return 0;
}

// A header for a payload of len bytes (base 0x80 strings, 0xc0 lists).
@halts("unreviewed") fn enc_hdr(base: u64, len: Len) -> u64 {
    if base > 0xc0 {
        exit(72);
    }
    if fault_now() == 1 {
        let fl = be_len(len) + 1;
        enc_byte(base + 55 + fl);
        enc_byte(0);
        return enc_be(len, fl - 1);
    }
    if len <= 55 {
        return enc_byte(base + len);
    }
    let nl = be_len(len);
    enc_byte(base + 55 + nl);
    return enc_be(len, nl);
}

@total fn hdr_size(len: Len) -> u64 {
    if len <= 55 {
        return 1;
    }
    return 1 + be_len(len);
}

// An RLP string of the n bytes at a.
@span(a, n) fn enc_str(a: u64, n: u64) -> u64 {
    if n == 1 && load8(a) < 0x80 {
        if fault_now() == 1 {
            enc_byte(0x81);
        }
        return enc_byte(load8(a));
    }
    enc_hdr(0x80, n);
    return enc_copy(a, n);
}

fn enc_u64(v: u64) -> u64 {
    let f = fault_now();
    if v == 0 {
        if f == 1 {
            enc_byte(0x81);
            return enc_byte(0);
        }
        return enc_byte(0x80);
    }
    if v < 0x80 {
        if f == 1 {
            enc_byte(0x81);
        }
        return enc_byte(v);
    }
    let n = be_len(v);
    enc_byte(0x80 + n + f);
    if f == 1 {
        enc_byte(0);
    }
    return enc_be(v, n);
}

fn enc_bool(v: u64) -> u64 {
    let f = fault_now();
    if v != 0 {
        if f == 1 {
            enc_byte(0x81);
        }
        return enc_byte(1);
    }
    if f == 1 {
        enc_byte(0x81);
        return enc_byte(0);
    }
    return enc_byte(0x80);
}

// Lists: begin reserves 9 header bytes; end writes the header and moves the
// payload down over the unused part of the reservation.
fn enc_list_begin() -> u64 {
    let s = wp;
    let i = 0;
    while i < 9 fuel 9 {
        enc_byte(0);
        i = i + 1;
    }
    return s;
}

fn enc_list_end(s: u64) -> u64 {
    return enc_wrap_end(s, 0xc0);
}

// Ends a reservation from enc_list_begin as a list (0xc0) or as a string
// wrapping the bytes (0x80: typed transactions in a block body).
fn enc_wrap_end(s: u64, base: u64) -> u64 {
    let w = wp;
    if w > ENC_CAP || s > w {
        exit(72);
    }
    let ws = w - s;
    if ws < 9 {
        exit(72);
    }
    let pay = ws - 9;
    wp = s;
    enc_hdr(base, pay);
    let w2 = wp;
    if w2 < s || w2 - s > 9 {
        exit(72);
    }
    let h = w2 - s;
    // down by 9 - h bytes: dst below src, so the forward copy never reads a
    // byte it already overwrote
    enc_mv(enc_at(s + h, pay), enc_at(s + 9, pay), pay);
    wp = s + h + pay;
    return 0;
}

// 8 bytes at a time unless dst overlaps src from above (a forward byte copy
// there repeats bytes, which the word copy would not), then the rest a byte
// at a time. i is the end of the next word, so the word loop's condition is
// i <= n, which the bound walk reads as at most n trips; each word is loaded
// into a local before the store's address, which keeps it in a register.
@trusted("raw memmove: callers pass an n-byte destination and source (they may overlap)") fn mem_copy(dst: u64, src: u64, n: u64) -> u64 {
    let i = 8;
    if dst <= src || dst >= src + n {
        while i <= n fuel 67108864 {
            let w = load64(src + i - 8);
            store64(dst + i - 8, w);
            i = i + 8;
        }
    }
    i = i - 8;
    while i < n fuel 67108864 {
        store8(dst + i, load8(src + i));
        i = i + 1;
    }
    return 0;
}

