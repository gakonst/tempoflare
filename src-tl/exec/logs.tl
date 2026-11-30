// tl-exec logs.tl: the logs a transaction emits (state tests' post logs
// hash; node receipts). Prefix lg_.
//   lg_reset()                       before each transaction
//   lg_add(addr_w, ntop, data, n)    at LOG0..LOG4 (evm.tl): topics are the
//                                    stack words ev_a(2) .. ev_a(1 + ntop)
//   lg_emit(addr_w, ntop, topics, tn, data, n)
//                                    a log from tl code inside a transaction
//                                    (Tempo precompiles, fee hooks): topics =
//                                    ntop 32-byte big-endian words at topics
//                                    (tn = 32 * ntop bytes);
//                                    reverted like an EVM log
//   lg_append(addr_w, ntop, topics, tn, data, n)
//                                    the same, outside any transaction (after
//                                    tx_run, e.g. a node's fee Transfer log):
//                                    never dropped until lg_reset
//   lg_sync()                        before sx_tx_end clears the journal (tx.tl)
// Reading the transaction's logs (after tx_run):
//   lg_count()                       logs kept
//   lg_addr(k) -> 20 bytes   lg_ntop(k)   lg_topic(k, t) -> 32 bytes BE
//   lg_data(k) -> addr       lg_dlen(k)
//   lg_rlp() -> len                  rlp([[addr, [topics], data], ...]) at lg_o()
//                                    (valid until the next lg_rlp / lg_hash)
//   lg_item_rlp(k, out, cap) -> len  one log's RLP at out (receipts)
//   lg_hash(out32)                   keccak256(lg_rlp bytes)
// Reverts: each journaled log pushes a journal entry of its own kind (JrKind.Log,
// which jr_revert ignores) naming the log, so a log survives exactly while
// that entry is still in the journal: below jr_n and not overwritten by
// entries pushed after a revert (kind JrKind.Log and index k at its slot).
// lg_sync() (also run at every add, so survivors stay a prefix) drops
// reverted logs; an lg_append log (jpos LG_KEEP) always survives. Records
// live in an mmap'd heap: per log
//   jpos, ntop, dlen (3 words), addr (20 bytes), topics (32 * ntop), data.

@deterministic;

const LG_MAX = 1048576;       // logs per transaction
// record bytes (mmap'd, touched on use); 64 MiB in wasm's static memory
const LG_HEAP = 1073741824 - TL_WASM * (1073741824 - 67108864);
const LG_HEAPW = LG_HEAP / 8;  // words
const LG_RTOP = LG_HEAP - 24;  // past it no record header fits
const LG_KEEP = 0xffffffffffffffff;   // jpos of an lg_append log

var lg_ready: u64;
@capacity(LG_MAX, fatal) var lg_n: u64;
@range(140737488355328) var lg_tab: u64;    // record offsets, LG_MAX + 1 words
@range(140737488355328) var lg_heap: u64;
var lg_hp: u64;     // bytes used
@range(140737488355328) var lg_out: u64;    // RLP output buffer (mmap'd)

const LG_TOP = 140737488355328;   // 2^47: every mapping lies below it

@once fn lg_init() -> u64 {
    if lg_ready == 0 {
        lg_ready = 1;
        let t = tr_mmap(8 * (LG_MAX + 1));
        let h = tr_mmap(LG_HEAP);
        let o = tr_mmap(LG_HEAP);
        if t >= LG_TOP { rt_fatal(93); return 0; }
        if h >= LG_TOP { rt_fatal(93); return 0; }
        if o >= LG_TOP { rt_fatal(93); return 0; }
        lg_tab = t;
        lg_heap = h;
        lg_out = o;
    }
    return 0;
}


// lg_heap and lg_tab through these: both stay 0 until lg_init maps them (its
// only assignments), so a call before it halts instead of reaching address 0.
const LG_TABB = 8388616;      // 8 * (LG_MAX + 1): lg_tab's bytes
@trusted("lg_heap is 0 or the LG_HEAP-byte mapping lg_init made (its only assignment); halts on 0") @span(return, LG_HEAP) fn lg_h() -> u64 {
    if lg_heap == 0 { rt_fatal(93); return 0; }
    return lg_heap;
}

@trusted("lg_tab is 0 or the LG_TABB-byte mapping lg_init made (its only assignment); halts on 0") @span(return, LG_TABB) fn lg_t() -> u64 {
    if lg_tab == 0 { rt_fatal(93); return 0; }
    return lg_tab;
}
// Heap bytes and words by offset.
@halts("unreviewed") fn lg_hb(off: Off) -> u64 {
    if off >= LG_HEAP { rt_fatal(93); return 0; }
    return span_ld8(lg_h(), LG_HEAP, off);
}

@halts("unreviewed") fn lg_sb(off: Off, v: u64) -> u64 {
    if off >= LG_HEAP { rt_fatal(93); return 0; }
    if v > 255 { rt_fatal(93); return 0; }
    span_st8(lg_h(), LG_HEAP, off, v);
    return 0;
}

@halts("unreviewed") fn lg_sw(off: Off, v: u64) -> u64 {
    let w = off / 8;
    if w >= LG_HEAPW { rt_fatal(93); return 0; }
    span_st64(lg_h(), LG_HEAPW, w, v);
    return 0;
}

// Byte off of the cap bytes at out.
@halts("unreviewed") @span(out, cap) fn lg_w8(out: u64, cap: u64, off: Off, v: u64) -> u64 {
    if off >= cap { rt_fatal(93); return 0; }
    if v > 255 { rt_fatal(93); return 0; }
    span_st8(out, cap, off, v);
    return 0;
}

// out[off..off + n] = the heap's bytes [h..h + n], 8 at a time: one bounds
// check for the whole run instead of one per byte (lg_w8 / lg_hb).
@trusted("passes out + off and lg_h() + h, n bytes each, inside the checked ranges: off + n <= cap and h + n <= LG_HEAP") @span(out, cap) fn lg_cp(out: u64, cap: u64, off: Off, h: u64, n: u64) -> u64 {
    if n > cap || off > cap - n { rt_fatal(93); return 0; }
    if n > LG_HEAP || h > LG_HEAP - n { rt_fatal(93); return 0; }
    return ex_copy_s(out + off, lg_h() + h, n);
}

@total fn lg_reset() -> u64 {
    lg_n = 0;
    lg_hp = 0;
    return 0;
}

@total fn lg_count() -> u64 {
    return lg_n;
}

@halts("unreviewed") fn lg_sync() -> u64 {
    let n = lg_n;
    let c = 0;
    while c < LG_MAX fuel LG_MAX {
        if n == 0 { break; }
        if n > LG_MAX { rt_fatal(93); return 0; }
        let o = span_ld64(lg_t(), LG_MAX + 1, n - 1);
        if o >= LG_HEAP { rt_fatal(93); return 0; }
        let j = span_ld64(lg_h(), LG_HEAPW, o / 8);
        if j == LG_KEEP {
            break;
        }
        let jn = jr_n;
        if j < jn && j < SX_JMAX {
            if jr_k[j] == JrKind.Log && jr_a[j] == n - 1 {
                break;
            }
        }
        n = n - 1;
        lg_n = n;
        lg_hp = span_ld64(lg_t(), LG_MAX + 1, n);
        c = c + 1;
    }
    return 0;
}

// Word j (little-endian limb) of stack topic t: the stack word ev_a(2 + t).
@trusted("cf_stk is 0 or ev_frame_enter's stack base, with 32 * 2048 bytes above it (EV_STKB); halts on cf_stk == 0, t >= 4, j >= 4 or unless 3 + t <= cf_sp <= 1024, so ev_a(2 + t) = cf_stk + 32 * (cf_sp - 3 - t) is a 32-byte slot of that stack") fn lg_stkw(t: u64, j: u64) -> u64 {
    if t >= 4 { rt_fatal(93); return 0; }
    if j >= 4 { rt_fatal(93); return 0; }
    if cf_stk == 0 || cf_sp < 3 + t || cf_sp > 1024 { rt_fatal(93); return 0; }
    return span_ld64(ev_a(2 + t), 4, j);
}

// A log's record in three steps: lg_head (journal entry, header, address;
// returns the record's heap offset), its ntop topics written by the caller
// from the stack (lg_add) or a buffer (lg_emit / lg_append), then lg_tail
// (data, trace, publish). jpos is LG_KEEP or journaled.
@span(addr_w, 32) fn lg_head(addr_w: u64, ntop: u64, n: u64, keep: u64) -> u64 {
    lg_sync();
    let hp = lg_hp;
    let ln = lg_n;
    if ntop > 4 { rt_fatal(93); return 0; }
    if lg_n == LG_MAX { rt_fatal(93); return 0; }
    if hp >= LG_HEAP { rt_fatal(93); return 0; }
    if n >= LG_HEAP { rt_fatal(93); return 0; }
    if hp + 24 + 20 + 32 * ntop + n + 8 > LG_HEAP { rt_fatal(93); return 0; }
    let jpos = LG_KEEP;
    if keep == 0 {
        jpos = jr_n;
        jr_push(JrKind.Log, ln, 0);
    }
    span_st64(lg_t(), LG_MAX + 1, ln, hp);
    lg_sw(hp, jpos);
    lg_sw(hp + 8, ntop);
    lg_sw(hp + 16, n);
    let i = 0;
    while i < 20 fuel 20 {
        // address word: little-endian limbs, byte 19 - i of the 20
        let b = 19 - i;
        lg_sb(hp + 24 + i, (span_ld64(addr_w, 4, b / 8) >> ((b % 8) * 8)) & 255);
        i = i + 1;
    }
    return hp;
}

// The record at heap offset hp, len bytes, as a span (trace.tl tr_log).
@trusted("hp + len <= LG_HEAP, checked: the record lies inside lg_h()'s LG_HEAP bytes; halts otherwise") @span(return, len) fn lg_rp(hp: u64, len: Len) -> u64 {
    if len > LG_HEAP || hp > LG_HEAP - len { rt_fatal(93); return 0; }
    return lg_h() + hp;
}

// Data and publish for the record lg_head began at hp (log index lg_n).
@span(data, n) fn lg_tail(hp: u64, ntop: u64, data: u64, n: u64, keep: u64) -> u64 {
    let ln = lg_n;
    if ntop > 4 { rt_fatal(93); return 0; }
    if n >= LG_HEAP { rt_fatal(93); return 0; }
    if hp + 24 + 20 + 32 * ntop + n + 8 > LG_HEAP { rt_fatal(93); return 0; }
    let d = hp + 44 + 32 * ntop;
    let i = 0;
    while i < n fuel 4294967296 {
        lg_sb(d + i, span_ld8(data, n, i));
        i = i + 1;
    }
    if tr_on == 1 && keep == 0 {
        let rl = 44 + 32 * ntop + n;
        tr_log(ln, lg_rp(hp, rl), rl);    // trace.tl
    }
    let e = (d + n + 7) / 8 * 8;
    if lg_n >= LG_MAX { rt_fatal(93); return 0; }
    lg_n = lg_n + 1;
    lg_hp = e;
    span_st64(lg_t(), LG_MAX + 1, lg_n, e);
    return 0;
}

// Topics from the buffer topics (ntop 32-byte big-endian words) into the
// record at hp; tn = 32 * ntop bytes.
@span(topics, tn) fn lg_btop(hp: u64, ntop: u64, topics: u64, tn: u64) -> u64 {
    if ntop > 4 { rt_fatal(93); return 0; }
    if tn != 32 * ntop { rt_fatal(93); return 0; }
    let t = 0;
    while t < ntop fuel 4 {
        let q = hp + 44 + 32 * t;
        let i = 0;
        while i < 32 fuel 32 {
            let s = 32 * t + i;
            if s >= tn { rt_fatal(93); return 0; }
            lg_sb(q + i, span_ld8(topics, tn, s));
            i = i + 1;
        }
        t = t + 1;
    }
    return 0;
}

@span(addr_w, 32, data, n) fn lg_add(addr_w: u64, ntop: u64, data: u64, n: u64) -> u64 {
    let hp = lg_head(addr_w, ntop, n, 0);
    if ntop > 4 { rt_fatal(93); return 0; }
    let t = 0;
    while t < ntop fuel 4 {
        let q = hp + 44 + 32 * t;
        let i = 0;
        while i < 32 fuel 32 {
            let b = 31 - i;
            lg_sb(q + i, (lg_stkw(t, b / 8) >> ((b % 8) * 8)) & 255);
            i = i + 1;
        }
        t = t + 1;
    }
    return lg_tail(hp, ntop, data, n, 0);
}

@span(addr_w, 32, topics, tn, data, n) fn lg_emit(addr_w: u64, ntop: u64, topics: u64, tn: u64, data: u64, n: u64) -> u64 {
    let hp = lg_head(addr_w, ntop, n, 0);
    lg_btop(hp, ntop, topics, tn);
    return lg_tail(hp, ntop, data, n, 0);
}

@span(addr_w, 32, topics, tn, data, n) fn lg_append(addr_w: u64, ntop: u64, topics: u64, tn: u64, data: u64, n: u64) -> u64 {
    let hp = lg_head(addr_w, ntop, n, 1);
    lg_btop(hp, ntop, topics, tn);
    return lg_tail(hp, ntop, data, n, 1);
}

// Heap offset of log k's record.
@halts("unreviewed") fn lg_ro(k: u64) -> u64 {
    if k > LG_MAX { rt_fatal(93); return 0; }
    let o = span_ld64(lg_t(), LG_MAX + 1, k);
    if o >= LG_RTOP { rt_fatal(93); return 0; }
    return o;
}

// The record's 20-byte address at +24 (lg_head reserved the whole record, so
// a real one always ends inside the heap).
@halts("unreviewed") @span(return, 20) fn lg_addr(k: u64) -> u64 {
    let o = lg_ro(k);
    if o > LG_HEAP - 44 { rt_fatal(93); return lg_h(); }
    return lg_h() + o + 24;
}

@halts("unreviewed") @pre(k <= LG_MAX) fn lg_ntop(k: u64) -> u64 {
    let o = span_ld64(lg_t(), LG_MAX + 1, k);
    if o >= LG_RTOP { rt_fatal(93); return 0; }
    let w = o / 8;
    return span_ld64(lg_h(), LG_HEAPW, w + 1);
}

// Topic t's 32 bytes at +44 + 32t (inside the heap for a real record).
@halts("unreviewed") @span(return, 32) fn lg_topic(k: u64, t: u64) -> u64 {
    let o = lg_ro(k);
    if t >= 4 { rt_fatal(93); return lg_h(); }
    let e = o + 44 + 32 * t;
    if e > LG_HEAP - 32 { rt_fatal(93); return lg_h(); }
    return lg_h() + e;
}

@halts("unreviewed") @pre(k <= LG_MAX) fn lg_dlen(k: u64) -> u64 {
    let o = span_ld64(lg_t(), LG_MAX + 1, k);
    if o >= LG_RTOP { rt_fatal(93); return 0; }
    let w = o / 8;
    return span_ld64(lg_h(), LG_HEAPW, w + 2);
}

@halts("unreviewed") fn lg_data(k: u64) -> u64 {
    let o = lg_ro(k);
    if o >= LG_RTOP { rt_fatal(93); return 0; }
    let ntop = span_ld64(lg_h(), LG_HEAPW, o / 8 + 1);
    if ntop > 4 { rt_fatal(93); return 0; }
    return lg_h() + o + 44 + 32 * ntop;
}

// RLP header length for a payload of len bytes (list or string > 55 / not).
@total fn lg_hlen(len: Len) -> u64 {
    if len < 56 {
        return 1;
    }
    // 1 + the bytes of len
    if len < 0x100 {
        return 2;
    }
    if len < 0x10000 {
        return 3;
    }
    if len < 0x1000000 {
        return 4;
    }
    if len < 0x100000000 {
        return 5;
    }
    if len < 0x10000000000 {
        return 6;
    }
    if len < 0x1000000000000 {
        return 7;
    }
    if len < 0x100000000000000 {
        return 8;
    }
    return 9;
}

// Writes an RLP header (base 0x80 string, 0xc0 list) at out; returns its length.
// base is 0x80 or 0xc0; the header is at most 9 bytes.
@halts("unreviewed") @pre(base <= 0xc0) @span(out, 9) fn lg_hdr(out: u64, base: u64, len: Len) -> u64 {
    if len < 56 {
        span_st8(out, 9, 0, base + len);
        return 1;
    }
    let h = lg_hlen(len);
    if h < 2 { rt_fatal(93); return 0; }
    if h > 9 { rt_fatal(93); return 0; }
    let k = h - 1;
    span_st8(out, 9, 0, base + 55 + k);
    // big-endian: byte 1 + i is len >> 8 * s, s = k - 1 - i
    let i = 0;
    let s = k - 1;
    while i < k fuel 8 {
        if i >= 8 { rt_fatal(93); return 0; }
        if s >= 8 { rt_fatal(93); return 0; }
        span_st8(out, 9, 1 + i, (len >> (8 * s)) & 255);
        if s > 0 {
            s = s - 1;
        }
        i = i + 1;
    }
    return 1 + k;
}

// lg_hdr at byte off of the cap bytes at out; returns its length.
@halts("unreviewed") @pre(base <= 0xc0) @span(out, cap) fn lg_hdr_at(out: u64, cap: u64, off: Off, base: u64, len: Len) -> u64 {
    if cap > LG_HEAP { rt_fatal(93); return 0; }
    if off >= cap { rt_fatal(93); return 0; }
    if len < 56 {
        lg_w8(out, cap, off, base + len);
        return 1;
    }
    let h = lg_hlen(len);
    if h < 2 { rt_fatal(93); return 0; }
    if h > 9 { rt_fatal(93); return 0; }
    let k = h - 1;
    lg_w8(out, cap, off, base + 55 + k);
    let i = 0;
    let s = k - 1;
    while i < k fuel 8 {
        if i >= 8 { rt_fatal(93); return 0; }
        if s >= 8 { rt_fatal(93); return 0; }
        lg_w8(out, cap, off + 1 + i, (len >> (8 * s)) & 255);
        if s > 0 {
            s = s - 1;
        }
        i = i + 1;
    }
    return 1 + k;
}

// Payload length of log k's list.
@halts("unreviewed") @pre(k <= LG_MAX) fn lg_plen(k: u64) -> u64 {
    let o = span_ld64(lg_t(), LG_MAX + 1, k);
    if o >= LG_RTOP { rt_fatal(93); return 0; }
    let w = o / 8;
    let ntop = span_ld64(lg_h(), LG_HEAPW, w + 1);
    let n = span_ld64(lg_h(), LG_HEAPW, w + 2);
    if ntop > 4 { rt_fatal(93); return 0; }
    if n >= LG_HEAP { rt_fatal(93); return 0; }
    let tp = 33 * ntop;
    let th = lg_hlen(tp);
    if th > 9 { rt_fatal(93); return 0; }
    // the data string: one byte below 0x80 is itself
    let d = o + 44 + 32 * ntop;
    if d >= LG_HEAP { rt_fatal(93); return 0; }
    if n == 1 {
        if span_ld8(lg_h(), LG_HEAP, d) < 128 {
            return 21 + th + tp + 1;
        }
    }
    let sh = lg_hlen(n);
    if sh > 9 { rt_fatal(93); return 0; }
    return 21 + th + tp + sh + n;
}

// Log k's RLP list at byte off0 of the cap bytes at out; returns its length.
@span(out, cap) fn lg_item_at(k: u64, out: u64, cap: u64, off0: u64) -> u64 {
    if cap > LG_HEAP { rt_fatal(93); return 0; }
    if off0 >= cap { rt_fatal(93); return 0; }
    let o = lg_ro(k);
    if o >= LG_RTOP { rt_fatal(93); return 0; }
    let w = o / 8;
    let ntop = span_ld64(lg_h(), LG_HEAPW, w + 1);
    let n = span_ld64(lg_h(), LG_HEAPW, w + 2);
    if ntop > 4 { rt_fatal(93); return 0; }
    if n >= LG_HEAP { rt_fatal(93); return 0; }
    let len = lg_hdr_at(out, cap, off0, 0xc0, lg_plen(k));
    if len > 9 { rt_fatal(93); return 0; }
    lg_w8(out, cap, off0 + len, 0x80 + 20);
    lg_cp(out, cap, off0 + len + 1, o + 24, 20);
    len = len + 21;
    let h = lg_hdr_at(out, cap, off0 + len, 0xc0, 33 * ntop);
    if h > 9 { rt_fatal(93); return 0; }
    len = len + h;
    let t = 0;
    while t < ntop fuel 4 {
        let q = off0 + len + 33 * t;
        lg_w8(out, cap, q, 0x80 + 32);
        lg_cp(out, cap, q + 1, o + 44 + 32 * t, 32);
        t = t + 1;
    }
    len = len + 33 * ntop;
    let d = o + 44 + 32 * ntop;
    if n == 1 && lg_hb(d) < 128 {
        lg_w8(out, cap, off0 + len, lg_hb(d));
        len = len + 1;
    } else {
        h = lg_hdr_at(out, cap, off0 + len, 0x80, n);
        if h > 9 { rt_fatal(93); return 0; }
        len = len + h;
        lg_cp(out, cap, off0 + len, d, n);
        len = len + n;
    }
    return len;
}

// Log k's RLP list at out, cap bytes (room for it: lg_hlen(lg_plen(k)) +
// lg_plen(k) bytes, else a halt); returns its length.
@span(out, cap) fn lg_item_rlp(k: u64, out: u64, cap: u64) -> u64 {
    if k > LG_MAX { rt_fatal(93); return 0; }
    let pl = lg_plen(k);
    if pl >= LG_HEAP { rt_fatal(93); return 0; }
    let hl = lg_hlen(pl);
    if hl > 9 { rt_fatal(93); return 0; }
    if hl + pl > cap { rt_fatal(93); return 0; }
    return lg_item_at(k, out, cap, 0);
}

@trusted("lg_out is 0 or the LG_HEAP-byte mapping lg_init made (its only assignment); halts on 0") @span(return, LG_HEAP) fn lg_o() -> u64 {
    if lg_out == 0 { rt_fatal(93); return 0; }
    return lg_out;
}

// rlp(list of logs) at lg_out; returns its length.
fn lg_rlp() -> u64 {
    let total = 0;
    let k = 0;
    while k < lg_n fuel LG_MAX {
        let pl = lg_plen(k);
        if pl >= LG_HEAP { rt_fatal(93); return 0; }
        let hl = lg_hlen(pl);
        if hl > 9 { rt_fatal(93); return 0; }
        if total >= LG_HEAP { rt_fatal(93); return 0; }
        total = total + hl + pl;
        k = k + 1;
    }
    let off = lg_hdr_at(lg_o(), LG_HEAP, 0, 0xc0, total);
    k = 0;
    while k < lg_n fuel LG_MAX {
        if off >= LG_HEAP { rt_fatal(93); return 0; }
        let m = lg_item_at(k, lg_o(), LG_HEAP, off);
        if m >= LG_HEAP { rt_fatal(93); return 0; }
        off = off + m;
        k = k + 1;
    }
    return off;
}

fn lg_hash(out32: u64) -> u64 {
    let n = lg_rlp();
    keccak256(lg_out, n, out32);
    return 0;
}
