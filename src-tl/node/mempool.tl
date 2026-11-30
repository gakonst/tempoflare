// The validator's mempool (node lane): raw transactions (EIP-2718 bytes)
// that node_propose (node/propose.tl) builds its blocks from.
//
// Source: a file or FIFO opened with mp_open (val_glue: the node input's
// "M <path>" line), read without blocking by mp_poll, one transaction per
// line as hex ("T <hex>" or "<hex>", 0x optional), as
// scripts/node-devnet/mempool-feed.sh writes it from a tempo node's pool.
// Drivers add transactions directly with mp_add.
//
// Entries live in a ring of MP_N slots in arrival order, which is the order
// the builder tries them in. A transaction is dropped when a block that
// includes it is finalized (node_finalized calls mp_seen as it commits the
// block; a block only verified, proposed or on a proposal's path may still
// be nullified, so its transactions stay, and the builder skips them while
// such a block is the parent's ancestor), after MP_STRIKES builds it failed
// in, or after MP_TTL_MS. When the ring's positions are full, the oldest
// entry makes room only when it is older than MP_HOLD_MS (a straggler);
// else, while fewer than MP_N entries are live, the oldest live entries
// move to the tail past the holes (mp_compact), and only a ring of MP_N
// live entries refuses the newcomer (mp_add). The hashes of the last MP_INC
// transactions seen in blocks are kept, so one that reaches the mempool
// after its block (the feed lags the pool) is refused at once. A
// duplicate of a live entry is refused too.
//
// Both lookups are hash tables keyed by a hash's first 8 bytes (linear
// probing, deletion by backward shift): mp_ix maps live entries to their
// slot, mp_incx holds the included ring's keys. Before, each lookup walked
// the whole ring (6% of a validator's samples at 800 tx/s). A key's home is
// SipHash-1-3 of it under mp_hk, 64 random bits drawn once at mp_init (the
// world's rand; tl0c/det.tl's @keyed): keys whose low bits agree (their low
// bits were the home before) no longer share one probe chain. Only the
// @keyed functions read mp_hk or walk the tables, so no result depends on
// the key (tests/node/keyed).

const MP_N = 131072;              // a power of two (mp_slot); 18 s of a 7,000 tx/s feed
const MP_NONE = 18446744073709551615;
const MP_MAXTX = 131072;          // a larger transaction is refused
const MP_LB = 1048576;            // line buffer (a longer line is dropped)
const MP_STRIKES = 3;
const MP_TTL_MS = 120000;
const MP_HOLD_MS = 10000;         // a full ring drops its oldest entry only past this age
const MP_INC = 65536;
const MP_IXN = 262144;           // mp_ix: 2 * MP_N
const MP_INCXN = 131072;          // mp_incx: 2 * MP_INC
enum MpState {
    Free,
    New,  // not decoded yet
    Ok,   // decodes as a transaction (node_propose)
}

var mp_ready: u64;
var mp_fd: u64;                   // 0: no source
var mp_on: u64;                   // 1: blocks are watched (mp_open, mp_enable)
const MP_SLOT = 512;               // a slot's own buffer (mp_init's slab)
var mp_raw: [u64; MP_N];
var mp_cap: [u64; MP_N];
var mp_len: [Len; MP_N];
var mp_st: [u64; MP_N];
var mp_strk: [u64; MP_N];
var mp_t: [u64; MP_N];
var mp_h64: [u64; MP_N];
var mp_h: u64;                    // MP_N * 32
var mp_head: u64;                 // ring positions (mod MP_N)
var mp_tail: u64;
var mp_live: u64;
var mp_inc: [u64; MP_INC];        // first 8 hash bytes of included txs
var mp_inc_n: u64;
var mp_hk: u64;                   // the tables' key (nd_random64 at mp_init)
@keyed(mp_hk) var mp_ix: [u64; MP_IXN];         // live entries: slot + 1, 0 empty
@keyed(mp_hk) var mp_incx: [u64; MP_INCXN];     // included keys, 0 empty
var mp_lb: u64;
var mp_ll: u64;
var mp_skip: u64;                 // dropping the rest of an overlong line
var mp_tx: u64;                   // MP_MAXTX scratch
var mp_hh: u64;                   // 32 scratch
var mp_hh_pre: u64;               // mp_add's hash when the caller has it (32), else 0
var mp_now: u64;
// TL_TRACE (val_glue sets mp_tr from the environment; 0: off, one compare
// per transaction): of the transactions whose hash's first byte has its low
// mp_tr bits clear, "TA <hash's first 8 bytes> <unix us>" when admitted and
// "TC <hash> <block number (mp_tr_num)> <unix us>" when a committed block
// includes it (scripts/mixnet/trace.sh joins them).
var mp_tr: u64;
var mp_tr_num: u64;
var mp_trts: [u8; 16];

// Counters (val_glue's stats line, the drivers' summaries).
var mp_n_in: u64;                 // added
var mp_n_dup: u64;                // refused: already live
var mp_n_inc: u64;                // refused: already in a block
var mp_n_bad: u64;                // refused: not hex, empty, too large, or not a transaction
var mp_n_seen: u64;               // dropped: a block included it
var mp_n_strike: u64;             // dropped: failed MP_STRIKES builds
var mp_n_old: u64;                // dropped: older than MP_TTL_MS
var mp_n_full: u64;               // dropped: the ring was full, the oldest past MP_HOLD_MS
var mp_n_refuse: u64;             // refused: the ring was full of entries younger than that
// Compaction (mp_compact, W4): a full ring of positions with holes (live
// entries fewer than MP_N) makes room by moving its oldest live entries
// to the tail instead of refusing, so admission is full only when MP_N
// entries are live. TL_MP_COMPACT=0 turns it off (the tests' canary).
const MP_CMP_MAX = 4096;          // entries one admission may move
var mp_n_compact: u64;            // entries moved to the tail
var mp_cmp_k: [u8; 16] = "TL_MP_COMPACT=";
var mp_cmp_on: u64;               // 0 not read yet, 1 off, 2 on

// The table index a key starts its probe at: keyed, so it is not a fixed
// function of the key's bytes.
@keyed(mp_hk) @pre(n >= 1) @total fn mp_home(k: u64, n: u64) -> u64 {
    return nd_khome(mp_hk, k, n);
}

@keyed(mp_hk) fn mp_ix_put(s: u64) -> u64 {
    let i = mp_home(mp_h64[s], MP_IXN) & (MP_IXN - 1);
    let n = 0;
    while n < MP_IXN && mp_ix[i] != 0 fuel MP_IXN {
        n = n + 1;
        i = (i + 1) & (MP_IXN - 1);
    }
    if n == MP_IXN {
        rt_fatal(97);                   // full table: halts where the old probe ran out of fuel
    }
    mp_ix[i] = s + 1;
    return 0;
}

// Removes table cell i, shifting back the cells after it that probed past it.
// (i0 < MP_IXN: mp_ix_del's probe index, so the masks below keep every
// index as it was.)
@keyed(mp_hk) fn mp_ix_hole(i0: u64) -> u64 {
    let i = i0 & (MP_IXN - 1);
    let j = i;
    let n = 0;
    let brk = 0;
    while n < MP_IXN fuel MP_IXN {
        n = n + 1;
        j = ((j & (MP_IXN - 1)) + 1) & (MP_IXN - 1);
        let v = mp_ix[j];
        if v == 0 {
            brk = 1;
            break;
        }
        if v > MP_N {
            rt_fatal(99);                   // a cell holds a slot + 1
            return 0;
        }
        let k = mp_home(mp_h64[v - 1], MP_IXN) & (MP_IXN - 1);
        // v may move to i when its home is not in (i, j] (cyclically)
        if (i <= j && (k <= i || k > j)) || (i > j && k <= i && k > j) {
            mp_ix[i & (MP_IXN - 1)] = v;
            i = j;
        }
    }
    if brk == 0 {
        rt_fatal(97);                       // full table: where the old loop ran out of fuel
        return 0;
    }
    mp_ix[i & (MP_IXN - 1)] = 0;
    return 0;
}

@keyed(mp_hk) fn mp_ix_del(s: u64) -> u64 {
    if s >= MP_N {
        rt_fatal(99);
        return 0;
    }
    let i = mp_home(mp_h64[s], MP_IXN) & (MP_IXN - 1);
    let n = 0;
    while n < MP_IXN && mp_ix[i] != 0 fuel MP_IXN {
        n = n + 1;
        if mp_ix[i] == s + 1 {
            mp_ix_hole(i);
            return 0;
        }
        i = (i + 1) & (MP_IXN - 1);
    }
    if n == MP_IXN && mp_ix[i] != 0 {
        rt_fatal(97);                       // full table: where the old loop ran out of fuel
    }
    return 0;
}

// The included set: key k (nonzero) present, 1.
@keyed(mp_hk) @halts("unreviewed") fn mp_incx_has(k: u64) -> u64 {
    let i = mp_home(k, MP_INCXN) & (MP_INCXN - 1);
    let n = 0;
    while n < MP_INCXN && mp_incx[i] != 0 fuel MP_INCXN {
        n = n + 1;
        if mp_incx[i] == k {
            return 1;
        }
        i = (i + 1) & (MP_INCXN - 1);
    }
    if n == MP_INCXN {
        rt_fatal(97);                   // full table: halts where the old probe ran out of fuel
    }
    return 0;
}

@keyed(mp_hk) fn mp_incx_put(k: u64) -> u64 {
    let i = mp_home(k, MP_INCXN) & (MP_INCXN - 1);
    let n = 0;
    while n < MP_INCXN && mp_incx[i] != 0 fuel MP_INCXN {
        n = n + 1;
        if mp_incx[i] == k {
            return 0;
        }
        i = (i + 1) & (MP_INCXN - 1);
    }
    if n == MP_INCXN && mp_incx[i] != 0 {
        rt_fatal(97);                       // full table: where the old loop ran out of fuel
        return 0;
    }
    mp_incx[i] = k;
    return 0;
}

// Removes mp_incx cell i0 (< MP_INCXN), shifting back the cells after it
// that probed past it.
@keyed(mp_hk) fn mp_incx_hole(i0: u64) -> u64 {
    let i = i0 & (MP_INCXN - 1);
    let j = i;
    let n = 0;
    let brk = 0;
    while n < MP_INCXN fuel MP_INCXN {
        n = n + 1;
        j = ((j & (MP_INCXN - 1)) + 1) & (MP_INCXN - 1);
        let v = mp_incx[j];
        if v == 0 {
            brk = 1;
            break;
        }
        let h = mp_home(v, MP_INCXN) & (MP_INCXN - 1);
        if (i <= j && (h <= i || h > j)) || (i > j && h <= i && h > j) {
            mp_incx[i & (MP_INCXN - 1)] = v;
            i = j;
        }
    }
    if brk == 0 {
        rt_fatal(97);                       // full table: where the old loop ran out of fuel
        return 0;
    }
    mp_incx[i & (MP_INCXN - 1)] = 0;
    return 0;
}

@keyed(mp_hk) fn mp_incx_del(k: u64) -> u64 {
    let i = mp_home(k, MP_INCXN) & (MP_INCXN - 1);
    let n = 0;
    while n < MP_INCXN && mp_incx[i] != 0 fuel MP_INCXN {
        n = n + 1;
        if mp_incx[i] == k {
            return mp_incx_hole(i);
        }
        i = (i + 1) & (MP_INCXN - 1);
    }
    if n == MP_INCXN && mp_incx[i] != 0 {
        rt_fatal(97);                       // full table: where the old loop ran out of fuel
    }
    return 0;
}

@once fn mp_init() -> u64 {
    if mp_ready == 1 {
        return 0;
    }
    mp_hk = nd_random64();
    mp_h = nd_alloc(MP_N * 32);
    mp_lb = nd_alloc(MP_LB);
    mp_tx = nd_alloc(MP_MAXTX);
    mp_hh = nd_alloc(32);
    // every slot's buffer from one slab, at MP_SLOT bytes (a transfer's
    // ~250 fit), so mp_add allocates only for a larger transaction
    let slab = nd_alloc(MP_N * MP_SLOT);
    mp_slab = slab;
    let s = 0;
    while s < MP_N fuel MP_N {
        mp_raw[s] = wadd(slab, s * MP_SLOT);
        mp_cap[s] = MP_SLOT;
        s = s + 1;
    }
    mp_ready = 1;
    return 0;
}

// The slot buffers' pages faulted in now (the validator, before its
// clock: node/val_glue.tl), not one first touch at a time as arrivals
// first fill them: the ring cycles through every slot within its first
// MP_N arrivals anyway, so the resident memory is the same. Each page's
// first byte is written back as it is: the mempool source is read before
// this (val_glue's "mempool read", a restart's whole file), so the slots
// may hold entries already, and a 0 stored there cleared the type byte
// of every eighth one (MP_SLOT = 512, eight slots a page), which
// pr_classify then refused (mp_reject).
var mp_slab: u64;
fn mp_touch() -> u64 {
    mp_init();
    let pg = 0;
    while pg < 16384 fuel 16384 {    // MP_N * MP_SLOT / 4096
        let a = mp_raw_of((pg * 4096) / MP_SLOT, MP_SLOT);
        store8(a, load8(a));
        pg = pg + 1;
    }
    return 0;
}

// Opens the source (a 0-terminated path) for non-blocking reads. 1 ok.
fn mp_open(path: u64) -> u64 {
    mp_init();
    let fd = mp_sys_open(path);
    if fd > 0xffffffff {
        return 0;
    }
    mp_fd = fd;
    mp_on = 1;
    return 1;
}

@trusted("open(2) of the caller's 0-terminated path, O_RDONLY | O_NONBLOCK (a raw syscall; the kernel reads the path and fails on a bad pointer)") fn mp_sys_open(path: u64) -> u64 {
    return syscall6(2, path, 2048, 0, 0, 0, 0);
}

// Watches applied blocks (mp_seen) without a source: drivers that mp_add.
fn mp_enable() -> u64 {
    mp_init();
    mp_on = 1;
    return 0;
}

// Slot s's raw transaction (its first n bytes) and its 32-byte hash.
@trusted("mp_raw[s] is 0 or maps mp_cap[s] bytes: every assignment sets both (mp_add: an arena block of that size; rcw_one: the job's len bytes; node_build's nbk_fill/nbp_fill: an entry's len bytes, checked inside the NBP_SEL-byte selection; the arena never frees); halts unless s < MP_N, mp_raw[s] != 0 and n <= mp_cap[s]") @span(return, n) fn mp_raw_of(s: u64, n: u64) -> u64 {
    if s >= MP_N { rt_fatal(99); return 0; }
    if mp_raw[s] == 0 || n > mp_cap[s] { rt_fatal(99); return 0; }
    return mp_raw[s];
}

@span(return, 32) fn mp_hash_of(s: u64) -> u64 {
    if mp_h == 0 || s >= MP_N { rt_fatal(99); return 0; }
    return mp_h + s * 32;
}

@span(return, 32) fn mp_hhp() -> u64 {
    if mp_hh == 0 { rt_fatal(99); return 0; }
    return mp_hh;
}

@span(return, MP_LB) fn mp_lbp() -> u64 {
    if mp_lb == 0 { rt_fatal(99); return 0; }
    return mp_lb;
}

@span(return, MP_MAXTX) fn mp_txp() -> u64 {
    if mp_tx == 0 { rt_fatal(99); return 0; }
    return mp_tx;
}

// A hash's first 8 bytes (the tables' key).
@trusted("load64 of the caller's hash: every caller passes a 32-byte hash (mp_hh, a slot's mp_h entry, a driver's or RPC request's hash buffer), as callers pass mem_eq its buffers") fn mp_key(h32: u64) -> u64 {
    return load64(h32);
}

// read(2) from the source into mp_lb's bytes [ll, MP_LB).
@halts("unreviewed") fn mp_read_lb(ll: u64) -> u64 {
    if mp_lb == 0 || ll > MP_LB { rt_fatal(99); return 0; }
    return syscall6(0, mp_fd, mp_lb + ll, MP_LB - ll, 0, 0, 0);
}

@total fn mp_slot(q: u64) -> u64 {
    return q & (MP_N - 1);
}

fn mp_drop(s: u64) -> u64 {
    if s >= MP_N {
        rt_fatal(99);
        return 0;
    }
    if mp_st[s] != MpState.Free {
        mp_st[s] = MpState.Free;
        let lv = mp_live;
        if lv == 0 {
            rt_fatal(99);                   // where the old decrement trapped
            return 0;
        }
        mp_live = lv - 1;
        mp_ix_del(s);
    }
    let h = mp_head;
    let t = mp_tail;
    let c = 0;
    while c < MP_N && h < t && mp_st[mp_slot(h)] == MpState.Free fuel MP_N {
        c = c + 1;
        h = h + 1;
    }
    mp_head = h;
    if c == MP_N && h < t && mp_st[mp_slot(h)] == MpState.Free {
        rt_fatal(97);                       // where the old loop ran out of fuel
    }
    return 0;
}

// The ring's positions are full (mp_tail - mp_head == MP_N) and its oldest
// entry is young: while live entries are fewer than MP_N (the rest are
// holes behind it), the oldest live entry moves to the tail. Position
// mp_tail is the same slot as mp_head (mod MP_N), so the move is the two
// counters' step: nothing is copied, its slot, hash index, classification
// and lane stay (propose.tl pr_seq reads its position from the slot), and
// mp_head then steps past the holes behind it. Up to MP_CMP_MAX moves; 1
// when a position is free after.
fn mp_compact() -> u64 {
    if mp_cmp_on == 0 {
        mp_cmp_on = 1;
        if mp_env_flag(bufaddr(mp_cmp_k), 14) != 0 {
            mp_cmp_on = 2;
        }
    }
    let k = 0;
    while k < MP_CMP_MAX && mp_cmp_on == 2 fuel MP_CMP_MAX {
        let hd = mp_head;
        let tl = mp_tail;
        if hd > tl || tl >= MP_NONE - 1 {
            rt_fatal(99);
            return 0;
        }
        if tl - hd < MP_N {
            return 1;
        }
        if mp_live >= MP_N || mp_st[mp_slot(hd)] == MpState.Free {
            return 0;                       // no hole to reclaim (mp_drop leaves a live head)
        }
        let t1 = wadd(tl, 1);
        mp_tail = t1;
        let h = wadd(hd, 1);
        let c = 0;
        while c < MP_N && h < t1 && mp_st[mp_slot(h)] == MpState.Free fuel MP_N {
            c = c + 1;
            h = wadd(h, 1);
        }
        mp_head = h;
        mp_n_compact = wadd(mp_n_compact, 1);
        k = k + 1;
    }
    let h2 = mp_head;
    let t2 = mp_tail;
    if h2 <= t2 && t2 - h2 < MP_N {
        return 1;
    }
    return 0;
}

// The live entry with hash h32, or MP_NONE.
@keyed(mp_hk) @span(h32, 32) fn mp_find(h32: u64) -> u64 {
    let k = mp_key(h32);
    let i = mp_home(k, MP_IXN) & (MP_IXN - 1);
    let n = 0;
    while n < MP_IXN && mp_ix[i] != 0 fuel MP_IXN {
        n = n + 1;
        let v = mp_ix[i];
        if v == 0 || v > MP_N {
            rt_fatal(99);                   // a cell holds a slot + 1
            return MP_NONE;
        }
        let s = v - 1;
        if mp_h64[s] == k && mem_eq(mp_hash_of(s), h32, 32) == 1 {
            return s;
        }
        i = (i + 1) & (MP_IXN - 1);
    }
    if n == MP_IXN && mp_ix[i] != 0 {
        rt_fatal(97);                       // full table: where the old loop ran out of fuel
    }
    return MP_NONE;
}

@total @span(h32, 8) fn mp_was_included(h32: u64) -> u64 {
    let k = mp_key(h32);
    if k == 0 {
        return 0;
    }
    return mp_incx_has(k);
}

// Forgets that the transaction with hash h32 was included (drivers: one
// included longer ago than the last MP_INC).
fn mp_unseen(h32: u64) -> u64 {
    let k = mp_key(h32);
    if k == 0 || mp_incx_has(k) == 0 {
        return 0;
    }
    mp_incx_del(k);
    let i = 0;
    while i < MP_INC fuel MP_INC {
        if mp_inc[i] == k {
            mp_inc[i] = 0;
        }
        i = i + 1;
    }
    return 0;
}

// MpIn: mp_add's verdict that the bytes went into the pool (1), which only
// mp_add makes (115 elsewhere); 0 is refused.
sealed MpIn = mp_add;

// Adds n raw bytes at p. 1 added, 0 refused (counted).
@mem_grow("mp_raw[s] regrows to n + 64 bytes in the arena, which keeps every outgrown buffer: less than doubling (215), left for the block-path allocation work") @run(report) fn mp_add(p: u64, n: u64) -> MpIn {
    mp_init();
    let hh = mp_hhp();
    if n == 0 || n > MP_MAXTX {
        mp_n_bad = wadd(mp_n_bad, 1);
        return 0;
    }
    // the hash the caller has already (node/spv.tl spv_pump)
    if mp_hh_pre != 0 {
        mem_copy(hh, mp_hh_pre, 32);
    } else {
        keccak256(p, n, hh);
    }
    if mp_was_included(hh) == 1 {
        mp_n_inc = wadd(mp_n_inc, 1);
        return 0;
    }
    if mp_find(hh) != MP_NONE {
        mp_n_dup = wadd(mp_n_dup, 1);
        return 0;
    }
    let hd = mp_head;
    let tl = mp_tail;
    if hd > tl {
        rt_fatal(99);                       // where the old subtraction trapped
        return 0;
    }
    if tl - hd == MP_N {
        // The ring's positions are full (holes included). Its oldest entry
        // older than MP_HOLD_MS is a straggler (a nonce gap that never
        // filled, with the holes of everything included after it) and
        // makes room. A younger one is a backlog's: the oldest entries are
        // their senders' next nonces, and dropping them stranded every
        // later nonce of those senders (347,093 dropped at 5,000-7,000
        // tx/s on the box), so the newcomer is refused instead and the
        // nonce chains already held stay whole.
        let h0 = mp_slot(hd);
        if mp_st[h0] != MpState.Free {
            let t0 = mp_t[h0];
            let lim = MP_NONE - MP_HOLD_MS;
            if t0 > lim {
                rt_fatal(99);               // where the old sum trapped
                return 0;
            }
            if mp_now <= t0 + MP_HOLD_MS && mp_compact() == 0 {
                mp_n_refuse = wadd(mp_n_refuse, 1);
                return 0;
            }
        }
        if wsub(mp_tail, mp_head) == MP_N {
            mp_n_full = wadd(mp_n_full, 1);
            mp_drop(h0);
        }
    }
    let t1 = mp_tail;
    if t1 >= MP_NONE {
        rt_fatal(99);                       // where the old increment trapped
        return 0;
    }
    let s = mp_slot(t1);
    mp_tail = t1 + 1;
    if mp_raw[s] == 0 || mp_cap[s] < n {
        let c = n + 64;
        if c < 512 {
            c = 512;
        }
        mp_raw[s] = nd_alloc(c);
        mp_cap[s] = c;
    }
    mem_copy(mp_raw[s], p, n);
    mp_len[s] = n;
    mp_st[s] = MpState.New;
    mp_strk[s] = 0;
    mp_t[s] = mp_now;
    mp_h64[s] = load64(hh);
    mem_copy(mp_hash_of(s), hh, 32);
    mp_ix_put(s);
    let lv = mp_live;
    if lv >= MP_NONE {
        rt_fatal(99);                       // where the old increment trapped
        return 0;
    }
    mp_live = lv + 1;
    mp_n_in = wadd(mp_n_in, 1);
    if mp_tr != 0 {
        mp_tr_tx('A', hh);
    }
    return 1;
}

// The mempool's world seam (tl0c/det.tl): its feed, the trace clock and the
// sender cache's environment switch.
world mempool_os { disk: mp_sys_open, mp_read_lb; clock: mp_tr_us; env: sc_sys_open, sc_sys_read, sc_sys_close; }

// clock_gettime(2) CLOCK_REALTIME into the 16-byte global mp_trts, in
// microseconds (checked: tl0c/safety.tl sf_sys_ok).
@total fn mp_tr_us() -> u64 {
    syscall6(228, 0, bufaddr(mp_trts), 0, 0, 0, 0);
    return wadd(wmul(load64(bufaddr(mp_trts)), 1000000), load64(bufaddr(mp_trts) + 8) / 1000);
}

fn mp_tr_tx(tag: u64, h32: u64) -> u64 {
    let t = mp_tr;
    if t > 63 {
        exit(72);
    }
    if (load8(h32) & ((1 << t) - 1)) != 0 {
        return 0;
    }
    put('T');
    put(tag);
    put(' ');
    let i = 0;
    while i < 8 fuel 8 {
        put_hex_byte(load8(h32 + i));
        i = i + 1;
    }
    if tag == 'C' {
        put(' ');
        put_num(mp_tr_num);
    }
    put(' ');
    put_num(mp_tr_us());
    put(10);
    return 0;
}


// One input line (without its newline), mp_lb's bytes [a, b): "T <hex>"
// or "<hex>".
fn mp_line(a: u64, b: u64) -> u64 {
    let p = mp_lbp();
    if b > MP_LB {
        rt_fatal(99);
        return 0;
    }
    if a > b {
        rt_fatal(99);
        return 0;
    }
    let i = a;
    if a < b && load8(p + a) == 'T' {
        i = a + 1;
    }
    let c = 0;
    while c < 16 && i < b fuel 16 {
        let ch = load8(p + i);
        if ch != ' ' && ch != '\r' {
            break;
        }
        c = c + 1;
        i = i + 1;
    }
    if c == 16 && i < b {
        let ch = load8(p + i);
        if ch == ' ' || ch == '\r' {
            rt_fatal(97);                   // where the old loop ran out of fuel
            return 0;
        }
    }
    if i > b {
        rt_fatal(99);
        return 0;
    }
    let e = b;
    let c2 = 0;
    while c2 < 16 && e > i fuel 16 {
        let e1 = e - 1;
        if e1 >= b {
            rt_fatal(99);
            return 0;
        }
        let ch = load8(p + e1);
        if ch != ' ' && ch != '\r' {
            break;
        }
        c2 = c2 + 1;
        e = e1;
    }
    if e > b {
        rt_fatal(99);
        return 0;
    }
    if c2 == 16 && e > i {
        let ch = load8(p + (e - 1));
        if ch == ' ' || ch == '\r' {
            rt_fatal(97);                   // where the old loop ran out of fuel
            return 0;
        }
    }
    if i >= e {
        return 0;                 // blank line
    }
    let i1 = i + 1;
    if i1 < e && load8(p + i) == '0' && load8(p + i1) == 'x' {
        i = i + 2;
    }
    if i > e {
        rt_fatal(99);
        return 0;
    }
    let d = e - i;
    if d % 2 != 0 || d / 2 > MP_MAXTX {
        mp_n_bad = wadd(mp_n_bad, 1);
        return 0;
    }
    let tx = mp_txp();
    let m = 0;
    while i < e fuel MP_LB {
        let j = i + 1;
        if j >= e {
            rt_fatal(99);                   // d is even
            return 0;
        }
        if m >= MP_MAXTX {
            rt_fatal(99);                   // d / 2 <= MP_MAXTX
            return 0;
        }
        let h = hex_val(load8(p + i));
        let l = hex_val(load8(p + j));
        if h > 15 || l > 15 {
            mp_n_bad = wadd(mp_n_bad, 1);
            return 0;
        }
        store8(tx + m, h * 16 + l);
        m = m + 1;
        i = i + 2;
    }
    return mp_add(tx, m);
}

// Drops entries past MP_TTL_MS (now: ms). Entries arrive in time order,
// so only the oldest live ones can be past it.
fn mp_expire(now: u64) -> u64 {
    mp_now = now;
    let c = 0;
    let brk = 0;
    while c < MP_N && mp_head < mp_tail fuel MP_N {
        c = c + 1;
        let hd = mp_head;
        let s = mp_slot(hd);
        if mp_st[s] == MpState.Free {
            if hd >= MP_NONE {
                rt_fatal(99);               // hd < mp_tail
                return 0;
            }
            mp_head = hd + 1;
            continue;
        }
        let t0 = mp_t[s];
        let lim = MP_NONE - MP_TTL_MS;
        if t0 > lim {
            rt_fatal(99);                   // where the old sum trapped
            return 0;
        }
        if now <= t0 + MP_TTL_MS {
            brk = 1;
            break;
        }
        mp_n_old = wadd(mp_n_old, 1);
        mp_drop(s);               // advances mp_head past free slots
    }
    if brk == 0 && c == MP_N && mp_head < mp_tail {
        rt_fatal(97);                       // where the old loop ran out of fuel
    }
    return 0;
}

// Reads what the source has (never blocks); returns the entries added.
// The clock moves without a source too: gossip, devp2p and RPC entries
// take their arrival time from it (mp_t).
fn mp_poll(now: u64) -> u64 {
    mp_now = now;
    if mp_fd == 0 {
        return 0;
    }
    let lb = mp_lbp();
    let added = 0;
    let it = 0;
    let brk = 0;
    while it < 4096 fuel 4096 {
        it = it + 1;
        let ll = mp_ll;
        if ll >= MP_LB {
            rt_fatal(99);                   // mp_ll is a partial line, shorter than MP_LB
            return 0;
        }
        let r = mp_read_lb(ll);
        if r == 0 || r > MP_LB {
            brk = 1;
            break;                // nothing now (EOF of a file, EAGAIN) or an error
        }
        let end = ll + r;
        if end > MP_LB {
            rt_fatal(99);                   // read returns at most what it was asked for
            return 0;
        }
        let st = 0;
        let i = ll;
        while i < end fuel MP_LB {
            if load8(lb + i) == '\n' {
                if mp_skip == 0 {
                    added = wadd(added, mp_line(st, i));
                }
                mp_skip = 0;
                st = i + 1;
            }
            i = i + 1;
        }
        // keep the partial last line
        if st > end {
            rt_fatal(99);
            return 0;
        }
        let rest = end - st;
        if rest == MP_LB {
            mp_skip = 1;          // overlong: drop it up to its newline
            mp_n_bad = wadd(mp_n_bad, 1);
            rest = 0;
        } else if st > 0 && rest > 0 {
            let k = 0;
            while k < rest fuel MP_LB {
                let q = st + k;
                if q >= MP_LB {
                    rt_fatal(99);           // st + rest = end <= MP_LB
                    return 0;
                }
                store8(lb + k, load8(lb + q));
                k = k + 1;
            }
        }
        mp_ll = rest;
    }
    if brk == 0 {
        rt_fatal(97);                       // where the old loop ran out of fuel
        return 0;
    }
    mp_expire(now);
    return added;
}

// The hashes of the transactions of the decoded block in pool slot blk,
// into mp_hx (mp_hxp(k): transaction k's); their count. Up to MP_HXB at a
// time, keccak256_many hashes their EIP-2718 bytes together (eight at once
// on AVX-512): the bytes each came as (codec.tl dec_tx_raw), else its
// encoding in enc's buffer. Kept for the block mp_hx_for named
// last: the same block's next mp_txh hashes nothing, so a block's
// verification (voter.tl vt_mempool_hints) and its finalization (mp_seen)
// hash its transactions once between them.
const MP_HXN = 65536;             // node/import.tl's IMP_MAX_TX: a larger block halts (97)
const MP_HXB = 256;               // a keccak256_many batch
const MP_HXBYTES = 2097152;       // MP_HXN * 32
var mp_hx: [u8; MP_HXBYTES];
var mp_hx_n: u64;                 // hashes in mp_hx
var mp_hx_ok: u64;                // 1: mp_hx holds block mp_hx_d's
var mp_hx_d: [u8; 32];
var mp_hx_key: [u8; 32];          // the block the next mp_txh is for, when mp_hx_kon
var mp_hx_kon: u64;
var mp_hx_src: [u8; 2048];       // MP_HXB words each: keccak256_many's arrays
var mp_hx_len: [u8; 2048];
var mp_hx_dst: [u8; 2048];
var mp_n_hxhit: u64;              // mp_txh calls that found their block's hashes kept

// The next mp_txh is for the block with hash d32 (its hashes are kept for it).
@span(d32, 32) fn mp_hx_for(d32: u64) -> u64 {
    mem_copy(bufaddr(mp_hx_key), d32, 32);
    mp_hx_kon = 1;
    return 0;
}

// Transaction k's hash in mp_hx.
@span(return, 32) @pre(k < MP_HXN) fn mp_hxp(k: u64) -> u64 {
    return mem_sl(bufaddr(mp_hx), MP_HXBYTES, 32 * k, 32);
}

// keccak256_many over the first m entries of mp_hx_src / mp_hx_len /
// mp_hx_dst (mp_txh fills them).
@pre(m <= MP_HXB) fn mp_hx_hash(m: u64) -> u64 {
    if m > 0 {
        keccak256_many(m, bufaddr(mp_hx_src), bufaddr(mp_hx_len), bufaddr(mp_hx_dst));
    }
    return 0;
}

@grant(decode) fn mp_txh(blk: u64) -> u64 {
    // fld(blk, B_TXS), with its traps as halts
    if blk >= POOL {
        rt_fatal(99);
        return 0;
    }
    let b0 = pv[blk];
    let txs = wadd(b0, B_TXS);
    if txs < b0 || txs >= POOL {
        rt_fatal(99);
        return 0;
    }
    let n = pl[txs];
    let base = pv[txs];
    if n > MP_HXN {
        rt_fatal(97);                       // where the old loop ran out of fuel
        return 0;
    }
    let key = mp_hx_kon;
    mp_hx_kon = 0;
    if key == 1 && mp_hx_ok == 1 && mp_hx_n == n && mem_eq(bufaddr(mp_hx_d), bufaddr(mp_hx_key), 32) == 1 {
        mp_n_hxhit = wadd(mp_n_hxhit, 1);
        return n;
    }
    mp_hx_ok = 0;
    let nb = (n + MP_HXB - 1) / MP_HXB;
    let bi = 0;
    while bi < nb && bi < MP_HXN / MP_HXB fuel 256 {
        let k = bi * MP_HXB;
        enc_init();
        let m = 0;                          // encodings waiting for keccak256_many
        let j = 0;
        while j < MP_HXB && k + j < n fuel MP_HXB {
            if wp >= ENC_CAP / 2 {
                // the buffer is half full: hash what it holds and start
                // it again (a transaction is at most MP_MAXTX bytes)
                mp_hx_hash(m);
                m = 0;
                enc_init();
            }
            if m >= MP_HXB || k + j >= MP_HXN {
                rt_fatal(99);               // m <= j < MP_HXB and k + j < n <= MP_HXN
                return 0;
            }
            let q = wadd(base, k + j);
            if q < base {
                rt_fatal(99);               // where the old sum trapped
                return 0;
            }
            let r = dec_tx_raw(q);          // the bytes it came as, else its encoding
            if r < POOL {
                let rn = pool_l(r);
                mem_st64(bufaddr(mp_hx_src), MP_HXB, m, pool_span(r, rn));
                mem_st64(bufaddr(mp_hx_len), MP_HXB, m, rn);
            } else {
                let o = wp;
                enc_tx_2718(q);
                if wp < o {
                    rt_fatal(99);           // the writers only append
                    return 0;
                }
                mem_st64(bufaddr(mp_hx_src), MP_HXB, m, wb + o);
                mem_st64(bufaddr(mp_hx_len), MP_HXB, m, wp - o);
            }
            mem_st64(bufaddr(mp_hx_dst), MP_HXB, m, mp_hxp(k + j));
            m = m + 1;
            j = j + 1;
        }
        mp_hx_hash(m);
        bi = bi + 1;
    }
    mp_hx_n = n;
    if key == 1 {
        mem_copy(bufaddr(mp_hx_d), bufaddr(mp_hx_key), 32);
        mp_hx_ok = 1;
    }
    return n;
}

// The transactions of the decoded block in pool slot blk were included:
// drop them and remember their hashes.
@effect(final) fn mp_seen(blk: u64) -> u64 {
    if mp_on == 0 {
        return 0;
    }
    return mp_seen_n(mp_txh(blk));
}

// mp_seen for the block mp_hx_for named, without decoding it, when mp_hx
// still holds its hashes (its verification's, voter.tl vt_mempool_hints):
// 1 done, 0 not kept (the caller decodes it and calls mp_seen, which keys
// its hashes to that block as mp_hx_for asked).
@effect(final) fn mp_seen_kept() -> u64 {
    if mp_on == 0 {
        mp_hx_kon = 0;
        return 1;
    }
    if mp_hx_kon == 0 || mp_hx_ok == 0 || mem_eq(bufaddr(mp_hx_d), bufaddr(mp_hx_key), 32) == 0 {
        return 0;
    }
    mp_hx_kon = 0;
    mp_n_hxhit = wadd(mp_n_hxhit, 1);
    return mp_seen_n(mp_hx_n);
}

// The first n hashes of mp_hx were included.
@effect(final) fn mp_seen_n(n: u64) -> u64 {
    let k = 0;
    while k < n && k < MP_HXN fuel MP_HXN {
        let h = mp_hxp(k);
        if mp_tr != 0 {
            mp_tr_tx('C', h);
        }
        mp_include(h);
        k = k + 1;
    }
    return 1;
}


// The transaction with hash h32 was included: remember it (the last MP_INC)
// and drop its live entry.
@span(h32, 32) fn mp_include(h32: u64) -> u64 {
    let hk = mp_key(h32);
    if hk != 0 && mp_incx_has(hk) == 0 {
        let r = mp_inc_n % MP_INC;
        if mp_inc[r] != 0 {
            mp_incx_del(mp_inc[r]);
        }
        mp_inc[r] = hk;
        mp_incx_put(hk);
        let ni = mp_inc_n;
        if ni >= MP_NONE {
            rt_fatal(99);                   // where the old increment trapped
            return 0;
        }
        mp_inc_n = ni + 1;
    }
    if mp_live > 0 {
        let s = mp_find(h32);
        if s != MP_NONE {
            mp_n_seen = wadd(mp_n_seen, 1);
            mp_drop(s);
        }
    }
    return 0;
}

// A build failed on entry s: drop it after MP_STRIKES. @effect(strike):
// only a caller that knows the build's own failure left s out may strike
// it (propose.tl pr_strike, which keeps an entry above its sender's nonce,
// #573; node_build's selector, mirroring the executor's pr_strike); a
// strike of every skipped entry dropped a sender's later nonces.
@effect(strike) fn mp_strike(s: u64) -> u64 {
    if s >= MP_N {
        rt_fatal(99);
        return 0;
    }
    let k = mp_strk[s];
    if k >= MP_NONE {
        rt_fatal(99);                       // where the old increment trapped
        return 0;
    }
    mp_strk[s] = k + 1;
    if k + 1 >= MP_STRIKES {
        mp_n_strike = wadd(mp_n_strike, 1);
        mp_drop(s);
    }
    return 0;
}

// Refused after decoding (not a transaction, a system tx, a subblock tx).
fn mp_reject(s: u64) -> u64 {
    mp_n_bad = wadd(mp_n_bad, 1);
    mp_drop(s);
    return 0;
}
// ---- sender cache (TL_SIGCACHE, default 1; 0 off) ----
// A transaction's sender keyed by its hash (keccak256 of its EIP-2718
// bytes): recover_sender's result is a function of the bytes alone, so once
// the validator recovered one anywhere (RPC admission, a gossiped
// transaction, a recovery worker, pr_classify, a batched classification
// pass) the others take it instead of recovering it again: rcw_dispatch
// hands it to the worker with the job (which then only classifies) or
// posts none for a 0x76 one, pr_classify takes it, and vt_mempool_hints
// hints a block's import with it. Direct-mapped, SC_N entries of SC_SZ
// bytes: hash (32), sender (20) at 32, keychain user flag at 52, inner
// signature type at 53, access key id (20) at 56. Only recovered senders
// are kept; a newer hash replaces an older one in its entry.
const SC_N = 131072;              // a power of two
const SC_SZ = 80;
var sc_k: [u8; 16] = "TL_SIGCACHE=";
var sc_on: u64;                   // 0 not read yet, 1 off, 2 on
var sc_tab: u64;
var vt_n_sc_put: u64;
var vt_n_sc_hit: u64;

var sc_envp: [u8; 24] = "/proc/self/environ";
var sc_envb: [u8; 65536];

@trusted("open(2) of the 0-terminated global path sc_envp, read-only (a raw syscall)") fn sc_sys_open() -> u64 {
    return syscall6(2, bufaddr(sc_envp), 0, 0, 0, 0, 0);
}

// A read from fd into the 65536-byte global sc_envb's bytes [n, 65536);
// halts unless n <= 65536.
fn sc_sys_read(fd: u64, n: u64) -> u64 {
    if n > 65536 { rt_fatal(99); return 0; }
    let b = bufaddr(sc_envb);
    return syscall6(0, fd, b + n, 65536 - n, 0, 0, 0);
}

fn sc_sys_close(fd: u64) -> u64 {
    return syscall6(3, fd, 0, 0, 0, 0, 0);
}

// 0 when the environment sets TL_SIGCACHE=0, else 1.
fn sc_env() -> u64 {
    return mp_env_flag(bufaddr(sc_k), 12);
}

// 0 when the environment sets the kn-byte key at k (its "NAME=") to a
// value starting with 0, else 1 (node/pr_held.tl's TL_PURGE too).
@span(k, kn) fn mp_env_flag(k: u64, kn: u64) -> u64 {
    let fd = sc_sys_open();
    if slt(fd, 0) == 1 {
        return 1;
    }
    let n = 0;
    let c = 0;
    let brk = 0;
    while c < 64 && n < 65536 fuel 64 {
        c = c + 1;
        let r = sc_sys_read(fd, n);
        if slt(r, 1) == 1 {
            brk = 1;
            break;
        }
        if r > 65536 {
            rt_fatal(99);                   // read returns at most what it was asked for
            return 0;
        }
        let n2 = n + r;
        if n2 > 65536 {
            rt_fatal(99);
            return 0;
        }
        n = n2;
    }
    if brk == 0 && c == 64 && n < 65536 {
        rt_fatal(97);                       // where the old loop ran out of fuel
        return 0;
    }
    sc_sys_close(fd);
    if n > 65536 {
        rt_fatal(99);
        return 0;
    }
    if n <= kn {
        return 1;
    }
    let lim = n - kn;
    let i = 0;
    while i < lim fuel 65536 {
        let prev = 0;
        if i > 0 {
            prev = sc_envb[i - 1];
        }
        let j = i + kn;
        if prev == 0 && j < 65536 && mem_eq(mem_sl(bufaddr(sc_envb), 65536, i, kn), k, kn) == 1 {
            if sc_envb[j] == '0' {
                return 0;
            }
            return 1;
        }
        i = i + 1;
    }
    return 1;
}

// The sender cache's table on first use (reserved at startup by
// node/val_glue.tl nd_warm; untouched unless the cache is on).
@total fn sc_tab_buf() -> u64 {
    if sc_tab == 0 {
        sc_tab = nd_alloc(SC_N * SC_SZ);
    }
    return 0;
}

fn sc_enabled() -> u64 {
    if sc_on == 0 {
        sc_on = 1;
        if sc_env() != 0 {
            sc_on = 2;
        }
    }
    if sc_on != 2 {
        return 0;
    }
    sc_tab_buf();
    return 1;
}

@span(return, SC_SZ) fn sc_slot(h32: u64) -> u64 {
    if sc_tab == 0 { rt_fatal(99); return 0; }
    return sc_tab + (mp_key(h32) & (SC_N - 1)) * SC_SZ;
}

// Keeps hash h32's sender (and, kc 1, its keychain access key id kid20 and
// inner signature type ot).
fn sc_put(h32: u64, sender20: u64, kc: u64, ot: u64, kid20: u64) -> u64 {
    if sc_enabled() == 0 {
        return 0;
    }
    let e = sc_slot(h32);
    mem_copy(e, h32, 32);
    mem_copy(e + 32, sender20, 20);
    if kc > 255 {
        rt_fatal(99);                       // where the old store8 trapped
        return 0;
    }
    store8(e + 52, kc);
    if ot > 255 {
        rt_fatal(99);                       // where the old store8 trapped
        return 0;
    }
    store8(e + 53, ot);
    if kc == 1 {
        mem_copy(e + 56, kid20, 20);
    }
    vt_n_sc_put = wadd(vt_n_sc_put, 1);
    return 0;
}

// Hash h32's sender into the 20 bytes at out20: 1, or 0 when the cache
// does not hold it (as sc_get).
@span(h32, 32, out20, 20) fn sc_take20(h32: u64, out20: u64) -> u64 {
    if sc_enabled() == 0 {
        return 0;
    }
    let e = sc_slot(h32);
    if mem_eq(e, h32, 32) == 0 {
        return 0;
    }
    vt_n_sc_hit = wadd(vt_n_sc_hit, 1);
    mem_copy(out20, mem_sl(e, SC_SZ, 32, 20), 20);
    return 1;
}

// The entry holding hash h32's sender, or 0.
@span(h32, 32) fn sc_get(h32: u64) -> u64 {
    if sc_enabled() == 0 {
        return 0;
    }
    let e = sc_slot(h32);
    if mem_eq(e, h32, 32) == 0 {
        return 0;
    }
    vt_n_sc_hit = wadd(vt_n_sc_hit, 1);
    return e;
}

@deterministic;
