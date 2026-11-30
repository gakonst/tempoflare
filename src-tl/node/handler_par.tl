// In-block parallel execution (TL_PAR): moved out of handler.tl, checked.

@deterministic;



var px_t: u64;        // committer scratch: 4 words, 16 additive keys (a20, slot, gain)
const PX_TB = 1664;   // px_t's bytes, 128 + 16 * 96: a span global (nd_alloc, its only assignment)

var px_dn: u64;
var px_c1: u64;      // committer: checking reads (us)
var px_c2: u64;      // committer: applying writes (us)
var px_clk: [u8; 16];

var px_tim: u64;       // TL_PAR_TIME (exec_par_time): the split timers

@total fn exec_par_time(on: u64) -> u64 {
    px_tim = on;
    return 0;
}


// The committer's split timers for the summary: 0 reads, 1 writes; 2
// reads skipped (no tx of the block wrote the key).
@total fn exec_par_stat(i: u64) -> u64 {
    if i == 0 {
        return px_c1;
    }
    if i == 8 {
        return px_hoff;          // record hints the committer offered (state_hint_set)
    }
    if i == 2 {
        return px_skip;
    }
    if i == 3 {
        return px_nchk;
    }
    if i == 5 {
        return px_nw;            // the last exec_par_run's node writes
    }
    if i == 6 {
        return px_nfast;         // reads the sharded commit left unchecked
    }
    if i == 7 {
        return px_ntr;           // records the trusted commit took (exec_par_trust)
    }
    return px_c2;
}
var px_skip: u64;
var px_hoff: u64;     // record hints offered to the node state
var px_hon: u64;      // 1: workers note record hints, the committer prefetches and offers them

var px_nchk: u64;     // reads checked


// Sharded commit: the node writes of a record replayed with its reads
// unchecked (exec_par_fast) are noted in the committer's written-key table
// (px_wnote) only once a later record's reads are checked against it, so
// a block whose every record is fast notes nothing.
const PX_PNMAX = 65536;
var px_pn: u64;       // the records whose writes are not noted yet: (rec, n) pairs
const PX_PNB = 1048576;   // px_pn's bytes, 16 * PX_PNMAX: a span global (nd_alloc, its only assignment)
@capacity(PX_PNMAX, drop) var px_pnn: u64;    // full: px_pn_flush notes the pending records and empties it


// 32-byte words compared and tested a u64 at a time (big-endian values)
@total @span(a, 20, b, 20) fn px_eq20(a: u64, b: u64) -> u64 {
    return veq(a, b, 20);
}

@total @span(a, 32) fn px_z32(a: u64) -> u64 {
    return viszero(a, 32);
}

// 1 when the 16 big-endian bytes at a are below those at b
@total @span(a, 16, b, 16) fn px_lt16(a: u64, b: u64) -> u64 {
    let x = w_bswap(load64(a));
    let y = w_bswap(load64(b));
    if x != y {
        if x < y {
            return 1;
        }
        return 0;
    }
    if w_bswap(load64(a + 8)) < w_bswap(load64(b + 8)) {
        return 1;
    }
    return 0;
}

// 1 when the big-endian a < b
@total @span(a, 32, b, 32) fn px_lt32(a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 25 fuel 4 {
        let x = w_bswap(load64(a + i));
        let y = w_bswap(load64(b + i));
        if x != y {
            if x < y {
                return 1;
            }
            return 0;
        }
        i = i + 8;
    }
    return 0;
}

// Delta-window arithmetic on 32-byte big-endian words, mod 2^256: out =
// a - b (px_dsub) and out = a + d (px_dadd), limb by limb from the low one
// with a borrow or carry (out may be a; w, 64 bytes, is not used: a token
// balance above 2^64 took exec/word.tl's conversions, 9.7% of a replay's
// committer). Each limb is read before out's same limb is written.
@total @span(out, 32, a, 32, b, 32, w, 64) fn px_dsub(out: u64, a: u64, b: u64, w: u64) -> u64 {
    if (load64(a) | load64(a + 8) | load64(b) | load64(b + 8)) == 0 {
        // both below 2^128 (token balances): the two low limbs, the high
        // ones all borrow or none (a w_bswap is ~35 instructions)
        let x0 = w_bswap(load64(a + 24));
        let y0 = w_bswap(load64(b + 24));
        let x1 = w_bswap(load64(a + 16));
        let y1 = w_bswap(load64(b + 16));
        let b0 = 0;
        if x0 < y0 {
            b0 = 1;
        }
        let b1 = 0;
        if x1 < y1 || (b0 == 1 && x1 == y1) {
            b1 = 1;
        }
        let hi = 0;
        if b1 == 1 {
            hi = 18446744073709551615;
        }
        store64(out + 24, w_bswap(wsub(x0, y0)));
        store64(out + 16, w_bswap(wsub(wsub(x1, y1), b0)));
        store64(out + 8, hi);
        store64(out, hi);
        return 0;
    }
    let br = 0;
    let i = 0;
    while i < 4 fuel 4 {
        let o = 24 - 8 * i;
        let x = w_bswap(load64(a + o));
        let y = w_bswap(load64(b + o));
        let nb = 0;
        if x < y || (br == 1 && x == y) {
            nb = 1;
        }
        store64(out + o, w_bswap(wsub(wsub(x, y), br)));
        br = nb;
        i = i + 1;
    }
    return 0;
}

@total @span(out, 32, a, 32, d, 32, w, 64) fn px_dadd(out: u64, a: u64, d: u64, w: u64) -> u64 {
    if (load64(a) | load64(a + 8) | load64(d) | load64(d + 8)) == 0 {
        // both below 2^128, as px_dsub's: a carry out of the low limbs is
        // the third limb's 1
        let x0 = w_bswap(load64(a + 24));
        let x1 = w_bswap(load64(a + 16));
        let s0 = wadd(x0, w_bswap(load64(d + 24)));
        let s1 = wadd(x1, w_bswap(load64(d + 16)));
        let c0 = 0;
        if s0 < x0 {
            c0 = 1;
        }
        let s2 = wadd(s1, c0);
        let c1 = 0;
        if s1 < x1 || s2 < s1 {
            c1 = 1;
        }
        store64(out + 24, w_bswap(s0));
        store64(out + 16, w_bswap(s2));
        store64(out + 8, w_bswap(c1));
        store64(out, 0);
        return 0;
    }
    let c = 0;
    let i = 0;
    while i < 4 fuel 4 {
        let o = 24 - 8 * i;
        let x = w_bswap(load64(a + o));
        let s = wadd(x, w_bswap(load64(d + o)));
        let s2 = wadd(s, c);
        let nc = 0;
        if s < x || s2 < s {
            nc = 1;
        }
        store64(out + o, w_bswap(s2));
        c = nc;
        i = i + 1;
    }
    return 0;
}

// Sharded commit's bulk write-apply: the node writes of the records replayed
// with their reads unchecked (exec_par_fast) are kept here, one entry per
// key holding its last value (a key one worker wrote again and again is
// written once), and written to the node state in the order the keys were
// first written (writes to different keys commute) before anything else
// reads it: a record checked in full, exec on the committer, the block's
// end (exec_par_sync), or a write kept out of here (a destruction, code, a
// commitment, an account emptied: px_bw_acct). The fast records' own reads
// (delta-window slots) look here first (px_rslot). Entries: kind (W_ACCT or
// W_SLOT), a20 (24), slot (32; an account: its nonce), value (32: a slot's
// or the balance), code hash (32): 128 bytes.
const PX_BWMAX = 262144;
const PX_BWTAB = 524288;     // a power of 2, twice PX_BWMAX
const PX_BWE = 160;          // entry bytes: the fields above, then at 128 the writer (exec_par_trust), at 136 its table slot
var px_bw: u64;
var px_bwt: u64;             // the hash table: entry index + 1 (0 empty)
const PX_BWB = 41943040;     // px_bw's bytes, PX_BWE * PX_BWMAX: a span global (nd_alloc, its only assignment)
const PX_BWTB = 4194304;     // px_bwt's bytes, 8 * PX_BWTAB: likewise
var px_zk: [u8; 32];         // zero: the slot word of an account key
@capacity(PX_BWMAX, drop) var px_bwn: u64;    // full: px_bw_flush writes the buffer to the node and empties it



@total @span(e, 64, a20, 20, k32, 32) fn px_bw_same(e: u64, kind: PxKind, a20: u64, k32: u64) -> u64 {
    if load64(e) != kind || load64(e + 8) != load64(a20) || load64(e + 16) != load64(a20 + 8) || load64(e + 20) != load64(a20 + 12) {
        return 0;
    }
    if kind == PxKind.WSlot && w_eq(e + 32, k32) == 0 {
        return 0;
    }
    return 1;
}






// px_bw_put by writer wr (exec_par_trust: worker w + 1; PX_WR_ANY any other
// writer), kept in the entry: PX_WR_MANY once two writers wrote the key.
const PX_WR_ANY = 254;
const PX_WR_MANY = 255;

// 1 when the account write at p keeps the account (state_set_account
// deletes an emptied one, EIP-161): only those are kept back.
@total @span(p, 72) fn px_bw_acct(p: u64) -> u64 {
    if load64(p + 32) == 0 && px_z32(p + 40) == 1 {
        return 0;
    }
    return 1;
}


// Deferred delta-window slots (exec_par_commit): a20 (24), slot (32),
// value (32) each; written to the node by px_fd_flush.
const PX_FDMAX = 16;
var px_fd: u64;
const PX_FDB = 1536;          // 96 * PX_FDMAX

// px_fd is a span global: 0 or exec_par_begin's nd_alloc(PX_FDB), its only
// assignment.
@span(return, PX_FDB) fn px_fdg() -> u64 {
    if px_fd == 0 {
        exit(99);
    }
    return px_fd;
}
@capacity(PX_FDMAX, drop) var px_fdn: u64;    // full: the slot is written to the node at once

// One bit per deferred slot's key (px_fdbit), set where px_fdn grows and
// cleared where it is reset: a key whose bit is clear is not in the list,
// so most lookups (65% miss on synth, ~10 entries each) skip the scan.
var px_fdm: u64;
@span(a20, 20, k32, 32) fn px_fdbit(a20: u64, k32: u64) -> u64 {
    let x = load64(a20 + 12) ^ load64(k32 + 24);
    x = x ^ (x >> 29) ^ (x >> 47);
    return 1 << (x & 63);
}
fn px_fdclr() -> u64 {
    px_fdn = 0;
    px_fdm = 0;
    return 0;
}
// the entry just written at px_fdn joins the list
@span(a20, 20, k32, 32) fn px_fdadd(a20: u64, k32: u64) -> u64 {
    if px_fdn < PX_FDMAX {
        px_fdn = px_fdn + 1;     // the caller wrote entry px_fdn only below PX_FDMAX
        px_fdm = px_fdm | px_fdbit(a20, k32);
    }
    return 0;
}
@span(a20, 20, k32, 32) fn px_fd_find(a20: u64, k32: u64) -> u64 {
    if (px_fdm & px_fdbit(a20, k32)) == 0 {
        return 0;
    }
    let j = 0;
    while j < px_fdn fuel PX_FDMAX {
        let e = px_fdg() + 96 * j;
        if load64(e) == load64(a20) && load64(e + 8) == load64(a20 + 8) && load64(e + 12) == load64(a20 + 12) && load64(e + 24) == load64(k32) && load64(e + 32) == load64(k32 + 8) && load64(e + 40) == load64(k32 + 16) && load64(e + 48) == load64(k32 + 24) {
            return e;
        }
        j = j + 1;
    }
    return 0;
}

// 1 when a deferred slot belongs to the account (whose existence or
// storage a record reads: px_fd_flush first; slot reads use px_fd_find).
@span(a20, 20) fn px_fd_on(a20: u64) -> u64 {
    let j = 0;
    while j < px_fdn fuel PX_FDMAX {
        let e = px_fdg() + 96 * j;
        if load64(e) == load64(a20) && load64(e + 8) == load64(a20 + 8) && load64(e + 12) == load64(a20 + 12) {
            return 1;
        }
        j = j + 1;
    }
    return 0;
}

var px_dirty: u64;    // a replay wrote the node behind exec's caches

// ---- trusted commit (exec_par_trust) ----------------------------------------
// From the block's first record on, while every record so far was taken
// as recorded and every write went to the write buffer (px_bw), each
// buffered key names who wrote it (PX_BWE's writer: worker w + 1, or
// PX_WR_MANY). A record of worker w then needs no node read at all: a key
// no record wrote yet, or only worker w's earlier records, reads as w saw
// it (under sender affinity w ran on the block's state plus its own
// earlier records, all taken before this one: round robin workers keep
// nothing, so it is affinity only); only a key another worker wrote can
// differ. So
// exec_par_trust checks each plain read against the buffer (a 2^20-bit
// filter of the keys written first, px_tf, then the entry's writer) and
// each delta-window read only when another worker wrote that slot,
// against the buffered value (px_dchk), and writes a slot only w wrote as
// recorded. The conflict groups a pipelined selector chooses
// (drivers/node_build.tl nbp_groups) keep every key of a transfer but the
// fee manager's slots on one worker, so their records go through without
// a node read and with no wait for the sharded commit's marks. Anything
// else (a write other than an account that stays or a delta-window slot,
// a read of a missing account or of storage presence, a failed check, a
// full buffer) ends it for the rest of the block: that record and the rest
// take exec_par_commit as before (the buffer flushed, the records taken
// here noted through px_pn). TL_PAR_TRUST=0 turns it off; TL_PAR_CANARY
// (any) too, so TL_PAR_CANARY=3 still checks every read.
const PX_TFB = 1048576;
var px_tf: u64;               // PX_TFB / 8 bytes
const PX_TFN = 131072;        // PX_TFB / 8

// px_tf is a span global: 0 or exec_par_begin's nd_alloc(PX_TFN), its only
// assignment.
@span(return, PX_TFN) fn px_tfg() -> u64 {
    if px_tf == 0 {
        exit(99);
    }
    return px_tf;
}
var px_tr_off: u64;           // 1: not for the rest of the block
unitless px_tr_off "a 0/1 switch: taking records is off for the rest of the block, not an offset";
var px_ntr: u64;              // records taken here
// TL_PAR_TRUST=2 and 3 (the test builds' canaries, tests/canary.tl
// tcy_trust): other workers' writes ignored, the ring pointer's read
// unchecked

fn px_tf_set(h: u64) -> u64 {
    let b = (h >> 44) & (PX_TFB - 1);
    let q = px_tfg() + (b >> 3);
    store8(q, load8(q) | (1 << (b & 7)));
    return 0;
}

fn px_tf_has(h: u64) -> u64 {
    let b = (h >> 44) & (PX_TFB - 1);
    return (load8(px_tfg() + (b >> 3)) >> (b & 7)) & 1;
}



@total fn px_tr_no() -> u64 {
    px_tr_off = 1;
    return IfRes.Invalid;
}


// The canary for the differential tests (TL_PAR_CANARY=1, the test
// builds' tests/canary.tl tcy_par; node/canary_none.tl's 0 in the node):
// the committer replays records without checking their reads, so a block
// with a conflict must give the wrong state.

// Worker (sender affinity): on 1 exec_par_run passes the tx's writes on to
// this process's node state as well as recording them.
@total fn exec_par_keep(on: u64) -> u64 {
    px_keep = on;
    return 0;
}

var px_full: u64;

// Committer: on 1 the next record has every read checked (its worker's
// state left the committer's, so a key no tx wrote here may read otherwise
// there); on 2 too, except that exec_par_trust may take it with its read
// of the expiring ring pointer checked by value (a TL_PAR_XPTR guess).
@total fn exec_par_full(on: u64) -> u64 {
    px_full = on;
    return 0;
}

// TL_PAR_CANARY=2 (diagnostics): the read that sent a record back, as
// "PXI <kind> <address word> <slot word>".
@total @span(p, 120) fn px_why(p: u64) -> u64 {
    if tcy_par() == 2 {
        put(80); put(88); put(73); put(32); put_num(load64(p)); put(32);
        put_num(load64(p + 16)); put(32); put_num(load64(p + 40)); put(32); put_num(load64(p + 112)); put(10);
    }
    return IfRes.Invalid;
}

@total fn px_cmp_word(st_ok: u64, a: u64, b: u64) -> u64 {
    if st_ok == 0 {
        return 1;
    }
    return hd_eq(a, b, 32);
}


// The checks of px_rslot on the slot's current value at t (its status st).
@span(p, 152, t, 128, dk, 1536) fn px_dchk(p: u64, t: u64, dk: u64, st: u64) -> u64 {
    if st != load64(p + 72) {
        return px_why(p);
    }
    let fl = load64(p + 112);
    if (fl & 1) == 1 {
        if px_dn >= 16 {
            return px_why(p);
        }
        if fl == 3 {
            // a packed delta-window slot (exec/tempo.tl px_pneed): its high
            // half at least, its low half at most what the record allows
            if px_lt16(t, p + 120) == 1 || px_lt16(p + 136, t + 16) == 1 {
                return px_why(p);
            }
        } else if fl == 5 {
            // a capped delta-window slot (exec/tempo.tl px_uneed): nonzero
            // and at most what the record allows
            if px_z32(t) == 1 || px_lt32(p + 120, t) == 1 {
                return px_why(p);
            }
        } else if load64(t) != 0 || (px_z32(p + 120) == 0 && px_lt32(t, p + 120) == 1) {
            // a delta-window slot: at least the value its checks need
            return px_why(p);
        }
        let d = dk + 96 * px_dn;
        store64(d, load64(p + 16));          // the address (24 bytes), then the slot
        store64(d + 8, load64(p + 24));
        store64(d + 16, load64(p + 32));
        store64(d + 32, load64(p + 40));
        store64(d + 40, load64(p + 48));
        store64(d + 48, load64(p + 56));
        store64(d + 56, load64(p + 64));
        px_dsub(d + 64, t, p + 80, t + 64);
        px_dn = px_dn + 1;
    } else if px_cmp_word(st == IfRes.Ok, t, p + 80) == 0 {
        return px_why(p);
    }
    return 0;
}




// ---- sharded commit (node/import.tl imp_px_shard) ------------------------
// Under sender affinity, once every worker ran its txs, each one lists the
// keys its records wrote (exec_par_wkeys), the workers merge the lists into
// an owner table split in one part per worker (exec_par_kinit,
// exec_par_kput: key -> the workers that wrote it, plainly or only as a
// delta-window slot), and each marks a record of its own whose every read
// is of a key no other worker wrote (exec_par_cls). Its worker ran it on
// the block's state plus its own earlier records only, so while the
// committer has taken every earlier record of the block as recorded those
// reads hold: exec_par_fast(1) before its commit checks only its
// delta-window slots. Key words: px_wnote's key hashes (the same tags),
// bit 0 cleared, set in a list for a delta-window slot write.
var px_kd: [u64; 16];
var px_fast: u64;
var px_nfast: u64;     // reads left unchecked by the sharded commit

@total fn px_kkey(h: u64) -> u64 {
    let x = h & 18446744073709551614;
    if x == 0 {
        return 2;
    }
    return x;
}








// Committer: on 1 the next record's reads other than its delta-window
// slots go unchecked (sharded commit).
@total fn exec_par_fast(on: u64) -> u64 {
    px_fast = on;
    return 0;
}

// Committer: the next record's fast-commit index (exec_par_index), used
// with exec_par_fast(1): fx's fxn bytes hold its count, its writes' offset
// and count delta-window reads' offsets; copied to px_fxb, px_fidx 1 then.
var px_fidx: u64;
var px_fxb: [u8; 144];

@span(fx, fxn) fn exec_par_fidx(fx: u64, fxn: u64) -> u64 {
    px_fidx = 0;
    if fxn < 16 {
        return 0;
    }
    let nd = load64(fx);
    if nd > 16 || 16 + 8 * nd > fxn {
        return 0;
    }
    let i = 0;
    while i < 18 fuel 18 {
        let o = 8 * i;
        if i <= nd + 1 && o < fxn && fxn - o >= 8 {
            store64(bufaddr(px_fxb) + o, load64(fx + o));
        }
        i = i + 1;
    }
    px_fidx = 1;
    return 0;
}

// Word i of px_fxb (0 its count, 1 the writes' offset, 2 + j read j's).
fn px_fxw(i: u64) -> u64 {
    if i < 18 {
        return load64(bufaddr(px_fxb) + 8 * i);
    }
    return 0;
}

unitless exec_par_time "TL_PAR_TIME's switch (on: the split timers), read from the environment, not a time";
