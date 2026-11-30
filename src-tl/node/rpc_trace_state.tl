// The follower's state seam for tracing (node/rpc_trace.tl): every
// node/iface.tl state call goes through here to the backend's bk_state_*
// (it takes node/state_api.tl's place, scripts/node-follow/build.sh).
//
// Capture: while the RPC keeps blocks ("H" line), each block's first answer
// to every read (account, storage slot, config commitment, existence,
// non-empty storage; code by its hash) is recorded, a key written before it
// is read is never recorded (a later read sees the write), and the records
// are filed under the block's number at state_commit (dropped at
// state_abort). Records live in a ring and code in a table by hash.
//
// Code: a block's first read of a code hash adds a TrsKind.Code record (the
// hash at @56) and one reference to the table's entry; the references go
// when the block's records do (the ring wraps over them, a re-import of
// its number, a block that was not filed or aborted), and an entry with
// none is freed. Its bytes live in a heap of tc_code_cap bytes (128 MiB, or
// "H <port> <bytes> <code bytes>"), compacted when the free space is
// scattered; a block whose code does not fit drops the capture's oldest
// blocks until it does (their traces answer as lost ones), or is not filed.
// Code a replay creates is kept until the next replay or capture.
//
// Sizing: the ring covers the blocks the RPC keeps (node/rpc.tl's block
// ring), within tc_max = TC_RATIO times the block ring's bytes and at most
// TC_MAX, 4 GiB (a block's records took 1.6 to 2.8 times its block record
// on the mainnet, moderato and dev chain fixtures, 2.2 times (3.5 KB a
// block) live on mainnet). Its wrap point tc_cap starts at 0 and grows
// by each block that does not fit while the capture's oldest block is
// still in the block ring (a replay needs the block's record), so it holds
// as many blocks as the block ring does and touches only the memory that
// takes (the mapping is lazy); once the capture reaches back past the
// block ring's oldest block, or tc_max, it wraps and the oldest blocks' go
// first. tc_oldest() is the oldest traceable block, in the follower's
// summary line (trace_oldest) with the block ring's oldest (rpc_oldest),
// the bytes the ring holds (trace_bytes, over trace_blocks blocks) and
// the code table's (trace_code_bytes).
//
// Replay (trs_mode 2): reads answer from the replayed block's records and
// writes go to a scratch overlay that later reads see, so the block can be
// re-executed over the state its import saw, on the sparse and the full
// state build alike, without touching the backend. A read the records lack
// sets trs_miss (the replay is unavailable) and answers IfRes.Unavailable.

@deterministic;

const TC_RATIO = 4;             // capture ring bytes at most, per block ring byte
const TC_MAX = 4294967296;      // and at most this many bytes
const TC_STAGE = 33554432;      // one block's records while it imports (and a replay's)
const TC_SLOTS = 65536;         // blocks indexed by number % TC_SLOTS
// A record's kind (its first word).
enum TrsKind {
    Acct = 1,
    Slot,
    Cc,
    Exists,
    HasSt,
    Code = 7, // a code hash the block read (hash @56)
}

const TR_REC = 120;             // record: kind | status | nonce or value @16 | pad | addr 20 (24) @32 | key 32 @56 (an account's code hash) | value 32 @88 (a balance)
const TS_N = 1048576;           // seen / replay map entries (power of two)
const TC_CODE_N = 131072;       // code table entries (power of two)
const TC_CE = 64;               // entry: hash 32 | heap offset + 1 | length | references | temp (a replay's)
const TC_CODE_HEAP = 134217728; // default heap bytes
const TC_TMP_N = 4096;          // a replay's created codes at most
const TC_CHB = 8388608;         // TC_CODE_N * TC_CE: the code table's bytes
const TC_TMPB = 131072;         // TC_TMP_N * 32
const TS_NB = 8388608;          // TS_N * 8
const TC_STAGE_LAST = 33554312; // TC_STAGE - TR_REC: the last record's offset in a stage
const TC_HEAP_MAX = 140737488355328;   // 2^47: no mapping is larger

var trs_mode: u64;              // 0 pass-through (capturing when the RPC keeps blocks), 2 replay
var trs_miss: u64;              // a replay read had no record
var trs_ready: u64;
var tc_ring: u64;
var tc_max: u64;                // capture ring bytes at most (TC_RATIO x rs_cap): set once
var tc_cap: u64;                // wrap point (grows up to tc_max)
var tc_head: u64;               // next write offset
var tc_used: u64;               // bytes of the filed blocks the ring holds
var tc_fs: [u64; TC_SLOTS];     // filed slots in write order (ring)
var tc_fo: [u64; TC_SLOTS];     // their offsets when filed
var tc_ft: u64;                 // oldest
@capacity(TC_SLOTS, evict) var tc_fn: u64;
var tc_stage: u64;
var tc_sn: u64;                 // staged bytes
var tc_on: u64;                 // a block's capture is open
var tc_over: u64;               // its records outgrew the stage (not filed)
var tc_num: u64;                // its number
var tc_bnum: [u64; TC_SLOTS];   // number + 1 filed in the slot
var tc_boff: [u64; TC_SLOTS];   // logical ring offset
var tc_blen: [u64; TC_SLOTS];
var ts_key: u64;                // TS_N u64: key hash | 1, 0 empty
var ts_gen: u64;                // TS_N u64: generation of the entry
var ts_val: u64;                // TS_N u64: record address (replay) or 0 (seen)
var ts_g: u64;                  // current generation
var ts_n: u64;                  // entries this generation
var tc_ch: u64;                 // TC_CODE_N x TC_CE
var tc_cheap: u64;              // chunks: entry index + 1 (0 free) | length | code
var tc_code_cap: u64;           // heap bytes (0: TC_CODE_HEAP)
var tc_cheap_n: u64;            // tc_cheap's bytes (tc_code_cap when mapped): set once
var tc_chp: u64;                // heap bytes of live entries (trace_code_bytes)
var tc_cbump: u64;              // heap bytes written (live and freed)
var tc_cn: u64;                 // live entries
var tc_tmp: u64;                // TC_TMP_N x 32: hashes a replay created
@capacity(TC_TMP_N, drop) var tc_tmpn: u64;
var tc_z32: [u8; 32];           // 32 zero bytes (never written)
var trs_arena: u64;             // replay records (copies, overwritten by writes)
var trs_an: u64;
var trs_tmp: u64;               // 256 scratch
var trs_wiped: u64;             // replay: accounts destroyed (their unrecorded slots read zero)
// the accessors' mapping after rt_fatal (never reached: rt_fatal exits)
var trs_halt: [u8; 128];

@once fn trs_init() -> u64 {
    if trs_ready == 1 {
        return 0;
    }
    trs_ready = 1;
    let mx = TC_MAX;
    if rs_cap <= TC_MAX / TC_RATIO {
        mx = wmul(TC_RATIO, rs_cap);
    }
    tc_max = mx;
    tc_ring = nd_mmap(tc_max);
    tc_stage = nd_mmap(TC_STAGE);
    ts_key = nd_mmap(TS_NB);
    ts_gen = nd_mmap(TS_NB);
    ts_val = nd_mmap(TS_NB);
    tc_ch = nd_mmap(TC_CHB);
    if tc_code_cap == 0 {
        tc_code_cap = TC_CODE_HEAP;
    }
    let cc = tc_code_cap;
    if cc > TC_HEAP_MAX {
        cc = TC_HEAP_MAX;
    }
    tc_cheap_n = cc;
    tc_cheap = nd_mmap(tc_cheap_n);
    tc_tmp = nd_mmap(TC_TMPB);
    trs_arena = nd_mmap(TC_STAGE);
    trs_tmp = nd_alloc(256);
    ts_g = 1;
    return 0;
}

// The 64-bit key of (kind, addr20) and of (kind, addr20, key32).
@span(a20, 20) @pre(kind <= 7) fn trs_h0(kind: u64, a20: u64) -> u64 {
    let h = wmul(0x9E3779B97F4A7C15, kind + 1);
    let i = 0;
    while i < 20 fuel 20 {
        h = wmul(h ^ load8(a20 + i), 0x100000001B3);
        i = i + 1;
    }
    return h;
}

@total fn trs_fin(h: u64) -> u64 {
    let x = h ^ (h >> 29);
    x = wmul(x, 0xBF58476D1CE4E5B9);
    return x ^ (x >> 32);
}

@span(a20, 20) @pre(kind <= 7) fn trs_hash(kind: u64, a20: u64) -> u64 {
    return trs_fin(trs_h0(kind, a20));
}

@span(a20, 20, k32, 32) @pre(kind <= 7) fn trs_hash_k(kind: u64, a20: u64, k32: u64) -> u64 {
    let h = trs_h0(kind, a20);
    let i = 0;
    while i < 32 fuel 32 {
        h = wmul(h ^ load8(k32 + i), 0x100000001B3);
        i = i + 1;
    }
    return trs_fin(h);
}

// The map entry of key h this generation: its index, or TS_N when absent
// (create: made, value 0).
fn ts_find(h: u64, create: u64) -> u64 {
    if ts_gen == 0 || ts_key == 0 || ts_val == 0 {
        return TS_N;
    }
    let k = h | 1;
    let i = (h >> 3) & (TS_N - 1);
    let j = 0;
    while j < TS_N fuel TS_N {
        let e = (i + j) & (TS_N - 1);
        if load64(ts_gen + e * 8) != ts_g {
            if create == 0 || ts_n > TS_N / 2 {
                return TS_N;
            }
            store64(ts_gen + e * 8, ts_g);
            store64(ts_key + e * 8, k);
            store64(ts_val + e * 8, 0);
            ts_n = wadd(ts_n, 1);
            return e;
        }
        if load64(ts_key + e * 8) == k {
            return e;
        }
        j = j + 1;
    }
    return TS_N;
}

// Entry e's value, and a store to it.
fn ts_get(e: u64) -> u64 {
    if ts_val == 0 || e >= TS_N {
        return 0;
    }
    return load64(ts_val + e * 8);
}

fn ts_set(e: u64, v: u64) -> u64 {
    if ts_val == 0 || e >= TS_N {
        return 0;
    }
    store64(ts_val + e * 8, v);
    return 0;
}

fn ts_clear() -> u64 {
    if ts_g >= 18446744073709551615 {
        rt_fatal(99);
        return 0;
    }
    ts_g = ts_g + 1;
    ts_n = 0;
    return 0;
}

// ---- code by hash ------------------------------------------------------------

// The code table's entry i (TC_CE bytes).
@span(return, TC_CE) fn tc_ei(i: u64) -> u64 {
    if tc_ch == 0 || i >= TC_CODE_N {
        rt_fatal(99);
        return mem_sl(bufaddr(trs_halt), 128, 0, TC_CE);
    }
    return tc_ch + i * TC_CE;
}

// The index of entry address e (tc_code_find's), halting past the table.
fn tc_eix(e: u64) -> u64 {
    let b = tc_ch;
    if b == 0 || e < b {
        rt_fatal(99);
        return 0;
    }
    let i = (e - b) / TC_CE;
    if i >= TC_CODE_N {
        rt_fatal(99);
        return 0;
    }
    return i;
}

// The k bytes at offset o of the code heap (halts past it).
@span(return, k) fn tc_hp(o: u64, k: u64) -> u64 {
    if tc_cheap == 0 {
        rt_fatal(99);
        return mem_sl(bufaddr(trs_halt), 128, 0, k);
    }
    return mem_sl(tc_cheap, tc_cheap_n, o, k);
}

// The entry of hash h32, or the empty one it would take; 0 when its 64
// probes are all taken.
@span(h32, 32) fn tc_code_find(h32: u64) -> u64 {
    if tc_ch == 0 {
        return 0;
    }
    let i = load64(h32) & (TC_CODE_N - 1);
    let j = 0;
    while j < 64 fuel 64 {
        let e = tc_ch + ((i + j) & (TC_CODE_N - 1)) * TC_CE;
        if load64(e + 32) == 0 {
            return e;
        }
        if mem_eq(e, h32, 32) == 1 {
            return e;
        }
        j = j + 1;
    }
    return 0;
}

// A chunk's heap bytes for n code bytes (past any heap: RS_NONE).
@total fn tc_chunk(n: u64) -> u64 {
    if n > TC_HEAP_MAX {
        return RS_NONE;
    }
    return 16 + (n + 7) / 8 * 8;
}

// Moves the live chunks down over the freed ones.
fn tc_code_compact() -> u64 {
    let cap = tc_cheap_n;
    let r = 0;
    let w = 0;
    let t = 0;
    while r < tc_cbump && t < TC_CODE_HEAP fuel TC_CODE_HEAP {
        let hd = tc_hp(r, 16);
        let n = tc_chunk(load64(hd + 8));
        let ix = load64(hd);
        if n > cap || r > cap - n || w > cap - n {
            rt_fatal(99);
            return 0;
        }
        if ix != 0 {
            if w != r {
                mem_copy(tc_hp(w, n), tc_hp(r, n), n);
            }
            store64(tc_ei(ix - 1) + 32, w + 16 + 1);
            w = w + n;
        }
        r = r + n;
        t = t + 1;
    }
    tc_cbump = w;
    return 0;
}

// Frees entry e (backward-shift deletion: the probe chains stay whole).
fn tc_code_del(e: u64) -> u64 {
    let i = tc_eix(e);
    let ep = tc_ei(i);
    let off = load64(ep + 32);
    if off < 17 {
        rt_fatal(99);
        return 0;
    }
    store64(tc_hp(off - 17, 8), 0);
    let c = tc_chunk(load64(ep + 40));
    if c > tc_chp {
        tc_chp = 0;
    } else {
        tc_chp = tc_chp - c;
    }
    if tc_cn > 0 {
        tc_cn = tc_cn - 1;
    }
    let j = (i + 1) & (TC_CODE_N - 1);
    let t = 0;
    while j != i && t < TC_CODE_N fuel TC_CODE_N {
        let ej = tc_ei(j);
        let jo = load64(ej + 32);
        if jo == 0 {
            break;
        }
        let home = load64(ej) & (TC_CODE_N - 1);
        if ((j + TC_CODE_N - home) & (TC_CODE_N - 1)) >= ((j + TC_CODE_N - i) & (TC_CODE_N - 1)) {
            mem_copy(tc_ei(i), ej, TC_CE);
            if jo < 17 {
                rt_fatal(99);
                return 0;
            }
            store64(tc_hp(jo - 17, 8), i + 1);
            i = j;
        }
        j = (j + 1) & (TC_CODE_N - 1);
        t = t + 1;
    }
    hd_zero(tc_ei(i), TC_CE);
    return 0;
}

// The entry holding code (n bytes) by h32, made when absent (temp: a
// replay's, which never compacts); 0 when it does not fit.
@span(h32, 32) fn tc_code_put(h32: u64, code: u64, n: u64, temp: u64) -> u64 {
    let e = tc_code_find(h32);
    if e == 0 {
        return 0;
    }
    let ix = tc_eix(e);
    let ep = tc_ei(ix);
    if load64(ep + 32) != 0 {
        return e;
    }
    let need = tc_chunk(n);
    let cap = tc_cheap_n;
    let chp = tc_chp;
    if need < 16 || need > cap || chp > cap - need {
        return 0;
    }
    let b0 = tc_cbump;
    if b0 > cap || need > cap - b0 {
        if temp == 1 {
            return 0;
        }
        tc_code_compact();
    }
    let bump = tc_cbump;
    if bump > cap || need > cap - bump {
        return 0;
    }
    let c = tc_hp(bump, need);
    store64(c, ix + 1);
    store64(c + 8, n);
    mem_copy(c + 16, code, n);
    mem_copy(ep, h32, 32);
    store64(ep + 32, bump + 16 + 1);
    store64(ep + 40, n);
    store64(ep + 48, 0);
    store64(ep + 56, temp);
    tc_cbump = bump + need;
    tc_chp = chp + need;
    if tc_cn < 18446744073709551615 {
        tc_cn = tc_cn + 1;
    }
    return e;
}

// One more reference to code h32 (capture): made when absent, dropping
// the capture's oldest blocks until it fits; 0 when it cannot.
@span(h32, 32) fn tc_code_ref(h32: u64, code: u64, n: u64) -> u64 {
    if tc_chunk(n) > tc_cheap_n {
        return 0;
    }
    let k = 0;
    while k < 65537 fuel 65537 {
        let e = tc_code_put(h32, code, n, 0);
        if e != 0 {
            let ep = tc_ei(tc_eix(e));
            let rc = load64(ep + 48);
            if rc < RS_NONE {
                store64(ep + 48, rc + 1);
            }
            store64(ep + 56, 0);
            return 1;
        }
        if tc_fn == 0 {
            return 0;
        }
        tc_pop();
        k = k + 1;
    }
    return 0;
}

// One reference less to code h32; freed at none.
@span(h32, 32) fn tc_code_unref(h32: u64) -> u64 {
    let e = tc_code_find(h32);
    if e == 0 {
        return 0;
    }
    let ep = tc_ei(tc_eix(e));
    if load64(ep + 32) == 0 {
        return 0;
    }
    let c = load64(ep + 48);
    if c > 0 {
        c = c - 1;
        store64(ep + 48, c);
    }
    if c == 0 && load64(ep + 56) == 0 {
        tc_code_del(e);
    }
    return 0;
}

// Drops the references of the records at p (n bytes).
@span(p, n) fn tc_code_release(p: u64, n: u64) -> u64 {
    let o = 0;
    let t = 0;
    while o < n && t < TC_STAGE fuel TC_STAGE {
        if TR_REC > n - o {
            break;
        }
        let r = mem_sl(p, n, o, TR_REC);
        if load64(r) == TrsKind.Code {
            tc_code_unref(r + 56);
        }
        o = o + TR_REC;
        t = t + 1;
    }
    return 0;
}

// The stage's records' references, and those of slot s's filed block.
fn tc_release_stage() -> u64 {
    let sn = tc_sn;
    if tc_stage == 0 || sn > TC_STAGE {
        return 0;
    }
    return tc_code_release(tc_stage, sn);
}

fn tc_release_slot(s: u64) -> u64 {
    if s >= TC_SLOTS {
        return 0;
    }
    let l = tc_blen[s];
    return tc_code_release(tc_rp(tc_boff[s], l), l);
}

// The k bytes at offset o of the capture ring (halts past it).
@span(return, k) fn tc_rp(o: u64, k: u64) -> u64 {
    if tc_ring == 0 {
        rt_fatal(99);
        return mem_sl(bufaddr(trs_halt), 128, 0, k);
    }
    return mem_sl(tc_ring, tc_max, o, k);
}

// Frees the codes the last replay created that no block references.
fn tc_code_tmp_clear() -> u64 {
    if tc_tmp == 0 {
        tc_tmpn = 0;
        return 0;
    }
    let i = 0;
    while i < tc_tmpn && i < TC_TMP_N fuel TC_TMP_N {
        if tc_tmp == 0 {
            return 0;
        }
        let e = tc_code_find(tc_tmp + i * 32);
        if e != 0 {
            let ep = tc_ei(tc_eix(e));
            if load64(ep + 32) != 0 && load64(ep + 56) == 1 {
                store64(ep + 56, 0);
                if load64(ep + 48) == 0 {
                    tc_code_del(e);
                }
            }
        }
        i = i + 1;
    }
    tc_tmpn = 0;
    return 0;
}

// ---- capture -------------------------------------------------------------------

fn tc_begin(number: BlockNum) -> u64 {
    trs_init();
    if tc_on == 1 {
        tc_release_stage();
    }
    tc_code_tmp_clear();
    tc_on = 1;
    tc_over = 0;
    tc_sn = 0;
    tc_num = number;
    ts_clear();
    return 0;
}

// 1 when key h is new this block (and marks it seen).
fn tc_first(h: u64) -> u64 {
    let e = ts_find(h, 1);
    if e == TS_N {
        tc_over = 1;
        return 0;
    }
    if ts_get(e) != 0 {
        return 0;
    }
    ts_set(e, 1);
    return 1;
}

// A staged record (zeroed): its stage offset + 1, or 0 when the stage is
// full.
@span(a20, 20) fn tc_rec(kind: TrsKind, st: u64, a20: u64) -> u64 {
    let sn = tc_sn;
    if sn > TC_STAGE_LAST || tc_stage == 0 {
        tc_over = 1;
        return 0;
    }
    let r = tc_stage + sn;
    let i = 0;
    while i < 15 fuel 15 {
        store64(r + 8 * i, 0);
        i = i + 1;
    }
    store64(r, kind);
    store64(r + 8, st);
    mem_copy(r + 32, a20, 20);
    tc_sn = sn + TR_REC;
    return sn + 1;
}

// Staged record x (tc_rec's).
@span(return, TR_REC) fn tc_srec(x: u64) -> u64 {
    if tc_stage == 0 || x == 0 || x > TC_STAGE_LAST + 1 {
        rt_fatal(99);
        return mem_sl(bufaddr(trs_halt), 128, 0, TR_REC);
    }
    return tc_stage + (x - 1);
}

// 1 when fifo entry f still holds its slot's records.
fn tc_live(f: u64) -> u64 {
    if f >= TC_SLOTS {
        return 0;
    }
    let s = tc_fs[f];
    if s >= TC_SLOTS {
        return 0;
    }
    return tc_bnum[s] != 0 && tc_boff[s] == tc_fo[f];
}

// Drops the oldest fifo entry (and its records when it holds them).
fn tc_pop() -> u64 {
    let ft = tc_ft;
    if ft >= TC_SLOTS {
        rt_fatal(99);
        return 0;
    }
    if tc_live(ft) == 1 {
        let s = tc_fs[ft];
        if s < TC_SLOTS {
            tc_bnum[s] = 0;
            let l = tc_blen[s];
            if l > tc_used {
                tc_used = 0;
            } else {
                tc_used = tc_used - l;
            }
            tc_release_slot(s);
        }
    }
    tc_ft = (ft + 1) % TC_SLOTS;
    if tc_fn > 0 {
        tc_fn = tc_fn - 1;
    }
    return 0;
}

// The oldest block whose records the ring holds, or RS_NONE.
fn tc_oldest() -> u64 {
    let i = 0;
    while i < tc_fn && i < TC_SLOTS fuel TC_SLOTS {
        let f = (tc_ft + i) % TC_SLOTS;
        if tc_live(f) == 1 {
            let bn = tc_bnum[tc_fs[f] % TC_SLOTS];
            if bn != 0 {
                return bn - 1;
            }
        }
        i = i + 1;
    }
    return RS_NONE;
}

// The blocks whose records the ring holds.
fn tc_blocks() -> u64 {
    let n = 0;
    let i = 0;
    while i < tc_fn && i < TC_SLOTS fuel TC_SLOTS {
        if tc_live((tc_ft + i) % TC_SLOTS) == 1 {
            n = wadd(n, 1);
        }
        i = i + 1;
    }
    return n;
}

// The ring bytes a block of n record bytes takes: at least 8, so a block
// that read nothing (an empty one) still has a place in the ring's order.
@total fn tc_room(n: u64) -> u64 {
    if n < 8 {
        return 8;
    }
    return n;
}

// Room for n bytes of records (as rpc.tl's rs_alloc): grows the wrap point
// while the capture reaches back no further than the block ring, else
// wraps, evicting the records it overlaps; returns the offset.
fn tc_alloc(n: u64) -> u64 {
    let mx = tc_max;
    if n > mx {
        rt_fatal(99);
        return 0;
    }
    let h = tc_head;
    let hn = RS_NONE;
    if h <= mx - n {
        hn = h + n;
    }
    if hn == RS_NONE || hn > tc_cap {
        let co = tc_oldest();
        let ro = rs_oldest();
        if hn != RS_NONE && (co == RS_NONE || ro == RS_NONE || co >= ro) {
            tc_cap = hn;
        } else {
            let t = 0;
            while tc_fn > 0 && t < TC_SLOTS && tc_fo[tc_ft % TC_SLOTS] >= h fuel TC_SLOTS {
                tc_pop();
                t = t + 1;
            }
            h = 0;
            hn = n;
        }
    }
    let t2 = 0;
    while tc_fn > 0 && t2 < TC_SLOTS fuel TC_SLOTS {
        let ft = tc_ft % TC_SLOTS;
        if tc_live(ft) == 1 {
            let o = tc_fo[ft];
            let rm = tc_room(tc_blen[tc_fs[ft] % TC_SLOTS]);
            if o <= mx && rm <= mx - o {
                if o + rm <= h || o >= hn {
                    break;
                }
            }
        }
        tc_pop();
        t2 = t2 + 1;
    }
    tc_head = hn;
    return h;
}

fn tc_commit() -> u64 {
    if tc_on == 0 {
        return 0;
    }
    tc_on = 0;
    let s = tc_num % TC_SLOTS;
    // a re-imported number (a reorg) or a slot reused: its old records go
    if tc_bnum[s] != 0 {
        tc_bnum[s] = 0;
        let l = tc_blen[s];
        if l > tc_used {
            tc_used = 0;
        } else {
            tc_used = tc_used - l;
        }
        tc_release_slot(s);
    }
    let sn = tc_sn;
    if tc_over == 1 || sn > tc_max / 4 || tc_stage == 0 || sn > TC_STAGE || tc_num >= RS_NONE {
        tc_release_stage();
        return 0;
    }
    let p = tc_alloc(tc_room(sn));
    mem_copy(tc_rp(p, sn), tc_stage, sn);
    tc_bnum[s] = wadd(tc_num, 1);
    tc_boff[s] = p;
    tc_blen[s] = sn;
    if tc_used <= RS_NONE - sn {
        tc_used = wadd(tc_used, sn);
    }
    if tc_fn >= TC_SLOTS {
        tc_pop();               // the oldest fifo entry goes
    }
    let fnn = tc_fn;
    if fnn >= TC_SLOTS {
        rt_fatal(99);
        return 0;
    }
    let i = (tc_ft % TC_SLOTS + fnn) % TC_SLOTS;
    tc_fs[i] = s;
    tc_fo[i] = p;
    tc_fn = fnn + 1;
    return 0;
}

// The records of block number: their ring offset + 1 (length in
// tc_found_len), or 0 when they were not kept or the ring has overwritten
// them.
var tc_found_len: Len;
fn tc_block(number: BlockNum) -> u64 {
    if trs_ready == 0 {
        return 0;
    }
    let s = number % TC_SLOTS;
    if number == RS_NONE || tc_bnum[s] != number + 1 {
        return 0;
    }
    let o = tc_boff[s];
    if o >= RS_NONE {
        return 0;
    }
    tc_found_len = tc_blen[s];
    return o + 1;
}

// ---- replay ----------------------------------------------------------------------

// Replay record r (trs_get's address in trs_arena), halting past it.
@span(return, TR_REC) fn trs_rec(r: u64) -> u64 {
    let b = trs_arena;
    if b != 0 && r >= b {
        let o = r - b;
        if o <= TC_STAGE_LAST {
            return mem_sl(trs_arena_m(), TC_STAGE, o, TR_REC);
        }
    }
    rt_fatal(99);
    return mem_sl(bufaddr(trs_halt), 128, 0, TR_REC);
}

// trs_arena (TC_STAGE bytes once trs_init ran; halts before).
@span(return, TC_STAGE) fn trs_arena_m() -> u64 {
    if trs_arena == 0 {
        rt_fatal(99);
        return mem_sl(bufaddr(trs_halt), 128, 0, TC_STAGE);
    }
    return trs_arena;
}

// Ring record r (trs_fb_find's address in tc_ring), halting past it.
@span(return, TR_REC) fn tc_rrec(r: u64) -> u64 {
    let b = tc_ring;
    if b != 0 && r >= b {
        let o = r - b;
        return tc_rp(o, TR_REC);
    }
    rt_fatal(99);
    return mem_sl(bufaddr(trs_halt), 128, 0, TR_REC);
}

// Loads block number's records into the map: 0 ok, 1 not kept.
fn trs_load(number: BlockNum) -> u64 {
    let p1 = tc_block(number);
    if p1 == 0 {
        return 1;
    }
    let p = p1 - 1;
    tc_code_tmp_clear();
    ts_clear();
    trs_an = 0;
    trs_wiped = 0;
    trs_miss = 0;
    trs_bnum = number;
    let n = tc_found_len;
    if n > TC_STAGE {
        return 1;
    }
    let src = tc_rp(p, n);
    let a = trs_arena_m();
    let o = 0;
    let t = 0;
    while o < n && t < TC_STAGE fuel TC_STAGE {
        if TR_REC > n - o {
            break;
        }
        let r = mem_sl(a, TC_STAGE, o, TR_REC);
        mem_copy(r, src + o, TR_REC);
        let kind = TrsKind(load64(r));
        if kind == TrsKind.Slot {
            let e = ts_find(trs_hash_k(kind, r + 32, r + 56), 1);
            if e != TS_N {
                ts_set(e, r);
            }
        } else if kind != TrsKind.Code && kind <= TrsKind.Code {
            let e2 = ts_find(trs_hash(kind, r + 32), 1);
            if e2 != TS_N {
                ts_set(e2, r);
            }
        }
        o = o + TR_REC;
        t = t + 1;
    }
    trs_an = n;
    return 0;
}

// The replay record of a key (k32: a slot's, else ignored), made (zeroed,
// status IfRes.Ok) when create; 0 when absent.
@span(a20, 20, k32, 32) @pre(kind <= 7) fn trs_get(kind: u64, a20: u64, k32: u64, create: u64) -> u64 {
    let h = 0;
    if kind == TrsKind.Slot {
        h = trs_hash_k(kind, a20, k32);
    } else {
        h = trs_hash(kind, a20);
    }
    let e = ts_find(h, create);
    if e == TS_N {
        return 0;
    }
    let r = ts_get(e);
    if r != 0 || create == 0 {
        return r;
    }
    let an = trs_an;
    if an > TC_STAGE_LAST {
        return 0;
    }
    let a = trs_arena_m();
    let rp = a + an;
    trs_an = an + TR_REC;
    let i = 0;
    while i < 15 fuel 15 {
        store64(rp + 8 * i, 0);
        i = i + 1;
    }
    store64(rp, kind);
    mem_copy(rp + 32, a20, 20);
    if kind == TrsKind.Slot {
        mem_copy(rp + 56, k32, 32);
    }
    ts_set(e, rp);
    return rp;
}

@total fn trs_missed() -> u64 {
    trs_miss = 1;
    return IfRes.Unavailable;
}

// 1 when addr20 was destroyed during the replay.
@span(addr20, 20) fn trs_is_wiped(addr20: u64) -> u64 {
    let r = trs_get(6, addr20, bufaddr(tc_z32), 0);
    return r != 0;
}

// ---- later-state fallback (debug_traceCall txIndex) ------------------------------
// trs_fb 1 (node/rpc_trace_call.tl, only while a txIndex call runs): a key
// the replayed block's records lack kept its value through that block, so
// the first later block that read it recorded the same value; with none, on
// the full state, the backend's head value is it (an import reads every key
// before it changes it, and every later block's records must be kept). A
// later block that touched the address without the read's own record (or,
// for the storage-emptiness read, any slot of it) leaves the key
// unavailable, as do the EIP-2935 history slots, written unread each block.
// trs_fb_find: 0 unavailable, 1 the head state, else the record (k32: a
// slot's key, else ignored).

var trs_fb: u64;
var trs_bnum: u64;              // the replayed block (trs_load)

@span(a20, 20, k32, 32) fn trs_fb_find(kind: TrsKind, a20: u64, k32: u64) -> u64 {
    if trs_fb == 0 {
        return 0;
    }
    if load8(a20) == 0 && load8(a20 + 1) == 0 && load8(a20 + 2) == 0xf9 && load8(a20 + 3) == 0x08 && load8(a20 + 18) == 0x29 && load8(a20 + 19) == 0x35 {
        return 0;
    }
    if trs_bnum >= RS_NONE {
        return 0;
    }
    let b = trs_bnum + 1;
    let u = 0;
    while b <= rs_head && u < TC_SLOTS fuel TC_SLOTS {
        let p1 = tc_block(b);
        if p1 == 0 {
            return 0;
        }
        let n = tc_found_len;
        if n > TC_STAGE {
            return 0;
        }
        let p = tc_rp(p1 - 1, n);
        let seen = 0;
        let o = 0;
        let t = 0;
        while o < n && t < TC_STAGE fuel TC_STAGE {
            if TR_REC > n - o {
                break;
            }
            let r = mem_sl(p, n, o, TR_REC);
            if load64(r) != TrsKind.Code && mem_eq(r + 32, a20, 20) == 1 {
                let kd = load64(r);
                if kd == kind && (kind != TrsKind.Slot || mem_eq(r + 56, k32, 32) == 1) {
                    return r;
                }
                // (tempo.tl's write-back reads a commitment before it
                // writes one, so a block without its record left it)
                if kind != TrsKind.Slot && kind != TrsKind.Cc && (kind == TrsKind.HasSt || kd != TrsKind.Slot) {
                    seen = 1;
                }
            }
            o = o + TR_REC;
            t = t + 1;
        }
        if seen == 1 {
            return 0;
        }
        if b >= RS_NONE {
            return 0;
        }
        b = b + 1;
        u = u + 1;
    }
    if na_full_state == 0 {
        return 0;
    }
    return 1;
}

// ---- the iface.tl state calls ----------------------------------------------------

fn state_begin_block(number: BlockNum, parent_root32: StateRoot) -> u64 {
    if rpc_on == 1 && trs_mode == 0 {
        tc_begin(number);
    }
    if_par_veto = 0;
    if tc_on == 1 || trs_mode != 0 {
        if_par_veto = 1;
    }
    let r = bk_state_begin_block(number, parent_root32);
    if pax_wl == 1 {
        pax_lg_begin(r);         // exec/par_ahead.tl's write log
    }
    return r;
}

fn state_commit() -> u64 {
    if tc_on == 1 {
        tc_commit();
    }
    let r = bk_state_commit();
    if pax_wl == 1 {
        pax_lg_commit();
    }
    return r;
}

fn state_abort() -> u64 {
    if tc_on == 1 {
        tc_release_stage();
    }
    tc_on = 0;
    let r = bk_state_abort();
    if pax_wl == 1 {
        pax_lg_abort();
    }
    return r;
}

@unspecced("if_nonce is the nonce word of a traced prestate record: no term names it") @span(addr20, 20, bal32, 32, codehash32, 32) fn state_account(addr20: u64, bal32: u64, codehash32: CodeHash) -> u64 {
    if trs_mode == 2 {
        let r = trs_get(TrsKind.Acct, addr20, bufaddr(tc_z32), 0);
        if r == 0 {
            if trs_is_wiped(addr20) == 1 {
                if_nonce = 0;
                hd_zero(bal32, 32);
                mem_copy(codehash32, imp_ehash, 32);
                return IfRes.Ok;
            }
            let fr = trs_fb_find(TrsKind.Acct, addr20, bufaddr(tc_z32));
            if fr == 1 {
                return bk_state_account(addr20, bal32, codehash32);
            }
            if fr > 1 {
                let q = tc_rrec(fr);
                if_nonce = load64(q + 16);
                mem_copy(bal32, q + 88, 32);
                mem_copy(codehash32, q + 56, 32);
                return load64(q + 8);
            }
            return trs_missed();
        }
        let q2 = trs_rec(r);
        if_nonce = load64(q2 + 16);
        mem_copy(bal32, q2 + 88, 32);
        mem_copy(codehash32, q2 + 56, 32);
        return load64(q2 + 8);
    }
    let st = bk_state_account(addr20, bal32, codehash32);
    if tc_on == 1 && tc_first(trs_hash(TrsKind.Acct, addr20)) == 1 {
        let x = tc_rec(TrsKind.Acct, st, addr20);
        if x != 0 {
            let r2 = tc_srec(x);
            store64(r2 + 16, if_nonce);
            mem_copy(r2 + 88, bal32, 32);
            mem_copy(r2 + 56, codehash32, 32);
        }
    }
    return st;
}

@span(addr20, 20, bal32, 32, codehash32, 32) fn state_set_account(addr20: u64, nonce: Nonce, bal32: u64, codehash32: CodeHash) -> u64 {
    if trs_mode == 2 {
        let r = trs_get(TrsKind.Acct, addr20, bufaddr(tc_z32), 1);
        if r == 0 {
            return trs_missed();
        }
        let q = trs_rec(r);
        store64(q + 8, IfRes.Ok);
        store64(q + 16, nonce);
        mem_copy(q + 88, bal32, 32);
        mem_copy(q + 56, codehash32, 32);
        let x = trs_get(TrsKind.Exists, addr20, bufaddr(tc_z32), 1);
        if x != 0 {
            store64(trs_rec(x) + 16, 1);
        }
        return IfRes.Ok;
    }
    if tc_on == 1 {
        tc_first(trs_hash(TrsKind.Acct, addr20));
        tc_first(trs_hash(TrsKind.Exists, addr20));
    }
    let r2 = bk_state_set_account(addr20, nonce, bal32, codehash32);
    if pax_wl == 1 {
        pax_lg_failed(r2);
        pax_lg_acct(addr20, nonce, bal32, codehash32);
    }
    return r2;
}

@span(addr20, 20, slot32, 32, out32, 32) fn state_sload(addr20: u64, slot32: u64, out32: u64) -> u64 {
    if trs_mode == 2 {
        let r = trs_get(TrsKind.Slot, addr20, slot32, 0);
        if r == 0 {
            if trs_is_wiped(addr20) == 1 {
                hd_zero(out32, 32);
                return IfRes.Ok;
            }
            let fr = trs_fb_find(TrsKind.Slot, addr20, slot32);
            if fr == 1 {
                return bk_state_sload(addr20, slot32, out32);
            }
            if fr > 1 {
                let q = tc_rrec(fr);
                mem_copy(out32, q + 88, 32);
                return load64(q + 8);
            }
            return trs_missed();
        }
        let q2 = trs_rec(r);
        mem_copy(out32, q2 + 88, 32);
        return load64(q2 + 8);
    }
    let st = bk_state_sload(addr20, slot32, out32);
    if tc_on == 1 && tc_first(trs_hash_k(TrsKind.Slot, addr20, slot32)) == 1 {
        let x = tc_rec(TrsKind.Slot, st, addr20);
        if x != 0 {
            let r2 = tc_srec(x);
            mem_copy(r2 + 56, slot32, 32);
            mem_copy(r2 + 88, out32, 32);
        }
    }
    return st;
}

@span(addr20, 20, slot32, 32, val32, 32) fn state_sstore(addr20: u64, slot32: u64, val32: u64) -> u64 {
    if trs_mode == 2 {
        let r = trs_get(TrsKind.Slot, addr20, slot32, 1);
        if r == 0 {
            return trs_missed();
        }
        let q = trs_rec(r);
        store64(q + 8, IfRes.Ok);
        mem_copy(q + 88, val32, 32);
        return IfRes.Ok;
    }
    if tc_on == 1 {
        tc_first(trs_hash_k(TrsKind.Slot, addr20, slot32));
    }
    let r2 = bk_state_sstore(addr20, slot32, val32);
    if pax_wl == 1 {
        pax_lg_failed(r2);
        pax_lg_slot(addr20, slot32, val32);
    }
    return r2;
}

// The write-back's trie-key offer (exec/tempo.tl tp_hk): not taken here.
@total @span(k32, 32, h32, 32) fn state_hslot_offer(k32: u64, h32: u64) -> u64 {
    return 0;
}

@span(codehash32, 32) fn state_code(codehash32: CodeHash) -> u64 {
    if trs_mode == 2 {
        let e = tc_code_find(codehash32);
        let live = 0;
        if e != 0 {
            live = load64(tc_ei(tc_eix(e)) + 32) != 0;
        }
        if live == 0 {
            // code by hash never changes: the backend's when it has it
            if trs_fb == 1 && na_full_state == 1 && bk_state_code(codehash32) == IfRes.Ok {
                return IfRes.Ok;
            }
            if_code = 0;
            if_code_len = 0;
            return trs_missed();
        }
        let ep = tc_ei(tc_eix(e));
        let o1 = load64(ep + 32);
        let n = load64(ep + 40);
        if o1 == 0 {
            return trs_missed();
        }
        if_code = tc_hp(o1 - 1, n);
        if_code_len = n;
        return IfRes.Ok;
    }
    let st = bk_state_code(codehash32);
    if tc_on == 1 && st == IfRes.Ok && tc_first(trs_hash_k(TrsKind.Code, bufaddr(tc_z32), codehash32)) == 1 {
        if tc_code_ref(codehash32, if_code, if_code_len) == 0 {
            tc_over = 1;
        } else {
            let x = tc_rec(TrsKind.Code, IfRes.Ok, bufaddr(tc_z32));
            if x == 0 {
                tc_code_unref(codehash32);
            } else {
                mem_copy(tc_srec(x) + 56, codehash32, 32);
            }
        }
    }
    return st;
}

@span(addr20, 20, code, code_len) fn state_set_code(addr20: u64, code: u64, code_len: Len) -> u64 {
    if trs_mode == 2 {
        if trs_tmp == 0 {
            return IfRes.Ok;
        }
        keccak256(code, code_len, trs_tmp);
        if trs_tmp == 0 {
            return IfRes.Ok;
        }
        let e = tc_code_find(trs_tmp);
        let n = tc_tmpn;
        if e != 0 && n < TC_TMP_N && tc_tmp != 0 {
            if load64(tc_ei(tc_eix(e)) + 32) == 0 && trs_tmp != 0 {
                if tc_code_put(trs_tmp, code, code_len, 1) != 0 && tc_tmp != 0 && trs_tmp != 0 {
                    mem_copy(tc_tmp + n * 32, trs_tmp, 32);
                    tc_tmpn = n + 1;
                }
            }
        }
        return IfRes.Ok;
    }
    let r = bk_state_set_code(addr20, code, code_len);
    if pax_wl == 1 {
        pax_lg_failed(r);
        pax_lg_code(addr20, code, code_len);
    }
    return r;
}

@span(addr20, 20, out32, 32) fn state_config_commitment(addr20: u64, out32: u64) -> u64 {
    if trs_mode == 2 {
        let r = trs_get(TrsKind.Cc, addr20, bufaddr(tc_z32), 0);
        if r == 0 {
            if trs_is_wiped(addr20) == 1 {
                hd_zero(out32, 32);
                return IfRes.Ok;
            }
            let fr = trs_fb_find(TrsKind.Cc, addr20, bufaddr(tc_z32));
            if fr == 1 {
                return bk_state_config_commitment(addr20, out32);
            }
            if fr > 1 {
                let q = tc_rrec(fr);
                mem_copy(out32, q + 88, 32);
                return load64(q + 8);
            }
            return trs_missed();
        }
        let q2 = trs_rec(r);
        mem_copy(out32, q2 + 88, 32);
        return load64(q2 + 8);
    }
    let st = bk_state_config_commitment(addr20, out32);
    if tc_on == 1 && tc_first(trs_hash(TrsKind.Cc, addr20)) == 1 {
        let x = tc_rec(TrsKind.Cc, st, addr20);
        if x != 0 {
            mem_copy(tc_srec(x) + 88, out32, 32);
        }
    }
    return st;
}

@span(addr20, 20, h32, 32) fn state_set_config_commitment(addr20: u64, h32: u64) -> u64 {
    if trs_mode == 2 {
        let r = trs_get(TrsKind.Cc, addr20, bufaddr(tc_z32), 1);
        if r == 0 {
            return trs_missed();
        }
        let q = trs_rec(r);
        store64(q + 8, IfRes.Ok);
        mem_copy(q + 88, h32, 32);
        return IfRes.Ok;
    }
    if tc_on == 1 {
        tc_first(trs_hash(TrsKind.Cc, addr20));
    }
    let r2 = bk_state_set_config_commitment(addr20, h32);
    if pax_wl == 1 {
        pax_lg_failed(r2);
        pax_lg_cc(addr20, h32);
    }
    return r2;
}

@span(addr20, 20) fn state_exists(addr20: u64) -> u64 {
    if trs_mode == 2 {
        let r = trs_get(TrsKind.Exists, addr20, bufaddr(tc_z32), 0);
        if r == 0 {
            if trs_is_wiped(addr20) == 1 {
                return 0;
            }
            let fr = trs_fb_find(TrsKind.Exists, addr20, bufaddr(tc_z32));
            if fr == 1 {
                return bk_state_exists(addr20);
            }
            if fr > 1 {
                return load64(tc_rrec(fr) + 16);
            }
            trs_miss = 1;
            return 0;
        }
        return load64(trs_rec(r) + 16);
    }
    let v = bk_state_exists(addr20);
    if tc_on == 1 && tc_first(trs_hash(TrsKind.Exists, addr20)) == 1 {
        let x = tc_rec(TrsKind.Exists, IfRes.Ok, addr20);
        if x != 0 {
            store64(tc_srec(x) + 16, v);
        }
    }
    return v;
}

// 1 when the replay's records hold a non-zero slot of addr20 (written or
// recorded); with clear, they are zeroed instead (its destruction).
@span(addr20, 20) fn trs_slots_of(addr20: u64, clear: u64) -> u64 {
    let n = trs_an;
    if n > TC_STAGE {
        return 0;
    }
    let a = trs_arena_m();
    let o = 0;
    let t = 0;
    while o < n && t < TC_STAGE fuel TC_STAGE {
        if TR_REC > n - o {
            break;
        }
        let s = mem_sl(a, TC_STAGE, o, TR_REC);
        if load64(s) == TrsKind.Slot && mem_eq(s + 32, addr20, 20) == 1 {
            if clear == 1 {
                hd_zero(s + 88, 32);
            } else if hd_iszero(s + 88, 32) == 0 {
                return 1;
            }
        }
        o = o + TR_REC;
        t = t + 1;
    }
    return 0;
}

@span(addr20, 20) fn state_has_storage(addr20: u64) -> u64 {
    if trs_mode == 2 {
        let w = trs_is_wiped(addr20);
        // a non-zero slot written (or recorded) for it answers 1
        if trs_slots_of(addr20, 0) == 1 {
            return 1;
        }
        if w == 1 {
            return 0;
        }
        let r = trs_get(TrsKind.HasSt, addr20, bufaddr(tc_z32), 0);
        if r == 0 {
            let fr = trs_fb_find(TrsKind.HasSt, addr20, bufaddr(tc_z32));
            if fr == 1 {
                return bk_state_has_storage(addr20);
            }
            if fr > 1 {
                return load64(tc_rrec(fr) + 16);
            }
            trs_miss = 1;
            return 0;
        }
        return load64(trs_rec(r) + 16);
    }
    let v = bk_state_has_storage(addr20);
    if tc_on == 1 && tc_first(trs_hash(TrsKind.HasSt, addr20)) == 1 {
        let x = tc_rec(TrsKind.HasSt, IfRes.Ok, addr20);
        if x != 0 {
            store64(tc_srec(x) + 16, v);
        }
    }
    return v;
}

@span(addr20, 20) fn state_destroy(addr20: u64) -> u64 {
    if trs_mode == 2 {
        trs_get(6, addr20, bufaddr(tc_z32), 1);
        trs_slots_of(addr20, 1);
        let r = trs_get(TrsKind.Acct, addr20, bufaddr(tc_z32), 1);
        if r != 0 {
            let q = trs_rec(r);
            store64(q + 8, IfRes.Ok);
            store64(q + 16, 0);
            hd_zero(q + 88, 32);
            mem_copy(q + 56, imp_ehash, 32);
        }
        r = trs_get(TrsKind.Cc, addr20, bufaddr(tc_z32), 1);
        if r != 0 {
            let q2 = trs_rec(r);
            store64(q2 + 8, IfRes.Ok);
            hd_zero(q2 + 88, 32);
        }
        r = trs_get(TrsKind.Exists, addr20, bufaddr(tc_z32), 1);
        if r != 0 {
            store64(trs_rec(r) + 16, 0);
        }
        return IfRes.Ok;
    }
    if tc_on == 1 {
        tc_first(trs_hash(TrsKind.Acct, addr20));
        tc_first(trs_hash(TrsKind.Cc, addr20));
        tc_first(trs_hash(TrsKind.Exists, addr20));
        tc_first(trs_hash(TrsKind.HasSt, addr20));
    }
    let r2 = bk_state_destroy(addr20);
    if pax_wl == 1 {
        pax_lg_failed(r2);
        pax_lg_destroy(addr20);
    }
    return r2;
}
