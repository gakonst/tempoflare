// xe_aix.tl: xe's account index (prefix xai_): a 20-byte address -> its
// u32 account index (the column offset of every per-account SoA column in
// xe_kern.tl), in region XM_R_AIX of xe_mem's plan.
//
// One 32-byte cell per slot, half a line, so a lookup reads one line:
//   address 20 @0 | zero 4 @20 | idx + 1 u64 @24 (0: empty)
// Open addressing with linear probing at load <= 0.5, no deletion (an
// account keeps its index for the life of the process; the cold tier
// owns eviction). The home is a keyed hash of the whole address (keys
// drawn at startup, before any fork), so addresses ground to share bytes
// don't share homes. Measured on the bench box (xe_sys.sh probe, 1M
// accounts, hugetlb, prefetch 16 ahead): 19.0 ns per lookup with 32-byte
// cells vs 56.0 with a 16-byte fingerprint cell and the address in a
// second column (docs/EXEC_ENGINE.md, "Allocation and layout").
//
// One writer (admission) assigns indexes in order 0, 1, ...; any process
// forked after xm_open reads. A cell is published by its idx word, stored
// after the address (x86 keeps stores in order), so a reader that sees
// idx + 1 != 0 sees the whole address.
//
// The table has XAI_PCAP (32) tail cells after its cap, and a probe never
// wraps: the 32 cells from a home are one contiguous 1 KiB run, so the
// probe loop indexes cells with checked loads (one trusted accessor per
// lookup, xai_run, not one per cell).
// The hot path probes at most XAI_PCAP (32) cells, so every hot function
// has a proven static bound (@insns, no @cost). An insert whose probe run
// is longer goes to the overflow stash (XAI_OVF entries after the cells,
// scanned only off the hot path), and a lookup that reads 32 occupied
// cells without its address answers XAI_SLOW: the caller asks the stash
// (xai_find_slow / xai_insert_slow, or xai_get / xai_put for both). Runs
// only grow (no deletion), so an address in the cells is always within 32
// of its home and one in the stash always has a full run there. At load
// <= 0.5 with the keyed home a run of 32 is astronomically rare; each one
// is counted (xai_slow_count, xai_over_count) and tests/xe_aix forces
// them with a shorter cap.
//
//   xai_plan(cap)        before xm_open: cap cells (a power of two)
//   xai_init(maxa, seed) after xm_open: at most maxa accounts (<= cap / 2)
//   xai_find(a)          idx, XAI_NONE, or XAI_SLOW (ask the stash)
//   xai_insert(a)        idx (assigned when new), XAI_NONE when full, or
//                        XAI_SLOW (xai_insert_slow puts it in the stash)
//   xai_find_many / xai_insert_many   n <= XAI_B addresses: every home
//                        hashed once, then the lookups with the home lines
//                        prefetched XAI_PF ahead; XAI_SLOW entries as above
//   xai_pf(a)            prefetch a's home line (one stage ahead)

@deterministic;

const XAI_CE = 32;
const XAI_NONE = 4294967295;
const XAI_SLOW = 4294967294;      // the probe ran XAI_PCAP occupied cells: ask the stash
const XAI_RUN = 18446744073709551615;  // xai_slot_r: no match nor empty cell within the cap
const XAI_HALT = 85;
const XAI_CAPMAX = 67108864;      // 2^26 cells, 2 GiB
const XAI_B = 256;                // addresses a batch
const XAI_BA = 5120;              // XAI_B * 20
const XAI_BO = 2048;              // XAI_B * 8
const XAI_PF = 8;                 // lookups prefetched ahead in a batch
const XAI_PCAP = 32;              // cells a hot probe reads at most
const XAI_OVF = 4096;             // stash entries (32 bytes each, after a 64-byte header)
const XAI_SB = 131136;            // the stash's bytes: 64 + XAI_OVF * XAI_CE
const XAI_RB = 1024;              // a run: XAI_PCAP cells from a home

@keyed(xai_k0) var xai_t: u64;                   // the cells: XM_R_AIX, XAI_CE * (xai_cap + XAI_PCAP) bytes, then the stash
@keyed(xai_k0) var xai_s: u64;                   // the stash: count u64 @0 (the writer's, shared), entries from 64
@range(67108864) var xai_cap: u64;
@range(4294967295) var xai_maxa: u64;
@range(4294967295) var xai_n: u64;          // accounts assigned (the writer's)
@range(32) var xai_pc: u64;                 // the probe cap in use: XAI_PCAP (tests lower it)
// The cells and the stash are @keyed(xai_k0) (tl0c/det.tl): xai_home reads
// the keys; every walk of the cells is a probe through xai_run / xai_sat, and
// no loop names the tables. xai_k1 and xai_k2 are read only there too, but
// the rule checks one key a table. Which addresses go to the stash (an
// XAI_SLOW answer) depends on the seed xai_init is given.
var xai_k0: u64;                  // hash keys
var xai_k1: u64;
var xai_k2: u64;
var xai_nslow: u64;               // this process's lookups that answered XAI_SLOW
var xai_nover: u64;               // addresses the writer put in the stash
var xai_hb: [u64; 256];           // a batch's runs: xai_run of each address's home (XAI_B)

// Plan cap cells (a power of two, 16 .. XAI_CAPMAX) and the stash as
// region XM_R_AIX. 0, or 1.
fn xai_plan(cap: u64) -> u64 {
    if cap < 16 || cap > XAI_CAPMAX || (cap & (cap - 1)) != 0 || xai_cap != 0 {
        return 1;
    }
    if xm_plan(XM_R_AIX, XAI_CE * (cap + XAI_PCAP) + XAI_SB, 2097152) != 0 {
        return 1;
    }
    xai_cap = cap;
    return 0;
}

@total fn xai_mix(x: u64) -> u64 {
    let z = wmul(x ^ (x >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

// After xm_open, before any fork: at most maxa accounts (at most cap / 2),
// hash keys from seed. 0, or 1.
fn xai_init(maxa: u64, seed: u64) -> u64 {
    let cap = xai_cap;
    if cap == 0 || xai_t != 0 || maxa == 0 || maxa > cap / 2 {
        return 1;
    }
    let n = XAI_CE * (cap + XAI_PCAP) + XAI_SB;
    let r = xm_at(XM_R_AIX, n);
    xai_t = r;
    xai_s = r + XAI_CE * (cap + XAI_PCAP);
    xai_maxa = maxa;
    xai_n = 0;
    xai_pc = XAI_PCAP;
    xai_k0 = xai_mix(wadd(seed, 0x9e3779b97f4a7c15));
    xai_k1 = xai_mix(wadd(seed, 0x3c6ef372fe94f82a));
    xai_k2 = xai_mix(wadd(seed, 0xdaa66d2c7ddf743f));
    return 0;
}

// Tests only, right after xai_init: a probe cap below XAI_PCAP, so runs
// overflow into the stash often. The cap must not change once an address
// is in.
@total fn xai_test_cap(c: u64) -> u64 {
    if c >= 1 && c <= XAI_PCAP && xai_n == 0 {
        xai_pc = c;
    }
    return 0;
}

// The run of home h: the XAI_PCAP cells from cell h & (cap - 1), as one
// XAI_RB-byte span (the tail cells after the cap keep it inside the cells).
@insns(27) @trusted("xai_t is 0 or xm_at(XM_R_AIX, XAI_CE * (xai_cap + XAI_PCAP) + XAI_SB) (set once in xai_init, xai_cap a power of two set once in xai_plan); h & (xai_cap - 1) < xai_cap, so its XAI_PCAP cells (XAI_RB bytes) end at most at cell xai_cap + XAI_PCAP - 1, inside the cells; halts on 0") @span(return, XAI_RB) fn xai_run(h: u64) -> u64 {
    if xai_t == 0 || xai_cap == 0 {
        exit(XAI_HALT);
    }
    return xai_t + XAI_CE * (h & (xai_cap - 1));
}

// The stash's 32 bytes at byte offset off: the header (count @0) at 0,
// entry j at 64 + XAI_CE * j (off checked at most XAI_SB - XAI_CE).
@trusted("xai_s is 0 or the region's last XAI_SB bytes (xai_t + XAI_CE * (xai_cap + XAI_PCAP), set once in xai_init, never unmapped); off is checked at most XAI_SB - XAI_CE, so the XAI_CE bytes at xai_s + off lie inside them; halts on 0 or off out of range") @span(return, XAI_CE) fn xai_sat(off: u64) -> u64 {
    if xai_s == 0 || off > XAI_SB - XAI_CE { exit(XAI_HALT); }
    return xai_s + off;
}

// The home cell of the address at a: a keyed hash of its three words
// (bytes 0..8, 8..16, 12..20), each xor its key times an odd constant, the
// products xored and their high bits folded down (42 instructions; three
// full mix rounds were 68). tests/xe_aix's ground addresses spread as with
// the mix rounds (a cap of 4 stashes 424-493 of 28,000 over five seeds,
// against 441-490).
@keyed(xai_k0) @insns(39) @total @span(a, 20) fn xai_home(a: u64) -> u64 {
    let h = wmul(load64(a) ^ xai_k0, 0x9E3779B97F4A7C15) ^ wmul(load64(a + 8) ^ xai_k1, 0xC2B2AE3D27D4EB4F) ^ wmul(load64(a + 12) ^ xai_k2, 0x165667B19E3779F9);
    return h ^ (h >> 29) ^ (h >> 47);
}

@insns(25) @total @span(a, 20, c, XAI_CE) fn xai_eq(a: u64, c: u64) -> u64 {
    if load64(c) != load64(a) || load64(c + 8) != load64(a + 8) || load64(c + 12) != load64(a + 12) {
        return 0;
    }
    return 1;
}

// Prefetch the home line of the address at a.
@insns(64) @total @span(a, 20) fn xai_pf(a: u64) -> u64 {
    if xai_t != 0 {
        prefetch(xai_run(xai_home(a)));
    }
    return 0;
}

// In run r: the byte offset of the cell holding the address at a, or of the
// empty cell ending its probe, or XAI_RUN when the first xai_pc (at most
// XAI_PCAP) cells are occupied by other addresses. At load <= 0.5 a lookup
// reads 1.44 cells on average.
@insns(1279) @total @span(a, 20, r, XAI_RB) fn xai_slot_r(a: u64, r: u64) -> u64 {
    let w0 = load64(a);
    let w1 = load64(a + 8);
    let w2 = load64(a + 12);
    let n = 0;
    while n < XAI_PCAP && n < xai_pc fuel XAI_PCAP {
        let o = XAI_CE * n;
        if load64(r + o + 24) == 0 {
            return o;
        }
        if load64(r + o) == w0 && load64(r + o + 8) == w1 && load64(r + o + 12) == w2 {
            return o;
        }
        n = n + 1;
    }
    return XAI_RUN;
}

// From home h: the index of the address at a, XAI_NONE, or XAI_SLOW.
// Budget: the static bound (32 cells at 38 instructions); target ~120 (cost model: a probe at 80-100).
@insns(1324) @total @span(a, 20) fn xai_find_h(a: u64, h: u64) -> u64 {
    return xai_find_r(a, xai_run(h));
}

// In run r: the index of the address at a, XAI_NONE, or XAI_SLOW.
@insns(1294) @total @span(a, 20, r, XAI_RB) fn xai_find_r(a: u64, r: u64) -> u64 {
    let o = xai_slot_r(a, r);
    if o > XAI_RB - XAI_CE {
        xai_nslow = wadd(xai_nslow, 1);
        return XAI_SLOW;
    }
    let v = load64(r + o + 24);
    if v == 0 {
        return XAI_NONE;
    }
    return (v - 1) & 4294967295;
}

// The index of the address at a, XAI_NONE, or XAI_SLOW (xai_find_slow).
@insns(1356) @total @span(a, 20) fn xai_find(a: u64) -> u64 {
    return xai_find_h(a, xai_home(a));
}

// The writer's next index, or XAI_NONE when maxa are assigned.
@total fn xai_next() -> u64 {
    let k = xai_n;
    if k >= xai_maxa || k >= 4294967294 {
        return XAI_NONE;
    }
    xai_n = k + 1;
    return k;
}

// From home h: the index of the address at a, assigned (the next free) when
// new; XAI_NONE when it is new and maxa accounts are assigned; XAI_SLOW when
// its probe run is full (xai_insert_slow). The writer only.
@insns(1366) @total @span(a, 20) fn xai_insert_h(a: u64, h: u64) -> u64 {
    return xai_insert_r(a, xai_run(h));
}

// In run r: as xai_insert_h. The writer only.
@insns(1336) @total @span(a, 20, r, XAI_RB) fn xai_insert_r(a: u64, r: u64) -> u64 {
    let o = xai_slot_r(a, r);
    if o > XAI_RB - XAI_CE {
        xai_nslow = wadd(xai_nslow, 1);
        return XAI_SLOW;
    }
    let c = r + o;
    let v = load64(c + 24);
    if v != 0 {
        return (v - 1) & 4294967295;
    }
    let k = xai_next();
    if k == XAI_NONE {
        return XAI_NONE;
    }
    store64(c, load64(a));
    store64(c + 8, load64(a + 8));
    store64(c + 12, load64(a + 12));
    store64(c + 24, k + 1);
    return k;
}

@insns(1398) @total @span(a, 20) fn xai_insert(a: u64) -> u64 {
    return xai_insert_h(a, xai_home(a));
}

// The runs of the n addresses at as into xai_hb: each home hashed and its
// run's address computed once a batch.
@insns(23 + 63 * n) @total @span(as, XAI_BA) @pre(n <= XAI_B) fn xai_homes(as: u64, n: u64) -> u64 {
    let j = 0;
    while j < n && j < XAI_B fuel XAI_B {
        xai_hb[j] = xai_run(xai_home(as + 20 * j));
        j = j + 1;
    }
    return 0;
}

// Batch entry j's run (j < XAI_B checked).
@insns(20) @trusted("xai_hb holds only 0 (never stored) or values xai_homes stored from xai_run, each the start of an XAI_RB-byte run inside the region's cells (xai_run's reason), the region never unmapped; j is checked below XAI_B and the value against 0; halts otherwise") @span(return, XAI_RB) fn xai_hrun(j: u64) -> u64 {
    if j >= XAI_B || xai_hb[j] == 0 { exit(XAI_HALT); }
    return xai_hb[j];
}

// Prefetch the home line of batch entry j (when j < n).
@insns(18) @total @pre(n <= XAI_B) fn xai_pfh(j: u64, n: u64) -> u64 {
    if j < n && j < XAI_B {
        prefetch(xai_hb[j]);
    }
    return 0;
}

// The n addresses at as (20 bytes each, n <= XAI_B): their indexes (or
// XAI_NONE, or XAI_SLOW) into out (8 bytes each). Every home is hashed
// once, then the lookups run with the home lines prefetched XAI_PF ahead.
// Budget: linear in n, 930 per address at worst (a 32-cell probe each);
// measured 160-170 per address on average (docs/EXEC_ENGINE.md), target ~150.
@insns(69 + 1524 * n) @total @span(as, XAI_BA, out, XAI_BO) @pre(n <= XAI_B) fn xai_find_many(as: u64, n: u64, out: u64) -> u64 {
    xai_homes(as, n);
    let j = 0;
    while j < XAI_PF && j < n fuel XAI_PF {
        xai_pfh(j, n);
        j = j + 1;
    }
    j = 0;
    while j < n && j < XAI_B fuel XAI_B {
        xai_pfh(j + XAI_PF, n);
        store64(out + 8 * j, xai_find_r(as + 20 * j, xai_hrun(j)));
        j = j + 1;
    }
    return 0;
}

// As xai_find_many, assigning new addresses their indexes in order (an
// XAI_SLOW entry gets its index from xai_insert_slow, which keeps the order
// only if called before the next insert). The writer only. How many were
// XAI_NONE (the index full).
@insns(62 + 1460 * n) @total @span(as, XAI_BA, out, XAI_BO) @pre(n <= XAI_B) fn xai_insert_many(as: u64, n: u64, out: u64) -> u64 {
    xai_homes(as, n);
    let j = 0;
    while j < XAI_PF && j < n fuel XAI_PF {
        xai_pfh(j, n);
        j = j + 1;
    }
    j = 0;
    let full = 0;
    while j < n && j < XAI_B fuel XAI_B {
        xai_pfh(j + XAI_PF, n);
        let k = xai_insert_r(as + 20 * j, xai_hrun(j));
        if k == XAI_NONE {
            full = wadd(full, 1);
        }
        store64(out + 8 * j, k);
        j = j + 1;
    }
    return full;
}

// ---- off the hot path: the overflow stash ----

// The index of the address at a in the stash, or XAI_NONE. Any process.
@total @span(a, 20) fn xai_find_slow(a: u64) -> u64 {
    let n = load64(xai_sat(0));
    let j = 0;
    while j < n && j < XAI_OVF fuel XAI_OVF {
        let e = xai_sat(64 + XAI_CE * j);
        if xai_eq(a, e) == 1 {
            return wsub(load64(e + 24), 1) & 4294967295;
        }
        j = j + 1;
    }
    return XAI_NONE;
}

// After xai_insert answered XAI_SLOW: the address's index from the stash,
// assigned and appended when new (published by the count, after the
// entry); XAI_NONE when maxa are assigned or the stash is full. The writer
// only.
@total @span(a, 20) fn xai_insert_slow(a: u64) -> u64 {
    let k0 = xai_find_slow(a);
    if k0 != XAI_NONE {
        return k0;
    }
    let h = xai_sat(0);
    let n = load64(h);
    if n >= XAI_OVF {
        return XAI_NONE;
    }
    let k = xai_next();
    if k == XAI_NONE {
        return XAI_NONE;
    }
    let e = xai_sat(64 + XAI_CE * n);
    store64(e, load64(a));
    store64(e + 8, load64(a + 8));
    store64(e + 12, load64(a + 12));
    store64(e + 24, k + 1);
    store64(h, n + 1);
    xai_nover = wadd(xai_nover, 1);
    return k;
}

// Both paths: the index of the address at a, or XAI_NONE.
@total @span(a, 20) fn xai_get(a: u64) -> u64 {
    let k = xai_find(a);
    if k == XAI_SLOW {
        return xai_find_slow(a);
    }
    return k;
}

// Both paths: the index of the address at a, assigned when new, or
// XAI_NONE when full. The writer only.
@total @span(a, 20) fn xai_put(a: u64) -> u64 {
    let k = xai_insert(a);
    if k == XAI_SLOW {
        return xai_insert_slow(a);
    }
    return k;
}

@total fn xai_count() -> u64 {
    return xai_n;
}

// Lookups this process answered XAI_SLOW, and addresses in the stash.
@total fn xai_slow_count() -> u64 {
    return xai_nslow;
}

@total fn xai_over_count() -> u64 {
    return load64(xai_sat(0));
}
unitless xai_sat.off "a byte offset into the stash, left u64: callers pass constants and tl0c's inliner folds a constant argument only into a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
