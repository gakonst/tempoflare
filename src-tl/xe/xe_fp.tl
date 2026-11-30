// xe_fp.tl: general-tier footprints on the leader (prefix xfp_;
// docs/engine/xe_state_iface.md "Footprints"). Admission (xe_adm.tl
// xe_adm_fps) keeps a general-tier record's footprint, gen0's depth-0
// storage keys of the spec-defined op its one call runs, in a slot of
// region XM_R_FP (xe_rec.tl's layout) and the slot id at the record's
// XR_FP_SLOT. Before a block's general transactions run, the leader (the
// owner of xe's key table, xe_st.tl) interns each record's entries
// (xfp_intern: xk_intern_fp), so every key the op touches has a kid, and
// L's fill can read it from the cold tier, before the op runs. The kids
// stay in this block's array (xfp_kid: kid | the entry's flag byte << 32,
// as xk_intern_fp gives them) for the scheduler: record j's (in the order
// interned) are xfp_rec_first(j) .. + xfp_rec_count(j). Execution is
// unchanged: nothing reads them yet. The kids' hashed owners are written
// by the pipeline's one xk_hseal after the block's records (xe_pipe.tl
// xpp_fp), not here.
//
// The kids' lifecycle (xe_st.tl's epoch rule): once the block is sealed,
// every kid it interned is freed with its number (xfp_keep), and once
// blocks up to n are finalized the watermark moves to n and the kids freed
// in blocks <= n go back to the free stack (xfp_fin: xs_set_committed, then
// xk_reclaim). A key interned again before that (the next block, a dead
// block's key in a live one) revives its kid, which the free queue then
// skips. A block interned but never sealed (its execution or seal failed)
// has its kids freed by the next xfp_begin, with the last number used.
//
//   xfp_begin()             a block's arrays and counters reset
//   xfp_on() -> 0 / 1       1 when this process owns xe's key table
//                           (xs_isown) and region XM_R_FP is mapped
//   xfp_intern(o, rec)      a general record's footprint interned: its kids
//   xfp_skip(n)             n general records not interned (xfp_on 0)
//   xfp_keep(o, num)        the sealed block (number num): its kids freed
//   xfp_fin(o, num)         blocks up to num finalized: the watermark, then
//                           the kids freed in blocks <= num reclaimed
//   xfp_summary(), xfp_result()
//                           the XP line's (the block's) and the RESULT
//                           line's (the run's) " xfp_n= xfp_keys= xfp_none=
//                           xfp_skip= xfp_full= xfp_freed= xfp_recl=":
//                           general records with a footprint interned, the
//                           keys interned, general records without a
//                           footprint, general records not interned (no key
//                           table here), keys the key table had no room
//                           for, kids freed at the seal, kids reclaimed at
//                           finalization (the block line's: at the poll
//                           before it)
//
// The node's pipeline (xe_pipe.tl xpp_fp) asks this before each block's
// general segment, xe_fin_keep frees the kids and xe_fin_poll reclaims
// them. In a STATE_FILES=xe validator running xe's intake (TL_XE_SRC=1),
// the consensus process (admission and the leader) opens the key table in
// xe_in.tl xin_init, before the front workers fork, and owns it; its
// records are admission's. Without it (TL_XE_SRC=0: xe_src.tl's v0 feed;
// the offline builder) no process owns a key table, and every general
// record counts as xfp_skip. (TL_XE=3 keeps its record marks in a side
// table beside the slab, never in the record: bytes 252-255 are
// XR_FP_SLOT's.)

@deterministic;

const XFP_KN = 262144;               // kids a block keeps: XFP_RN x XFP_EMAX
const XFP_RN = 32768;                // general records a block (PR_MAXTX)
const XFP_SITE = 1401;               // xs_own's site
// The leader's key table (xe_st.tl xs_plan / xs_open, xe_in.tl xin_init).
// XFP_KCAP keys. A block's general segment at ~9% of 20k transactions x
// ~5 keys is ~9k keys, and a few blocks wait for finalization before their
// kids come back, so the table holds many blocks. Shared: the table 128 B
// a key (16 MiB) and its index 64 B a key (8 MiB: 8 cells a key, load at
// most 1/8); private to the owner: the freed queue 16 B and the free
// stack 8 B a key (3 MiB).
// XFP_WCAP: the write-set ring's entries, which footprints don't use yet:
// the smallest useful ring (640 KiB + 512 KiB of old values, each region
// on its own 2 MiB pages, as is the 4 KiB control page). xm_open prefaults
// all of it.
const XFP_KCAP = 131072;
const XFP_WCAP = 16384;

var xfp_buf: [u8; 6144];             // a slot's entries, as xk_intern_fp takes them
var xfp_kb: [u8; 384];               // its kids
var xfp_kid: [u64; 262144];          // the block's kids, in the order interned
var xfp_ro: [u64; 32769];            // record j's first kid in xfp_kid; xfp_ro[xfp_nr] = xfp_nk
@range(32768) var xfp_nr: u64;       // records kept this block
@range(262144) var xfp_nk: u64;      // kids kept this block
var xfp_l_n: u64;                    // this block's counters
var xfp_l_keys: u64;
var xfp_l_none: u64;
var xfp_l_skip: u64;
var xfp_l_full: u64;
var xfp_l_freed: u64;
var xfp_l_recl: u64;
var xfp_t_n: u64;                    // the run's
var xfp_t_keys: u64;
var xfp_t_none: u64;
var xfp_t_skip: u64;
var xfp_t_full: u64;
var xfp_t_freed: u64;
var xfp_t_recl: u64;
var xfp_w: [u8; 64] = "xfp_n xfp_keys xfp_none xfp_skip xfp_full xfp_freed xfp_recl ";
var xfp_pend: u64;                   // 1: kids interned since the last xfp_keep
var xfp_flast: u64;                  // the block number the last xfp_keep freed with
var xfp_touched: u64;                // 1 once xfp_touch wrote the arrays' pages

// 1 when this process owns xe's key table and region XM_R_FP is mapped.
@total fn xfp_on() -> u64 {
    if xs_isown() == 0 || xm_isopen() == 0 || xm_len(XM_R_FP) < XFP_REGB {
        return 0;
    }
    return 1;
}

// Writes every 4 KiB page of the block's arrays once (each word with its
// own value), the first time the key table is here, so their faults happen
// then, not in a later block.
@total fn xfp_touch() -> u64 {
    if xfp_touched == 1 || xfp_on() == 0 {
        return 0;
    }
    xfp_touched = 1;
    let i = 0;
    while i < XFP_KN fuel 512 {
        xfp_kid[i] = xfp_kid[i];
        i = i + 512;
    }
    i = 0;
    while i < XFP_RN fuel 64 {
        xfp_ro[i] = xfp_ro[i];
        i = i + 512;
    }
    return 0;
}

// A block: its kids and counters from zero. Kids interned for a block
// never sealed (no xfp_keep since) are freed first, with the last number
// used (nothing holds them).
@total fn xfp_begin() -> u64 {
    xfp_touch();
    xfp_l_freed = 0;
    if xfp_pend == 1 && xfp_on() == 1 {
        let o = xs_own(XFP_SITE);
        xfp_keep(o, xfp_flast);
    }
    xfp_pend = 0;
    xfp_nr = 0;
    xfp_nk = 0;
    xfp_ro[0] = 0;
    xfp_l_n = 0;
    xfp_l_keys = 0;
    xfp_l_none = 0;
    xfp_l_skip = 0;
    xfp_l_full = 0;
    return 0;
}

// n general records of the block not interned (no key table here).
@total fn xfp_skip(n: u64) -> u64 {
    xfp_l_skip = wadd(xfp_l_skip, n);
    xfp_t_skip = wadd(xfp_t_skip, n);
    return 0;
}

// A general record without a footprint: 0.
@total fn xfp_none1() -> u64 {
    xfp_l_none = wadd(xfp_l_none, 1);
    xfp_t_none = wadd(xfp_t_none, 1);
    return 0;
}

// Record rec's footprint into xe's key table (o: its owner), before its
// transaction runs: its kids, kept as the block's next record's; 0 for a
// hot record, and 0 counted as none for a record without a slot (or no
// region).
// budget: XFP_EMAX (8) interns at today's static bound (xk_intern
// hashes nothing: the pipeline's xk_hseal batches every key's hashes)
@insns(14626)
@span(rec, XR_SZ) fn xfp_intern(o: XsOwn, rec: u64) -> u64 {
    if (xr_flags(rec) & XR_F_HOT) != 0 {
        return 0;                    // the hot shape: the word is its seen kid
    }
    let s = xr_fp_slot(rec);
    if s >= XFP_NS || xm_isopen() == 0 || xm_len(XM_R_FP) < XFP_REGB {
        return xfp_none1();
    }
    let reg = xm_at(XM_R_FP, XFP_REGB);
    let n = load64(reg + 8 * s);
    if n == 0 || n > XFP_EMAX {
        return xfp_none1();
    }
    let e = reg + XFP_CW + XFP_SLB * s;
    let b = bufaddr(xfp_buf);
    let w = 0;
    while w < 16 * n && w < 128 fuel 128 {
        store64(b + 8 * w, load64(e + 8 * w));
        w = w + 1;
    }
    let kb = bufaddr(xfp_kb);
    xfp_pend = 1;
    let got = xk_intern_fp(o, b, n, kb);
    if got > n {
        got = n;
    }
    // the block's array (a record past XFP_RN, or kids past XFP_KN, is
    // interned but not kept)
    let r = xfp_nr;
    let k = xfp_nk;
    if r < XFP_RN && k <= XFP_KN - XFP_EMAX {
        let i = 0;
        while i < got && i < XFP_EMAX fuel 8 {
            xfp_kid[k + i] = load64(kb + 8 * i);
            i = i + 1;
        }
        xfp_nk = k + got;
        xfp_nr = r + 1;
        xfp_ro[r + 1] = k + got;
    }
    xfp_l_n = wadd(xfp_l_n, 1);
    xfp_t_n = wadd(xfp_t_n, 1);
    xfp_l_keys = wadd(xfp_l_keys, got);
    xfp_t_keys = wadd(xfp_t_keys, got);
    if got < n {
        xfp_l_full = wadd(xfp_l_full, n - got);
        xfp_t_full = wadd(xfp_t_full, n - got);
    }
    return got;
}

// The sealed block's kids freed with its number num (xk_free; at least the
// last number used, as xk_free takes frees in block order, and at least
// 1): once the watermark reaches it they are reclaimed unless interned
// again. A kid the block interned twice is freed once (xk_free refuses
// the second). Kids past the block's array (XFP_KN) were not kept, so stay
// live until a later block keeps them. The kids freed.
@total fn xfp_keep(o: XsOwn, num: u64) -> u64 {
    let f = num;
    if f < xfp_flast {
        f = xfp_flast;
    }
    if f == 0 {
        f = 1;
    }
    let got = 0;
    let i = 0;
    let n = xfp_nk;
    while i < n && i < XFP_KN fuel 262144 {
        let kid = xfp_kid[i] & 4294967295;
        if kid != 0 && xk_free(o, kid, f) == 0 {
            got = wadd(got, 1);
        }
        i = i + 1;
    }
    xfp_flast = f;
    xfp_pend = 0;
    xfp_l_freed = wadd(xfp_l_freed, got);
    xfp_t_freed = wadd(xfp_t_freed, got);
    return got;
}

// Blocks up to num finalized: the committed watermark moves to num (never
// back), then every kid freed in a block at or below it and not revived
// since goes back to the free stack (xk_reclaim). The kids reclaimed (the
// block line's count is this poll's).
@total fn xfp_fin(o: XsOwn, num: u64) -> u64 {
    xfp_l_recl = 0;
    let w = xs_committed();
    if num > w {
        w = num;
        xs_set_committed(o, w);
    }
    if w == 0 {
        return 0;
    }
    let got = xk_reclaim(o, w);
    xfp_l_recl = got;
    xfp_t_recl = wadd(xfp_t_recl, got);
    return got;
}

// The block's records kept, record j's first kid and kid count, and kid i
// (kid | the entry's flag byte << 32).
@total fn xfp_rec_n() -> u64 {
    return xfp_nr;
}

@total fn xfp_rec_first(j: u64) -> u64 {
    if j >= xfp_nr {
        return xfp_nk;
    }
    return xfp_ro[j];
}

@total fn xfp_rec_count(j: u64) -> u64 {
    if j >= xfp_nr {
        return 0;
    }
    return wsub(xfp_ro[j + 1], xfp_ro[j]);
}

@total fn xfp_kid_at(i: u64) -> u64 {
    if i >= xfp_nk {
        return 0;
    }
    return xfp_kid[i];
}

// Word k of xfp_w, then "=" v.
fn xfp_kv(k: u64, v: u64) -> u64 {
    put(' ');
    let i = 0;
    let wd = 0;
    while i < 64 && wd <= k fuel 64 {
        let c = xfp_w[i];
        if c == ' ' {
            wd = wd + 1;
        } else if wd == k {
            put(c);
        }
        i = i + 1;
    }
    put('=');
    put_num(v);
    return 0;
}

// The XP line's: the last block's counters.
fn xfp_summary() -> u64 {
    xfp_kv(0, xfp_l_n);
    xfp_kv(1, xfp_l_keys);
    xfp_kv(2, xfp_l_none);
    xfp_kv(3, xfp_l_skip);
    xfp_kv(4, xfp_l_full);
    xfp_kv(5, xfp_l_freed);
    xfp_kv(6, xfp_l_recl);
    return 0;
}

// The RESULT line's: the run's.
fn xfp_result() -> u64 {
    xfp_kv(0, xfp_t_n);
    xfp_kv(1, xfp_t_keys);
    xfp_kv(2, xfp_t_none);
    xfp_kv(3, xfp_t_skip);
    xfp_kv(4, xfp_t_full);
    xfp_kv(5, xfp_t_freed);
    xfp_kv(6, xfp_t_recl);
    return 0;
}
