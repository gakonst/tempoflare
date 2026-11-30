// mc_d3w: disk3's verifier workers (src-tl/node/state_disk3_par.tl:
// d3w_hand, d3w_commit, d3w_cut, d3w_live, d3w_hand_of, d3w_begin,
// d3w_base, d3w_apply, d3w_held, d3w_end), the real functions at their own
// lines (tests/conc/d3w.files), under the model checker (src-tl/tests/
// mc.tl). Two participants:
//
//   p0  L, the validator: a kept slot A whose entry is in the stager's ring
//       (2 words at 0), an open block with writes (its export: 2 words);
//       hand 1 (d3w_hand), passed to the worker; then the scenario S:
//         0  nothing more
//         1  a commit off the hand's path (d3w_commit, then the commit's
//            write of a committed value the worker reads)
//         2  a commit on its path (the value the base shadows unchanged)
//         3  a cut of A's entry (d3x_cut: D3X_CUTLO and d3w_cut), then a
//            new entry over its bytes (D3X_HMAX published first)
//         4  two entries more: the ring wraps over A's bytes
//         5  hands 2 and 3 (no ring entry): the export ring wraps over
//            hand 1's export
//         6  hands 2 to 5 with no export: hand 5 rewrites hand 1's
//            descriptor
//   p1  a persistent worker: the hand's id from its mailbox, d3w_hand_of,
//       d3w_begin (the base: the descriptor copied, the segment and the
//       export read, d3w_held), a read of the committed value, d3w_end.
//
// Checks: 1 a base d3w_begin took (d3w_held passed) holds bytes that are
// not the hand's; 2 d3w_end answered 1 though the committed value the
// block read is not the one at the hand; 3 the hand was refused.
//
// The ring and export bytes are synchronization words, not data: a worker
// may read them while L rewrites them, and the checks after its last read
// (d3w_held, d3w_live) must then refuse what it read (a seqlock's reads).

const D3X_AB = 32;                  // the stager's ring (state_disk3_stx.tl's, shrunk)
@trusted("mc harness: the stager's ring's size (state_disk3_stx.tl d3x_ringb), D3X_AB here") fn d3x_ringb() -> u64 { return D3X_AB; }
const D3X_HMAX = 144;
const D3X_CUTLO = 152;
const MW_MB = 0;                    // the worker's mailbox (a hand id)
const MW_CV = 64;                   // a committed value the block reads
const MW_LOG = 512;                 // per hand: ring sum, export sum, committed value

var d3x_c: u64;
var d3c_nops: [u64; 1];
var d3_store: u64;
var d3_kept: [u64; 64];
var d3_nk: u64;
var d3r_inblk: u64;
var d3r_on: u64;
var d3r_vev: u64;
var sd2r_slot_id: u64;
const D3_NONE = 18446744073709551615;
const D3_OV = 1040;
const V3T_NONE = 18446744073709551615;

var mw_ar: u64;                     // the stager's ring
var mw_h: u64;                      // mailbox, committed value, log
var mw_s: u64;
var mw_own: u64;                    // 1 in L
var mw_xon: u64;                    // 1: the open block has writes (an export)
var mw_pos: u64;                    // the ring's write end (L's head)
var mw_xtag: u64;
var mw_rsum: u64;                   // the worker's reads
var mw_xsum: u64;
var mw_dig: [u8; 32];
var mw_mut: u64;                    // tests/conc/d3w_m_mut.files: the planted bug on (1..7)

// ---- what the real functions call ----

@trusted("mc harness: stub") fn d3_init() -> u64 { return 0; }
@trusted("mc harness: stub") fn v3t_isown() -> u64 { return mw_own; }
@trusted("mc harness: stub: the tip, slot 1") fn d3_slot_of(d32: u64) -> u64 { return 1; }
@trusted("mc harness: stub") fn v3t_tip_slot() -> u64 { return 1; }
@trusted("mc harness: stub: slot 1 sits on the committed head") fn v3t_par(x: u64) -> u64 { return V3T_NONE; }
@trusted("mc harness: stub: the open block, slot 9") fn v3t_open_slot() -> u64 { return 9; }
@trusted("mc harness: stub") fn v3t_ov_count(x: u64) -> u64 { return mw_xon; }
@trusted("mc harness: stub") fn r3s_now() -> u64 { return 0; }
@trusted("mc harness: stub") fn d3_digp(x: u64) -> u64 { return bufaddr(mw_dig); }
@trusted("mc harness: stub") fn v3t_cp32(d: u64, dn: u64, di: u64, s: u64, sn: u64, si: u64) -> u64 { return 0; }
@trusted("mc harness: stub: digests are the slots'") fn v3t_eq32(a: u64, an: u64, ai: u64, b: u64, bn: u64, bi: u64) -> u64 { return 1; }
@trusted("mc harness: stub") fn v2wd_kill(pid: u64) -> u64 { mc_fail(9, pid, 0); return 0; }
@trusted("mc harness: stub: the view's pin (committed values are the model's word)") fn d3r_pin() -> u64 { return 0; }
@trusted("mc harness: stub") fn d3r_base_begin(n: u64) -> u64 { return 0; }
@trusted("mc harness: stub") fn d3r_base_end() -> u64 { return 0; }
@trusted("mc harness: stub") fn d3c_unpin_slot(s: u64) -> u64 { return 0; }

@trusted("mc harness: store/pages.tl's pf_zero, word stores through the hooks") fn pf_zero(p: u64, n: u64) -> u64 {
    let i = 0;
    while i + 8 <= n && i < 65536 fuel 8192 {
        mc_hst(p + i, 0);
        i = i + 8;
    }
    return 0;
}

// Kept slot 1's entry: the stager's ring at 0, 16 bytes, 2 ops
// (node/state_disk3_stx.tl d3x_kentry's answer).
@trusted("mc harness: model of node/state_disk3_stx.tl d3x_kentry") fn d3x_kentry(x: u64, out: u64) -> u64 {
    if x != 1 {
        return 1;
    }
    store64(out, 0);
    store64(out + 8, 16);
    store64(out + 16, 2);
    return 0;
}

// The open block's writes exported (node/state_disk3_kid.tl
// d3c_export_list): 2 words at the export ring's next byte, d3w_v[4] bytes
// and d3w_v[5] ops, as d3w_xput leaves them.
@trusted("mc harness: model of node/state_disk3_kid.tl d3c_export_list") fn d3c_export_list(from: u64, to: u64, sink: u64) -> u64 {
    if from >= to {
        return 0;
    }
    mw_xtag = mw_xtag + 1;
    let i = 0;
    while i < 2 fuel 2 {
        mc_hst(d3w_xr + (wadd(d3w_v[3], 8 * i) % D3W_XB), wadd(wmul(mw_xtag, 100), i));
        i = i + 1;
    }
    d3w_v[4] = 16;
    d3w_v[5] = 2;
    return 0;
}

// The base's reads (node/state_disk3_kid.tl d3c_ring_apply): src 0 the
// stager's ring, 1 the export ring; their sums kept for the check.
@trusted("mc harness: model of node/state_disk3_kid.tl d3c_ring_apply: the bytes read") fn d3c_ring_apply(src: u64, pos: u64, nb: u64, nops: u64, nowipe: u64) -> u64 {
    let i = 0;
    while i < nb && i < 64 fuel 8 {
        if src == 0 {
            mw_rsum = wadd(mw_rsum, mc_hld(mw_ar + (wadd(pos, i) % D3X_AB)));
        } else {
            mw_xsum = wadd(mw_xsum, mc_hld(d3w_xr + (wadd(pos, i) % D3W_XB)));
        }
        i = i + 8;
    }
    d3c_nops[0] = nops;
    return 0;
}

// ---- L ----

// An entry of 2 words tagged t at the ring's write end: the end published
// first (D3X_HMAX, as d3x_rsv does), then the words.
@trusted("mc harness: model of the stager ring's writes (d3x_app)") fn mw_entry(t: u64) -> u64 {
    mw_pos = mw_pos + 16;
    mc_hst(d3x_c + D3X_HMAX, mw_pos);
    mc_hst(mw_ar + ((mw_pos - 16) % D3X_AB), wmul(t, 10) + 1);
    mc_hst(mw_ar + ((mw_pos - 8) % D3X_AB), wmul(t, 10) + 2);
    return 0;
}

@trusted("mc harness: L's hand, logged") fn mw_hand() -> u64 {
    let h = d3w_hand(0);
    if h == 0 {
        mc_fail(3, 0, 0);
    }
    return h;
}

@trusted("mc harness: L") fn mw_l() -> u64 {
    let h = mw_hand();
    // what the hand holds (L's own view): its segment and export bytes
    let lb = mw_h + MW_LOG + 32 * h;
    store64(lb, 11 + 12);
    store64(lb + 8, wadd(wmul(mw_xtag, 200), 1));
    store64(lb + 16, 0);
    mc_hst(mw_h + MW_MB, h);
    mc_wake(0, mw_h + MW_MB, 1);
    if mw_s == 1 {
        d3w_commit(5);
        mc_hst(mw_h + MW_CV, 1);
    } else if mw_s == 2 {
        d3w_commit(1);
    } else if mw_s == 3 {
        // node/state_disk3_stx.tl d3x_cut(q) of A's entry
        if 0 < mc_hld(d3x_c + D3X_CUTLO) {
            mc_hst(d3x_c + D3X_CUTLO, 0);
        }
        d3w_cut(0);
        mw_pos = 0;
        mw_entry(3);
    } else if mw_s == 4 {
        mw_entry(2);
        mw_entry(3);
    } else if mw_s == 5 {
        mw_hand();
        mw_hand();
    } else if mw_s == 6 {
        mw_xon = 0;
        let i = 0;
        while i < 4 fuel 4 {
            mw_hand();
            i = i + 1;
        }
    }
    return 0;
}

// ---- the worker ----

@trusted("mc harness: a persistent worker") fn mw_w() -> u64 {
    mw_own = 0;
    d3w_v[7] = 1;
    d3r_on = 1;
    let id = 0;
    let it = 0;
    while it < 100000 fuel 100000 {
        id = mc_hld(mw_h + MW_MB);
        if id != 0 {
            break;
        }
        mc_wait(0, mw_h + MW_MB, 0, 0);
        it = it + 1;
    }
    let h = d3w_hand_of(id);
    if h == 0 {
        return 0;
    }
    mw_rsum = 0;
    mw_xsum = 0;
    let b = d3w_begin(h);
    if b == 0 {
        return 0;
    }
    let lb = mw_h + MW_LOG + 32 * id;
    if mw_rsum != load64(lb) || mw_xsum != load64(lb + 8) {
        mc_fail(1, mw_rsum, mw_xsum);
    }
    let v = mc_hld(mw_h + MW_CV);
    let ok = d3w_end(b);
    if ok == 1 && v != load64(lb + 16) {
        mc_fail(2, v, ok);
    }
    return 0;
}

// ---- the run ----

@trusted("mc harness: the run root's setup: L's state before the worker forks") fn mch_setup() -> u64 {
    d3w_c = xo_map(D3W_TB, XO_POP);
    d3w_xr = xo_map(4096, XO_POP);
    d3x_c = xo_map(4096, XO_POP);
    mw_ar = xo_map(4096, XO_POP);
    mw_h = xo_map(4096, XO_POP);
    mc_shared(d3w_c, D3W_TB);
    mc_shared(d3w_xr, D3W_XB);
    mc_shared(d3x_c + D3X_HMAX, 16);
    mc_shared(mw_ar, D3X_AB);
    mc_shared(mw_h, 128);
    mc_quiet(mw_h + MW_LOG, 2048);
    mw_own = 1;
    d3_store = 1;
    d3w_v[0] = 1;
    d3w_v[3] = 0;
    d3w_v[6] = 0;
    d3_nk = 1;
    d3_kept[0] = 1;
    mw_xon = 1;
    mw_xtag = 0;
    store64(d3x_c + D3X_CUTLO, 18446744073709551615);
    mw_pos = 0;
    mw_entry(1);
    return 0;
}

@trusted("mc harness") fn mch_np() -> u64 {
    return 2;
}

@trusted("mc harness") fn mch_proc(p: u64) -> u64 {
    if p == 0 {
        return mw_l();
    }
    return mw_w();
}

// mc_d3w S PB RUNS TOUT MUT
@trusted("mc harness: the arguments, the exploration") fn mw_main() -> u64 {
    mw_s = mv_argnum(1, 0);
    let pb = mv_argnum(2, 2);
    let runs = mv_argnum(3, 1000000);
    let tout = mv_argnum(4, 0);
    mw_mut = mv_argnum(5, 0);
    if mw_s > 6 {
        return 2;
    }
    if runs == 0 {
        runs = 1000000;
    }
    mc_set_shard(mv_argnum(18, 0), mv_argnum(19, 1));
    let r = mc_explore(pb, runs, tout, 1);
    if mv_argnum(20, 0) == 1 {
        mc_dump_cov(2);
    }
    return r;
}

fn main() -> u64 {
    return mw_main();
}
