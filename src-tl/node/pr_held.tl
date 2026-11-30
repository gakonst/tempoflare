// The transactions of the unfinalized blocks a build stands on, skipped by
// the selection without a state read (W4, from the AWS always-gossip runs
// 46123986949 / 46123955563).
//
// Why: a leader builds on its parent as soon as the parent is notarized,
// before it is finalized (P n+1 comes before F n in every validator's log,
// and in a lone validator's), and a block's transactions leave the pool
// only at its finalization (mempool.tl mp_seen: a block only verified may
// still be nullified). With every transaction gossiped to every validator
// (TL_GOSSIP_DEEP=0) each pool holds all of the parent's, which arrived
// first, so each selection walked them all and propose.tl pr_seen read
// each one's replay hash in the parent state (an overlay sload on disk3)
// only to skip it: 10-13k a build, select 28 -> 47-50 ms a block,
// build_expired 250-395k a phase.
//
// How: when a block is kept as a candidate its transactions' pool slots are
// marked with it, in the loops that already find them: a peer's block in
// voter.tl vt_mempool_hints (its verification looks every hash up with
// mp_find for the sender hints), our own in pr_hx.tl pr_hx_seal (slot
// pr_sel[k] holds transaction k). A mark is the block's number and digest
// key and the entry's hash key, so a slot reused by another transaction
// carries no mark. The selection (propose.tl pr_seen, one line) asks
// mh_held first: once per selection mh_anc walks from the parent
// (imp_p_hash, what pr_at_parent applied) to the finalized tip through
// vt_par and keeps each unfinalized ancestor's digest key by height; an
// entry marked with one of them is in the parent's chain, so its replay
// hash is seen there (pr_try already dropped it when expired) and pr_seen
// answers 1 without reading state. Nothing else changes: it is still
// skipped and kept (the parent may be nullified), and leaves the pool at
// the finalization as before. A mark of a block not on the chain (a
// sibling, a nullified proposal) never matches, so the state read decides
// as before.
//
// Serial cost: one store per transaction already looked up, and one walk
// of the unfinalized chain per selection. TL_PURGE=0 turns it off (the
// tests' canary: every such entry read again). Names mh_.

@deterministic;

const MH_D = 64;                   // unfinalized ancestors tracked (deeper ones read state)
var mh_k: [u8; 16] = "TL_PURGE=";
var mh_on: u64;                    // 0 not read yet, 1 off, 2 on
var mh_num: [u64; MP_N];           // per pool slot: the last kept block holding it (0 none),
var mh_dk: [u64; MP_N];            // that block's digest key (first 8 bytes)
var mh_hk: [u64; MP_N];            // and the slot's hash key (mp_h64) when marked
var mh_cnum: u64;                  // the block mh_mark marks with (0 none)
var mh_cdk: u64;
var mh_bid: u64;                   // pr_bid + 1 of the selection mh_adk was walked for
var mh_base: u64;                  // the finalized tip's number then
var mh_n: u64;                     // ancestors in mh_adk (0 none, or the walk failed)
var mh_adk: [u64; MH_D];           // the digest key of the ancestor at height mh_base + 1 + i
var mh_wd: [u8; 32];               // the walk's digest
var vt_n_mh_blk: u64;              // blocks whose transactions were marked
var vt_n_mh_mark: u64;             // pool entries marked
var vt_n_mh_skip: u64;             // selection: entries skipped as an ancestor's, no state read

fn mh_enabled() -> u64 {
    if mh_on == 0 {
        mh_on = 1;
        if mp_env_flag(bufaddr(mh_k), 9) != 0 {
            mh_on = 2;
        }
    }
    if mh_on == 2 {
        return 1;
    }
    return 0;
}

// The next mh_mark calls mark entries with the block of digest d32 and
// number num.
@span(d32, 32) fn mh_begin(d32: u64, num: u64) -> u64 {
    mh_cnum = 0;
    if mh_enabled() == 0 {
        return 0;
    }
    mh_cnum = num;
    mh_cdk = mp_key(d32);
    vt_n_mh_blk = wadd(vt_n_mh_blk, 1);
    return 0;
}

// Pool slot s (MP_NONE: not pooled) holds a transaction of mh_begin's block.
fn mh_mark(s: u64) -> u64 {
    if mh_cnum == 0 || s >= MP_N {
        return 0;
    }
    if mp_st[s] == MpState.Free {
        return 0;
    }
    mh_num[s] = mh_cnum;
    mh_dk[s] = mh_cdk;
    mh_hk[s] = mp_h64[s];
    vt_n_mh_mark = wadd(vt_n_mh_mark, 1);
    return 0;
}

// Our own block, sealed from pr_sel (pr_hx.tl pr_hx_seal, its digest at
// d32, the block decoded in slot 0): its entries marked. Not a deferred
// seal's provisional digest (no chain ever holds it).
@span(d32, 32) fn mh_seal(d32: u64) -> u64 {
    if imp_b_defer == 1 || mp_on == 0 {
        return 0;
    }
    mh_begin(d32, imp_u(fld(0, 0), I_NUMBER));
    let n = pr_nsel;
    let k = 0;
    while k < n && k < PR_MAXTX fuel PR_MAXTX {
        mh_mark(pr_sel[k]);
        k = k + 1;
    }
    return 0;
}

// The unfinalized chain under this selection's parent: mh_adk by height,
// mh_n its length, 0 unless the walk from imp_p_hash reaches the tip
// through consecutive heights.
fn mh_anc() -> u64 {
    mh_bid = wadd(pr_bid, 1);
    mh_n = 0;
    if vt_have_tip == 0 || imp_p_hash == 0 {
        return 0;
    }
    let base = vt_tip_num;
    mh_base = base;
    mem_copy(bufaddr(mh_wd), imp_p_hash, 32);
    let top = 0;
    let i = 0;
    while i < MH_D fuel MH_D {
        if mem_eq(bufaddr(mh_wd), bufaddr(vt_tip), 32) == 1 {
            if i > 0 && top >= i && top - i == base {
                mh_n = i;
            }
            return 0;
        }
        let s = vt_find(bufaddr(mh_wd));
        if s >= VT_N {
            return 0;
        }
        let h = vt_num[s];
        if i == 0 {
            top = h;
        }
        if h <= base || i > top || h != top - i {
            return 0;
        }
        let d = h - base;
        if d == 0 || d > MH_D {
            return 0;
        }
        mh_adk[d - 1] = mp_key(bufaddr(mh_wd));
        mem_copy(bufaddr(mh_wd), bufaddr(vt_par) + s * 32, 32);
        i = i + 1;
    }
    return 0;
}

// propose.tl pr_seen: 1 when entry s is a transaction of an unfinalized
// ancestor of the parent (so its replay hash is seen there), without
// reading state; 0 to read it.
fn mh_held(s: u64) -> u64 {
    if mh_on != 2 || s >= MP_N {
        return 0;
    }
    let n = mh_num[s];
    if n == 0 {
        return 0;
    }
    if mh_bid != wadd(pr_bid, 1) {
        mh_anc();
    }
    let base = mh_base;
    if n <= base {
        return 0;
    }
    let d = n - base;
    if d == 0 || d > mh_n || d > MH_D {
        return 0;
    }
    if mh_adk[d - 1] != mh_dk[s] || mh_hk[s] != mp_h64[s] {
        return 0;
    }
    vt_n_mh_skip = wadd(vt_n_mh_skip, 1);
    return 1;
}
