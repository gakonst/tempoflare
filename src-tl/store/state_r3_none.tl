// state_r3_none.tl: the r3 seam of store/state.tl and node/state_full.tl
// (store/state_r3.tl, prefix sr3_) in builds without the r3 engine (every
// build but node/sources.sh's STATE_FILES=full with FULL_R3=1): st_r3 stays
// 0, so state_root roots through the mpt_mem tries, sr3_root is never
// reached, and this process always roots.

@deterministic;

fn sr3_root() -> ! {
    exit(88);
    return 0;
}

fn sr3_rebase() -> u64 {
    return 0;
}

// The deferred root's halves (state_r3.tl's API): the root at once, kept
// for the latest ticket.
var sr3_prt: [u8; 32];
var sr3_seq: u64;

fn sr3_post() -> u64 {
    if state_root(bufaddr(sr3_prt)) != IfRes.Ok {
        return 0;
    }
    sr3_seq = wadd(sr3_seq, 1);
    return sr3_seq;
}

@span(out32, 32) fn sr3_take(t: u64, out32: u64) -> u64 {
    if t == 0 || t != sr3_seq {
        exit(74);
    }
    st_cp32(out32, bufaddr(sr3_prt));
    return 0;
}

// Nothing is ever posted.
@total fn sr3_wait() -> u64 {
    return 0;
}

@total fn sr3_here() -> u64 {
    return 1;
}

// TL_FULL_R3 is not read here: off.
@total fn sr3_cfg() -> u64 {
    return 0;
}

// The tries are the root's already.
@total fn sr3_mm_cur() -> u64 {
    return 0;
}

// st_img_ready (node/snap.tl's image check).
@total fn sr3_img_ready() -> u64 {
    return st_img_ready();
}

// Counters for the node's lines (state_r3.tl's): none without the engine.
@total fn sr3_stat(k: u64) -> u64 {
    return 0;
}

// No engine: nothing streams mid-block.
@total fn sr3_early() -> u64 {
    return 0;
}
