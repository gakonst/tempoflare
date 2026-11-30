// state_disk3_canary_none.tl: the test-only seam of node/state_disk3_pfb.tl,
// state_disk3_r3.tl and state_disk3_stx.tl in node builds (node/sources.sh
// STATE_FILES=disk3). Each call is a no-op: node builds read no canary knob
// and link no canary code. The test builds (tests/node/state_disk/build.sh)
// link src-tl/tests/d3_canary.tl in its place, which reads TL_D3_R3_CANARY,
// TL_D3_R3_PCAN and TL_V3_PF=9 (and the small sizes TL_D3H_CAP0, TL_D3_EVK
// and TL_D3S_BKR) and puts the bugs tests/node/state_disk3
// must catch into those paths. Linked ahead of the callers, so each call
// inlines to nothing (docs/ARCHITECTURE.md, "Test-only code").

@deterministic;

// r3's start (d3s_start): the knobs, from the environment d3_env_read left
fn d3t_env(n: u64) -> u64 {
    return 0;
}

// the prefetch's side table opened in a new epoch (d3pf_open)
fn d3t_pf_side(on: u64) -> u64 {
    return 0;
}

// the n-th finalization from staging, its root at fr (d3s_fin)
fn d3t_fin(n: u64, fr: u64) -> u64 {
    return 0;
}

// 1: r3's restart streams no layer (d3s_regp)
fn d3t_nocatch() -> u64 {
    return 0;
}

// r3's records of a close copied to the arena at off, n of them (d3s_bk_copy)
fn d3t_bk(off: Off, n: Len) -> u64 {
    return 0;
}

// the state sizes the tests make small (node/state_disk3.tl sb_store_load):
// a node keeps D3H_CAP0, D3S_BKA and an eviction at every idle over budget
fn d3t_sizes() -> u64 {
    return 0;
}

// the stager's copy of them at at, got of them (node/state_disk3_stx.tl)
fn d3t_stx_bk(at: u64, got: u64) -> u64 {
    return 0;
}

// --- slice 2 of the move: the other disk3 canaries (tests/d3_canary.tl) ---

// node/state_disk3_pipe.tl: the knob read at the store's open (d3p_open)
fn d3t_p_env() -> u64 {
    return 0;
}

// 1: an attach's keep stages with the open block shown (d3p_attach)
fn d3t_p_shown() -> u64 {
    return 0;
}

// the n-th deferred root collected, at r (d3p_wait)
fn d3t_p_root(n: u64, r: u64) -> u64 {
    return 0;
}

// node/state_disk3_kid.tl: the knob read at the store's open (d3c_open)
fn d3t_c_env() -> u64 {
    return 0;
}

// the child forked and parked (d3c_park)
fn d3t_c_park() -> u64 {
    return 0;
}

// the child at its claim, before its base (d3c_claim)
fn d3t_c_claim() -> u64 {
    return 0;
}

// 1: no base preloaded (d3c_claim)
fn d3t_c_nobase() -> u64 {
    return 0;
}

// 1: the base's wipes dropped (d3c_preload)
fn d3t_c_nowipe() -> u64 {
    return 0;
}

// 1: a write takes any slot handle that names a record (node/state_disk3_rd.tl d3r_hrec)
fn d3t_c_hrec() -> u64 {
    return 0;
}

// a folded slot's value at z (d3c_fold)
fn d3t_c_fold(z: u64) -> u64 {
    return 0;
}

// before the ring check of the ops applied (d3c_ring_check)
fn d3t_c_ring() -> u64 {
    return 0;
}

// node/state_disk3_par.tl: the knob read at the workers' start (d3w_start)
fn d3t_w_env() -> u64 {
    return 0;
}

// a hand's descriptor at dp, k ring segments in it (d3w_hand)
fn d3t_w_hand(dp: u64, k: u64) -> u64 {
    return 0;
}

// the worker at its claim, before its base (d3w_claim)
fn d3t_w_claim() -> u64 {
    return 0;
}

// 1: no base applied (d3w_base)
fn d3t_w_nobase() -> u64 {
    return 0;
}

// 1: the base's wipes dropped (d3w_apply)
fn d3t_w_nowipe() -> u64 {
    return 0;
}

// node/state_disk3_stx.tl: the knob read at the stager's start (d3x_start)
fn d3t_x_env() -> u64 {
    return 0;
}

// the ring's pages given back below hi (the head at head: d3x_punch_to)
fn d3t_x_hi(hi: u64, head: u64) -> u64 {
    return hi;
}

// the read-only regions of r3's workers, ron of them (d3x_r3_serve)
fn d3t_x_ro(ron: u64) -> u64 {
    return ron;
}

// node/state_disk3_r3.tl: a catch-up entry's op kind (d3s_xcatch)
fn d3t_s_kind(kind: u64) -> u64 {
    return kind;
}

// 1: the catch-up streams none of xe's pending entries (d3s_xcatch)
fn d3t_s_noxe() -> u64 {
    return 0;
}

// the first entry the restarted workers lack (d3s_xrestart)
fn d3t_s_pq(pq: u64) -> u64 {
    return pq;
}

// node/state_disk3_r3.tl: r3's eviction canary (d3s_evict)
fn d3t_r3_evcan() -> u64 {
    return 0;
}

// node/state_disk3_stx.tl: the shared index's canary (store/v2.tl
// v2sx_canary, read at the stager's start)
fn d3t_v2sx_can() -> u64 {
    return 0;
}

// node/state_disk3_stx.tl: the finalized layers a stream restart streams
// (d3x_r3_layers, TL_D3X_SETTLE=stream)
fn d3t_s_layers(n: u64) -> u64 {
    return n;
}

// node/state_disk3.tl and state_disk3_hot.tl: the knob read at the store's
// open (sb_store_load)
fn d3t_h_env() -> u64 {
    return 0;
}

// 1: every slot taken as the handler's noted one (d3h_noted, and the
// owner's check in node/state_disk3_rds.tl)
fn d3t_h_noted() -> u64 {
    return 0;
}

// a hinted hashed key at hk, before its check (d3h_hk_chk)
fn d3t_h_hk(hk: u64) -> u64 {
    return 0;
}

// the feeder's tuple t for ring index i, its hashed key computed (d3hf_fill)
fn d3t_h_feed(t: u64, i: u64) -> u64 {
    return 0;
}
