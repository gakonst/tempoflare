// xe_canary_none.tl: the test-only seam of xe's kernel canaries
// (xe/xe_nb.tl, xe_x3.tl, xe_x4.tl), first in xe/xe.files so it links ahead
// of every caller. Each call answers 0: node builds read no canary knob and
// link no canary code. The test builds (CANARIES=1, node/sources.sh;
// tests/xe/refck_x3.sh) link src-tl/tests/xe_canary.tl in its place, which
// reads TL_XE_CANARY, TL_XE3_CANARY and TL_XE4_CANARY (tests/node/xe_m1,
// xe_x3, refck_x3). Linked ahead of the callers, so each call inlines to a
// constant and its branch to nothing (docs/ARCHITECTURE.md, "Test-only
// code").

@deterministic;

// 1 (TL_XE_CANARY=1): the first recipient's balance one higher, until
// tcx_bal_spent
fn tcx_bal() -> u64 {
    return 0;
}

// the balance canary spent (xe_x3.tl: once a process)
fn tcx_bal_spent() -> u64 {
    return 0;
}

// 1 (TL_XE_CANARY=2): the write-back zeroes no evicted seen entry
fn tcx_z() -> u64 {
    return 0;
}

// TL_XE3_CANARY: 1 the general segment's refresh skipped (x3_after), 2 the
// candidates' seen entries not read
fn tcx_x3() -> u64 {
    return 0;
}

// TL_XE4_CANARY: 1 the sealer's first hot receipt one gas higher, 2 the
// ring taken as exact without its load (x4_covered, x4_ring_load)
fn tcx_x4() -> u64 {
    return 0;
}
