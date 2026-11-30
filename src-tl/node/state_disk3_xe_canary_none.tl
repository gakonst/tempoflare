// state_disk3_xe_canary_none.tl: the test-only seam of node/state_disk3_xe.tl
// in node builds (node/sources.sh STATE_FILES=disk3 D3_XE=1). Each call is a
// no-op: node builds read no canary knob and link no canary code. The test
// builds (tests/node/state_disk/build.sh with D3_XE=1) link
// src-tl/tests/d3xe_canary.tl in its place. Linked ahead of the callers, so
// each call inlines (docs/ARCHITECTURE.md, "Test-only code").

@deterministic;

// the seam's start (d3e_init)
fn d3t_e_env() -> u64 {
    return 0;
}

// a forked reader's read of kid into q (acct 1: an account): its answer + 1
// when the canary answered it, else 0 (d3_read)
fn d3t_e_read(kid: u64, q: u64, acct: u64) -> u64 {
    return 0;
}

// the entries of an undone range to stream back, j of them, its pending
// block x (xc_undo)
fn d3t_e_undo(j: u64, x: u64) -> u64 {
    return j;
}

// an undone range at off, its marks reset (xc_undo)
fn d3t_e_mark(off: Off) -> u64 {
    return 0;
}

// 1: a reader's answer taken without the epoch rule (d3e_fv_ok)
fn d3t_e_fv() -> u64 {
    return 0;
}

// the stager's slot key sk, the k-th entry of its range (d3e_stage)
fn d3t_e_sk(sk: u64, k: u64) -> u64 {
    return sk;
}

// 1: a restart streams none of the pending blocks below r3's position
// (d3e_xpath)
fn d3t_e_xpath() -> u64 {
    return 0;
}
