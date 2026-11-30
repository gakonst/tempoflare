// canary_none.tl: the test-only seam of the parallel import's canaries in
// node builds (node/sources.sh links it first in HOOKS, ahead of every
// caller: node/handler_par.tl, handler_par_tail.tl, import.tl, vpx.tl,
// fpx.tl). Each call answers 0: node builds read no canary knob and link no
// canary code. The test builds (CANARIES=1, node/sources.sh) link
// src-tl/tests/canary.tl in its place, which reads TL_PAR_CANARY,
// TL_VPX_CANARY, TL_WM_CANARY and the canary values TL_PAR_TRUST=2 and 3 and
// TL_PARX_OWN=2 and puts the bugs tests/node/par, build_bench and difffuzz
// must catch into those paths. Linked ahead of the callers, so each call
// inlines to a constant and its branch to nothing (docs/ARCHITECTURE.md,
// "Test-only code").

@deterministic;

// TL_PAR_CANARY: 1 the committer replays every record unchecked, 2 prints
// why one is sent back, 3 checks every read, 4 marks every record fast with
// its delta-window reads unchecked (5 and 6: 0 and 1 with tcy_par_x)
@total fn tcy_par() -> u64 {
    return 0;
}

// 1 (TL_PAR_CANARY=5 and 6): every ring pointer prediction one too high
@total fn tcy_par_x() -> u64 {
    return 0;
}

// TL_PAR_TRUST=2 (1: other workers' writes ignored) and 3 (2: the ring
// pointer's read unchecked)
@total fn tcy_trust() -> u64 {
    return 0;
}

// TL_VPX_CANARY=1: the persistent workers skip the overlay mirror
@total fn tcy_vpx() -> u64 {
    return 0;
}

// TL_WM_CANARY: 1 a stale builder ends after each post, 2 each warm build
// left at once
@total fn tcy_wm() -> u64 {
    return 0;
}

// 1 (TL_PARX_OWN=2): the window owners take every plain read as seen
@total fn tcy_own() -> u64 {
    return 0;
}
