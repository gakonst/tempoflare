// @test_only
// canary.tl: the parallel import's canaries, in place of
// node/canary_none.tl in the test builds (CANARIES=1, node/sources.sh:
// tests/node/par, build_bench, difffuzz, builder_writeback, parx_recovery).
// Never linked into a node: the first line marks it test-only
// (scripts/testonly.sh), and a node build refuses it.
//   TL_PAR_CANARY=K  1 the committer replays every record unchecked; 2 it
//                    prints why one is sent back (PXI lines); 3 every read
//                    checked; 4 every record marked fast, its delta-window
//                    reads unchecked; 5 every ring pointer prediction one too
//                    high (caught by commit's checks); 6 that with canary 1
//   TL_PAR_TRUST=2   the trusted commit ignores other workers' writes; 3 its
//                    ring pointer's read unchecked (the node takes 2 and 3
//                    as 1)
//   TL_VPX_CANARY=1  the persistent workers skip the overlay mirror
//   TL_WM_CANARY=K   1 a stale builder ends after each post; 2 each warm
//                    build left at once
//   TL_PARX_OWN=2    the window owners take every plain read as seen (the
//                    node takes 2 as 1)
// Each process reads them once, at its first call (a forked worker inherits
// what its parent read).
@trusted("test-only canaries: the parallel import's knobs the tests set");

var tcy_k1: [u8; 16] = "TL_PAR_CANARY=";
var tcy_k2: [u8; 16] = "TL_PAR_TRUST=";
var tcy_k3: [u8; 16] = "TL_VPX_CANARY=";
var tcy_k4: [u8; 16] = "TL_WM_CANARY=";
var tcy_k5: [u8; 16] = "TL_PARX_OWN=";
var tcy_rd: u64;
var tcy_pv: u64;
var tcy_xv: u64;
var tcy_tv: u64;
var tcy_vv: u64;
var tcy_wv: u64;
var tcy_ov: u64;

@total fn tcy_load() -> u64 {
    if tcy_rd == 1 {
        return 0;
    }
    tcy_rd = 1;
    let cn = imp_env(bufaddr(tcy_k1), 14, 0);
    if cn == 5 || cn == 6 {
        tcy_xv = 1;
        cn = wsub(cn, 5);
    }
    tcy_pv = cn;
    let tr = imp_env(bufaddr(tcy_k2), 13, 1);
    if tr == 2 || tr == 3 {
        tcy_tv = wsub(tr, 1);
    }
    tcy_vv = imp_env(bufaddr(tcy_k3), 14, 0);
    tcy_wv = imp_env(bufaddr(tcy_k4), 13, 0);
    if imp_env(bufaddr(tcy_k5), 12, 1) == 2 {
        tcy_ov = 1;
    }
    return 0;
}

@total fn tcy_par() -> u64 {
    tcy_load();
    return tcy_pv;
}

@total fn tcy_par_x() -> u64 {
    tcy_load();
    return tcy_xv;
}

@total fn tcy_trust() -> u64 {
    tcy_load();
    return tcy_tv;
}

@total fn tcy_vpx() -> u64 {
    tcy_load();
    return tcy_vv;
}

@total fn tcy_wm() -> u64 {
    tcy_load();
    return tcy_wv;
}

@total fn tcy_own() -> u64 {
    tcy_load();
    return tcy_ov;
}
