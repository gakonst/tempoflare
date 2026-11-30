// @test_only
// xe_canary.tl: xe's kernel canaries, in place of xe/xe_canary_none.tl in
// the test builds (CANARIES=1, node/sources.sh; tests/xe/refck_x3.sh).
// Never linked into a node: the first line marks it test-only
// (scripts/testonly.sh).
//   TL_XE_CANARY=1   the first recipient's balance one higher (xe_nb.tl: every
//                    run; xe_x3.tl: once a process)
//   TL_XE_CANARY=2   the write-back zeroes no evicted seen entry
//   TL_XE3_CANARY=1  x3_after's refresh of the general segment skipped; 2 the
//                    candidates' seen entries not read
//   TL_XE4_CANARY=1  the sealer Z's first hot receipt one gas higher
//   TL_XE4_CANARY=2  L takes the ring as exact without loading it (x4_covered)
// Each process reads them once, at its first call (Z inherits its leader's).
@trusted("test-only canaries: xe's kernel knobs the tests set");

var tcx_k1: [u8; 16] = "TL_XE_CANARY=";
var tcx_k2: [u8; 16] = "TL_XE3_CANARY=";
var tcx_k3: [u8; 16] = "TL_XE4_CANARY=";
var tcx_rd: u64;
var tcx_bv: u64;      // 1 armed, 2 spent
var tcx_zv: u64;
var tcx_3v: u64;
var tcx_4v: u64;

fn tcx_load() -> u64 {
    if tcx_rd == 1 {
        return 0;
    }
    tcx_rd = 1;
    let cv = xe_getenv(bufaddr(tcx_k1), 13);
    if cv == 1 {
        tcx_bv = 1;
    }
    if cv == 2 {
        tcx_zv = 1;
    }
    let c3 = xe_getenv(bufaddr(tcx_k2), 14);
    if c3 == 1 || c3 == 2 {
        tcx_3v = c3;
    }
    tcx_4v = xe_getenv(bufaddr(tcx_k3), 14);
    return 0;
}

fn tcx_bal() -> u64 {
    tcx_load();
    return tcx_bv;
}

fn tcx_bal_spent() -> u64 {
    tcx_load();
    tcx_bv = 2;
    return 0;
}

fn tcx_z() -> u64 {
    tcx_load();
    return tcx_zv;
}

fn tcx_x3() -> u64 {
    tcx_load();
    return tcx_3v;
}

fn tcx_x4() -> u64 {
    tcx_load();
    return tcx_4v;
}
