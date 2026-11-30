// refck_state_full_m.tl: STATE_FILES=full's side of the refinement checker
// (src-tl/tests/refck_state.tl): node/state_full.tl over store/state.tl and
// store/mpt_mem.tl, in memory. Also the link-time words build.sh's
// generated sf_exec.tl gives a full build (tests/node/state_disk/build.sh).

@trusted("refinement checker: test-only driver code") fn sf_exec_full() -> u64 { return 0; }
var if_nohist: u64;
var if_root_here: u64;
var if_par_veto: u64;

var rkf_name: [u8; 8] = "full";
var rkf_b: [u8; 64];

@trusted("refinement checker: test-only driver code") fn rk_engine_name() -> u64 {
    return rk_puts(bufaddr(rkf_name));
}

@trusted("refinement checker: test-only driver code") fn rk_engine_open(w: u64) -> u64 {
    prestate_reset();
    return 0;
}

// The genesis alloc: the anchor account (nonce 3, balance 9, no code), as
// the genesis lines load it; sealed by prestate_reset.
@trusted("test driver: the anchor's genesis line from this file's scratch") fn rk_engine_genesis(anchor20: u64) -> u64 {
    let b = bufaddr(rkf_b);
    rs_z(b, 64);
    store8(b + 31, 9);
    prestate_account(anchor20, b, 3, b + 32, 0);
    prestate_reset();
    return 0;
}

// Engine canaries: 1, 2 node/state_full.tl's sf_canary (a seal loses a
// record; a drop leaves the dropped writes applied), 3..7 store/state.tl's
// st_canary 1..5 (4: a destroy keeps the storage), 8 sf_canary 3 (a read
// of the lazy head never puts it back), 9 sf_canary 4 (a read of the lazy
// head tests only the top overlay's records, not the one below it).
@trusted("refinement checker: test-only driver code") fn rk_engine_canary(c: u64) -> u64 {
    if c == 1 || c == 2 {
        sf_canary = c;
    } else if c >= 3 && c <= 7 {
        st_canary = c - 2;
    } else if c == 8 {
        sf_canary = 3;
    } else if c == 9 {
        sf_canary = 4;
    }
    return 0;
}

@trusted("refinement checker: test-only driver code") fn rk_engine_close() -> u64 {
    return 0;
}
