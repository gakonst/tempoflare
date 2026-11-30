// refck_pipe_full.tl: src-tl/tests/refck_pipe.tl's store side for
// STATE_FILES=full: node/state_full.tl with the pipelined propose's store
// fake (node/pipe_st_full.tl: the root computed at pp_st_defer and kept
// for pp_st_attach) and its rename (node/pipe_st_sf.tl), as the
// PIPE_PROPOSE=1 full builds link them. What those files need from the
// node that this build does not link: tests/node/state_disk/build.sh's
// stubs, node/pipe.tl's pp_xroot (state_root), node/import.tl's imp_env
// (TL_PIPE_REFUSE unset: never refused).

fn sf_exec_full() -> u64 { return 0; }
var if_nohist: u64;
var if_root_here: u64;
var if_par_veto: u64;
var rkf_z: [u8; 32];

fn imp_env(key: u64, klen: u64, def: u64) -> u64 { return def; }

// node/pipe.tl's
@span(out32, 32) fn pp_xroot(out32: u64) -> u64 {
    if state_root(out32) != IfRes.Ok {
        return 1;
    }
    return 0;
}

fn rk_mode_env(workers: u64, canary: u64) -> u64 { return 0; }

// The state empty (no genesis lines) and sealed; canary 1: state_full.tl's
// own mutant, a drop that leaves the dropped writes applied.
fn rk_mode_setup(workers: u64, canary: u64) -> u64 {
    prestate_reset();
    ovl_head(bufaddr(rkf_z));
    if canary == 1 {
        sf_canary = 2;
    }
    return 0;
}

fn rk_head_num() -> u64 { return 0; }

@span(out32, 32) fn rk_head_root(out32: u64) -> u64 {
    ovl_home();
    return state_root(out32);
}

// The tables are the whole store: nothing staged beyond them.
fn ppk_store_abs(num: u64) -> u64 { return 0; }

fn rk_cleanup() -> u64 { return 0; }

// Canary 2: the fake's root at the 5th deferral's attach off by a bit.
@trusted("test driver: r is the 32-byte root just attached") fn rk_attach_canary(r: u64) -> u64 {
    if rk_canary == 2 && rk_ndef == 5 {
        store8(r + 31, load8(r + 31) ^ 1);
    }
    return 0;
}
