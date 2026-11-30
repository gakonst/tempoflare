// The pipeline's store interface (node/pipe.tl) on the in-memory state
// (STATE_FILES=full): a test fake, linked only into PIPE_PROPOSE=1 builds,
// never into the shipped full validator. pp_st_defer computes the open
// block's state root at once and keeps it; pp_st_attach gives it back. So
// the pipeline's logic (deferral, provisional seals, renames, drops, the
// BLOCKHASH re-execution) runs on the in-memory node against the
// non-pipelined one, with nothing of the root off the thread.
//   pp_st_defer(num) -> 0 deferred (the root kept), 1 refused (the caller
//     roots at once); TL_PIPE_REFUSE=<k> refuses every k-th (tests).
//   pp_st_ready(num) -> 1 when block num's root is kept.
//   pp_st_attach(num, out32) -> 0 with it at out32, 1 when none is kept
//     (node/pipe.tl pp_attach calls node/pipe_cand.tl's TL_PIPE_DIE_AT=3
//     kill just before it, for every backend).
//   pp_st_drop(num) -> 0, the root forgotten.
// Two cells (num % 2): the pipeline defers a block only after it attached
// or dropped the one before.

@deterministic;

var ppf_ready: u64;
var ppf_root: [u8; 64];
var ppf_num: [u64; 2];             // number + 1 of the root each cell keeps, 0 none
var ppf_n: u64;                    // defers asked
var ppf_refuse: u64;
var ppf_k: [u8; 16] = "TL_PIPE_REFUSE=";

@refines(ppk_ref_step, ppk_abs) fn pp_st_defer(num: u64) -> u64 {
    if ppf_ready == 0 {
        ppf_ready = 1;
        ppf_refuse = imp_env(bufaddr(ppf_k), 15, 0);
    }
    ppf_n = wadd(ppf_n, 1);
    if ppf_refuse > 0 && ppf_n % ppf_refuse == 0 {
        return 1;
    }
    let c = num % 2;
    if pp_xroot(bufaddr(ppf_root) + 32 * c) != 0 {
        return 1;
    }
    ppf_num[c] = wadd(num, 1);
    return 0;
}

@refines(ppk_ref_step, ppk_abs) fn pp_st_ready(num: u64) -> u64 {
    let c = num % 2;
    if ppf_num[c] == wadd(num, 1) {
        return 1;
    }
    return 0;
}

@refines(ppk_ref_step, ppk_abs) fn pp_st_attach(num: u64, out32: u64) -> u64 {
    let c = num % 2;
    if ppf_num[c] != wadd(num, 1) {
        return 1;
    }
    mem_copy(out32, bufaddr(ppf_root) + 32 * c, 32);
    ppf_num[c] = 0;
    return 0;
}

@refines(ppk_ref_drop, ppk_abs) fn pp_st_drop(num: u64) -> u64 {
    let c = num % 2;
    if ppf_num[c] == wadd(num, 1) {
        ppf_num[c] = 0;
    }
    return 0;
}
