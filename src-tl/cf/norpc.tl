// The follower's JSON-RPC where it is not linked (tempoflare's Chain DO
// core, scripts/cf-follow-core.sh): drivers/node_follow.tl's H and J lines,
// its RPC loop and its summary's RPC fields reach these instead of
// node/rpc*.tl, whose rings and trace tables do not fit a Durable
// Object's 128 MB. The core answers its own RPC (src-tl/cf/follow.tl
// tf_status, eth_blockNumber). Nothing here is ever on: rpc_on, rjm_on and
// rh_lfd stay 0.
@deterministic;

const RS_CAP = 0;
const RS_NONE = 18446744073709551615;
var rh_lfd: u64;
var rh_addr: u64;
var rh_lb: u64;
var rjm_tick: u64;
var rjm_on: u64;
var rjm_mem: u64;
var rjc_no: u64;
var rwp_n: u64;
var rwp_gens: u64;
var rwp_warm_ns: u64;
var rwp_fork_ns: u64;
var rwp_fork_max: u64;
machine RpcOn {
    Off, On;
    Off -> On;
    On -> On;
}
var rpc_on: RpcOn;
var rs_cap: u64;
machine TrsReady {
    Unset, Ready;
    Unset -> Ready;
    Ready -> Ready;
}
var trs_ready: TrsReady;
var tc_code_cap: u64;
var tc_used: u64;
var tc_chp: u64;

@total fn rh_line_ready() -> u64 {
    return 1;
}

@total fn rh_wait() -> u64 {
    return 0;
}

@total fn rwp_fresh() -> u64 {
    return 0;
}

// An H line: no listener here (exit 42 as a failed listen).
@total fn rh_listen(port: u64) -> u64 {
    return 1;
}

// A J line: no RPC to answer it.
fn rpc_line() -> u64 {
    skip_line();
    return 0;
}

@span(p, n, cert, certlen) @total fn rpc_after_block(p: u64, n: u64, cert: u64, certlen: u64) -> u64 {
    return 0;
}

// An M line (upstream proof nodes for the RPC's eth_getProof): no RPC.
@total fn witness_more(p: u64, n: u64) -> u64 {
    return 0;
}

@total fn rs_oldest() -> u64 {
    return RS_NONE;
}

@total fn tc_oldest() -> u64 {
    return RS_NONE;
}

@total fn tc_blocks() -> u64 {
    return 0;
}

@total fn rs_kept(bytes: u64) -> u64 {
    return 0;
}

@total fn rjm_sum(o: u64) -> u64 {
    return 0;
}

// fol_start runs these before the follower (node/rpc_pool.tl, rpc.tl, rpc_cache.tl): no pool, errors table or cache here
@total fn pl_maps() -> u64 {
    return 0;
}
@total fn pl_envsave_buf() -> u64 {
    return 0;
}
@total fn pla_ring_once() -> u64 {
    return 0;
}
@total fn rpc_err_init() -> u64 {
    return 0;
}
@total fn rjc_init() -> u64 {
    return 0;
}

// src-tl/cf/rpc.tl's entry points (CF_NODE_RPC=1), none here: no blocks kept,
// no RPC records written, every request left to the planner.
@total fn tfr_boot() -> u64 {
    return 0;
}
@total fn tfr_after_line() -> u64 {
    return 0;
}
@total fn tfr_flush() -> u64 {
    return 0;
}
@total fn tfr_rpc(len: u64) -> u64 {
    return 0;
}
