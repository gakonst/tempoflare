// node/rpc_pool.tl's block builder hand-off where there is no builder (the
// follower): transactions stay in the RPC pool alone. A validator links
// node/val_rpc.tl instead.
@deterministic;

fn pl_sink_add(p: u64, n: u64, h32: u64) -> u64 {
    return 0;
}

fn pl_sink_del(h32: u64) -> u64 {
    return 0;
}

// No transaction hashes kept by a pool (node/val_rpc.tl rs_hx_has): the
// RPC store hashes each block's transactions itself (node/rpc.tl rs_txh).
@span(d32, 32) fn rs_hx_has(d32: u64, n: u64) -> u64 {
    return 0;
}

@span(out32, 32) fn rs_hx_at(k: u64, out32: u64) -> u64 {
    return 0;
}

// No methods of a validator's own (node/val_rpc.tl pl_sink_more).
@total fn pl_sink_more(m: u64, mn: u64) -> u64 {
    return 0;
}

@total fn pl_sink_lost() -> u64 {
    return 0;
}

// No sender recovery workers: node/rpc_pool.tl recovers every sender itself.
@total fn pl_rec_on() -> u64 {
    return 0;
}

@total fn pl_rec_batch() -> u64 {
    return 0;
}

@total fn pl_rec_post(p: u64, n: u64, h32: u64) -> u64 {
    return 0;
}

// No front workers: pl_admit hashes every transaction itself.
@span(h32, 32) fn pl_hash_in(n: u64, h32: u64) -> u64 {
    return keccak256(pl_buf, n, h32);
}

@total fn pl_rec_take(h32: u64, out20: u64) -> u64 {
    return 99;
}

// No peers' senders (node/val_rpc.tl pl_claim_take).
@total fn pl_claim_take(h32: u64, out20: u64) -> u64 {
    return 99;
}

// No builder sender cache (node/mempool.tl sc_*).
@total fn pl_sc_take(h32: u64, out20: u64) -> u64 {
    return 99;
}

@total fn pl_sc_note(t: u64, h32: u64, from20: u64) -> u64 {
    return 0;
}
