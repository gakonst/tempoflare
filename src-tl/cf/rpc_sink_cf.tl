// node/rpc_sink_none.tl in the Chain DO core (scripts/cf-tlc.sh with
// CF_NODE_RPC=1 links this in its place): no block builder, and the
// node-info methods rpc.tempo.xyz answers that the follower's RPC has no
// table for (pl_sink_more, reached from node/rpc.tl rpc_extra):
// web3_clientVersion, net_listening, net_peerCount (a follower has no
// peers: 0), eth_accounts, eth_hashrate, eth_protocolVersion, and
// eth_coinbase / eth_mining as the reference answers them (-32603
// "unimplemented").
@deterministic;

fn pl_sink_add(p: u64, n: u64, h32: u64) -> u64 {
    return 0;
}

fn pl_sink_del(h32: u64) -> u64 {
    return 0;
}

@span(d32, 32) fn rs_hx_has(d32: u64, n: u64) -> u64 {
    return 0;
}

@span(out32, 32) fn rs_hx_at(k: u64, out32: u64) -> u64 {
    return 0;
}

var cfs_m_client: [u8; 24] = "web3_clientVersion";
var cfs_m_listening: [u8; 16] = "net_listening";
var cfs_m_peers: [u8; 16] = "net_peerCount";
var cfs_m_accounts: [u8; 16] = "eth_accounts";
var cfs_m_hashrate: [u8; 16] = "eth_hashrate";
var cfs_m_proto: [u8; 24] = "eth_protocolVersion";
var cfs_m_coinbase: [u8; 16] = "eth_coinbase";
var cfs_m_mining: [u8; 16] = "eth_mining";
var cfs_v_client: [u8; 24] = "tempoflare/tl0-wasm";
var cfs_unimpl: [u8; 16] = "unimplemented";

@grant(decode) @span(m, mn) fn pl_sink_more(m: u64, mn: u64) -> u64 {
    if mn > 64 {
        return 0;
    }
    if rq_eq(m, mn, cfs_m_client) == 1 { rpc_extra_ret = rj_strz(bufaddr(cfs_v_client)); return 1; }
    if rq_eq(m, mn, cfs_m_listening) == 1 { rpc_extra_ret = rj_bool(1); return 1; }
    if rq_eq(m, mn, cfs_m_peers) == 1 { rpc_extra_ret = rj_qty(0); return 1; }
    if rq_eq(m, mn, cfs_m_accounts) == 1 { rj_arr(); rj_end_arr(); rpc_extra_ret = 0; return 1; }
    if rq_eq(m, mn, cfs_m_hashrate) == 1 { rpc_extra_ret = rj_qty(0); return 1; }
    if rq_eq(m, mn, cfs_m_proto) == 1 { rpc_extra_ret = rj_qty(5); return 1; }
    if rq_eq(m, mn, cfs_m_rawtx) == 1 { rpc_extra_ret = m_raw_tx(); return 1; }
    if rq_eq(m, mn, cfs_m_rawnum) == 1 || rq_eq(m, mn, cfs_m_rawhash) == 1 { rpc_extra_ret = cfs_raw_by_idx(); return 1; }
    if rq_eq(m, mn, cfs_m_acct) == 1 { rpc_extra_ret = cfs_account(0); return 1; }
    if rq_eq(m, mn, cfs_m_acinfo) == 1 { rpc_extra_ret = cfs_account(1); return 1; }
    if rq_eq(m, mn, cfs_m_coinbase) == 1 || rq_eq(m, mn, cfs_m_mining) == 1 {
        rpc_extra_ret = rpc_fail(1, 32603, cfs_unimpl, 13);
        return 1;
    }
    return 0;
}

@total fn pl_sink_lost() -> u64 {
    return 0;
}

@total fn pl_rec_on() -> u64 {
    return 0;
}

@total fn pl_rec_batch() -> u64 {
    return 0;
}

@total fn pl_rec_post(p: u64, n: u64, h32: u64) -> u64 {
    return 0;
}

@span(h32, 32) fn pl_hash_in(n: u64, h32: u64) -> u64 {
    return keccak256(pl_buf, n, h32);
}

@total fn pl_rec_take(h32: u64, out20: u64) -> u64 {
    return 99;
}

@total fn pl_claim_take(h32: u64, out20: u64) -> u64 {
    return 99;
}

@total fn pl_sc_take(h32: u64, out20: u64) -> u64 {
    return 99;
}

@total fn pl_sc_note(t: u64, h32: u64, from20: u64) -> u64 {
    return 0;
}

var cfs_m_rawtx: [u8; 32] = "eth_getRawTransactionByHash";
var cfs_m_rawnum: [u8; 48] = "eth_getRawTransactionByBlockNumberAndIndex";
var cfs_m_rawhash: [u8; 48] = "eth_getRawTransactionByBlockHashAndIndex";

// eth_getRawTransactionByBlock{Number,Hash}AndIndex: the EIP-2718 bytes of
// the block's transaction at the index, null when there is none.
@grant(decode) fn cfs_raw_by_idx() -> u64 {
    if rpc_np < 2 {
        return rpc_inv();
    }
    let n0 = rpc_pl[0];
    let s = rpc_sel_id(rq_param(0, n0), n0);
    if rpc_bad == 1 {
        return rpc_inv();
    }
    let n1 = rpc_pl[1];
    let k = rq_qty(rq_param(1, n1), n1);
    if rq_bad == 1 {
        return rpc_inv();
    }
    if s == RS_NONE {
        return rj_null();
    }
    rs_pool_mark();
    if rpc_open(s) == 0 {
        rs_pool_release();
        return rj_null();
    }
    if k >= rpc_ntx() || k >= IMP_MAX_TX {
        rs_pool_release();
        return rj_null();
    }
    enc_init();
    enc_tx_2718(rpc_tx_slot(k));
    let n = wp;
    if n > ENC_CAP {
        rs_pool_release();
        return rj_null();
    }
    rj_hex(enc_at(0, n), n);
    rs_pool_release();
    return 0;
}


var cfs_m_acct: [u8; 16] = "eth_getAccount";
var cfs_m_acinfo: [u8; 24] = "eth_getAccountInfo";
var cfs_k_nonce: [u8; 8] = "nonce";
var cfs_k_balance: [u8; 8] = "balance";
var cfs_k_sroot: [u8; 16] = "storageRoot";
var cfs_k_chash: [u8; 16] = "codeHash";
var cfs_k_code: [u8; 8] = "code";
var cfs_nostate: [u8; 24] = "state unavailable";

// eth_getAccount (info 0: nonce, balance, storage root, code hash; null
// when the account does not exist) and eth_getAccountInfo (info 1:
// balance, nonce, code) at the block, from the cf store's record (its
// storage root is the one the last committed block rooted), through the
// historical view at an older block (src-tl/cf/hist.tl).
@trusted("the cf store's account entry: its record fields at fixed offsets (cf/store.tl A_SR)") fn cfs_account(info: u64) -> u64 {
    if rpc_addr0() != 0 {
        return rpc_inv();
    }
    if rpc_head_state(1) != 0 {
        return 1;
    }
    if state_account(bufaddr(rpc_a20), bufaddr(rpc_w1), bufaddr(rpc_w2)) != IfRes.Ok {
        return rpc_fail(1, 32000, cfs_nostate, 17);
    }
    let e = cs_ae(cs_aget(bufaddr(rpc_a20)));
    if info == 0 {
        if cs_aex(e) == 0 {
            return rj_null();
        }
        rj_obj();
        rj_key(bufaddr(cfs_k_nonce)); rj_qty(if_nonce);
        rj_key(bufaddr(cfs_k_balance)); rj_qty_be(bufaddr(rpc_w1), 32);
        rj_key(bufaddr(cfs_k_sroot)); rj_hex(e + A_SR, 32);
        rj_key(bufaddr(cfs_k_chash)); rj_hex(bufaddr(rpc_w2), 32);
        rj_end_obj();
        return 0;
    }
    if state_code(bufaddr(rpc_w2)) != IfRes.Ok {
        return rpc_fail(1, 32000, cfs_nostate, 17);
    }
    let cl = if_code_len;
    if cl > RPC_EDATA_CAP {
        return rpc_fail(1, 32000, cfs_nostate, 17);
    }
    let cb = rpc_edata_mem();
    mem_copy(cb, if_code, cl);
    rj_obj();
    rj_key(bufaddr(cfs_k_balance)); rj_qty_be(bufaddr(rpc_w1), 32);
    rj_key(bufaddr(cfs_k_nonce)); rj_qty(if_nonce);
    rj_key(bufaddr(cfs_k_code)); rj_hex(mem_sl(cb, RPC_EDATA_CAP, 0, cl), cl);
    rj_end_obj();
    return 0;
}

