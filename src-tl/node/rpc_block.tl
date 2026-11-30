// Block objects of the node's Ethereum JSON-RPC, checked (no @legacy): the
// block object of eth_getBlockBy* and consensus_getFinalization
// (rpc_block_json), its transaction objects (rpc_tx_obj) and their consensus
// form (rpc_strip_block_fields).

@deterministic;

// Tx k of the open block (rpc_open) as eth_getTransactionBy*'s object.
fn rpc_tx_obj(k: u64) -> u64 {
    let e = rpc_txe(k);
    let t = rpc_tx_slot(k);
    rx_kid_ok = tx_keyid(t, rx_kid);
    let h = rpc_hdr();
    return rpc_tx_json(t, mem_sl(e, 128, 32, 32), mem_sl(e, 128, 0, 20), mem_sl(h, 80, 32, 32), load64(h), rpc_ts(), k, rpc_basefee());
}

// The block object of eth_getBlockBy*, or with full == 2 the
// consensus_getFinalization form: the header without hash, size and
// timestampMillis, and body {transactions (consensus form), ommers,
// withdrawals}.
var rbj_h: [u8; 32];    // an ommer's hash
fn rpc_block_json(full: u64) -> u64 {
    if rpc_head_json(full) == 1 {
        return 0;
    }
    let hdr = fld(rpc_root, 0);
    let inner = imp_inner(hdr);
    let ntx = rpc_ntx();
    if ntx > IMP_MAX_TX { return 0; }
    if full == 2 {
        rj_end_obj();
        rj_key(rk_body);
        rj_obj();
        rj_key(rk_transactions);
        rj_arr();
        let k2 = 0;
        while k2 < ntx fuel IMP_MAX_TX {
            let at = rj_n;
            rpc_tx_obj(k2);
            rpc_strip_block_fields(at);
            k2 = k2 + 1;
        }
        rj_end_arr();
        rj_key(rk_ommers);
        rj_arr();
        rj_end_arr();
        rj_key(rk_withdrawals);
        rj_arr();
        rj_end_arr();
        rj_end_obj();
        rj_end_obj();
        return 0;
    }
    rj_key(rk_size); rj_qty(load64(rpc_hdr() + 16));
    rj_key(rk_timestampMillis); rj_qty(wadd(wmul(pool_v(fld(inner, 11)), 1000), pool_v(fld(hdr, H_MILLIS))));
    rj_key(rk_uncles);
    rj_arr();
    let om = fld(rpc_root, B_OMMERS);
    let no = pool_l(om);
    if no > 65536 { return 0; }
    let i = 0;
    while i < no fuel 65536 {
        enc_init();
        enc_field(DEC_DEP, wadd(pool_v(om), i));
        keccak256(wb, wp, bufaddr(rbj_h));
        rj_hex(rbj_h, 32);
        i = i + 1;
    }
    rj_end_arr();
    rj_key(rk_transactions);
    rj_arr();
    let k = 0;
    while k < ntx fuel IMP_MAX_TX {
        if full == 1 {
            rpc_tx_obj(k);
        } else {
            rj_hex(mem_sl(rpc_txe(k), 128, 32, 32), 32);
        }
        k = k + 1;
    }
    rj_end_arr();
    if pool_l(rpc_root) > B_WDS && pool_p(fld(rpc_root, B_WDS)) == 1 {
        let wl = fld(rpc_root, B_WDS);
        let nw = pool_l(wl);
        if nw > 65536 { return 0; }
        rj_key(rk_withdrawals);
        rj_arr();
        i = 0;
        while i < nw fuel 65536 {
            let wd = wadd(pool_v(wl), i);
            rj_obj();
            rj_key(rk_index); rj_qty(pool_v(fld(wd, 0)));
            rj_key(rk_validatorIndex); rj_qty(pool_v(fld(wd, 1)));
            rj_key(rk_address); rpc_span(fld(wd, 2));
            rj_key(rk_amount); rj_qty(pool_v(fld(wd, 3)));
            rj_end_obj();
            i = i + 1;
        }
        rj_end_arr();
    }
    rj_end_obj();
    return 0;
}

// The consensus form of the tx object written at rj[at..rj_n]: drops its
// top-level blockHash, blockNumber, blockTimestamp, transactionIndex, from
// and gasPrice (what a block body's transactions lack), compacting the
// response in place (each kept field moves down, never up).
var rsb_k1: [u8; 16] = "blockHash";
var rsb_k2: [u8; 16] = "blockNumber";
var rsb_k3: [u8; 16] = "blockTimestamp";
var rsb_k4: [u8; 24] = "transactionIndex";
var rsb_k5: [u8; 8] = "from";
var rsb_k6: [u8; 16] = "gasPrice";
fn rpc_strip_block_fields(at: u64) -> u64 {
    let e = rj_n;
    if e > RJ_CAP {
        return 0;
    }
    let b = mem_sl(rj_mem(), RJ_CAP, 0, e);
    // the object may follow a comma
    let p = at;
    let j = 0;
    while j < 8 && p < e fuel 8 {
        if load8(b + p) == '{' {
            break;
        }
        p = p + 1;
        j = j + 1;
    }
    if p >= e {
        return 0;
    }
    if load8(b + p) != '{' {
        return 0;
    }
    let o = p + 1;               // the write index: at most q (fields move down)
    let q = rq_ws_i(b, e, o);
    let first = 1;
    let nf = 0;                  // fields read: a tx object has a few dozen
    while nf < 4096 && q < e fuel 4096 {
        nf = nf + 1;
        if load8(b + q) != '"' {
            break;
        }
        let ke = rq_str_end_i(b, e, q);
        if ke < q + 2 || ke > e {
            return 0;
        }
        let k = q + 1;
        let kn = wsub(ke, k + 1);
        let c = rq_ws_i(b, e, ke);
        if c >= e {
            return 0;
        }
        let vs = rq_ws_i(b, e, c + 1);
        let ve = rq_skip_i(b, e, vs);
        if ve <= q || ve > e || o > q {
            return 0;
        }
        let drop = rq_eq_at(b, e, k, kn, rsb_k1) | rq_eq_at(b, e, k, kn, rsb_k2) | rq_eq_at(b, e, k, kn, rsb_k3) | rq_eq_at(b, e, k, kn, rsb_k4) | rq_eq_at(b, e, k, kn, rsb_k5) | rq_eq_at(b, e, k, kn, rsb_k6);
        if drop == 0 {
            if first == 0 {
                if o >= q || o >= e {
                    return 0;
                }
                store8(b + o, ',');
                o = o + 1;
            }
            // b[q..ve] down to b[o..]: a forward copy, o <= q
            let n = ve - q;
            let i = 0;
            while i < n fuel 167772160 {
                let d = o + i;
                let s = q + i;
                if d >= e || s >= e {
                    return 0;
                }
                store8(b + d, load8(b + s));
                i = i + 1;
            }
            o = o + n;
            first = 0;
        }
        q = rq_ws_i(b, e, ve);
        if q < e {
            if load8(b + q) == ',' {
                q = rq_ws_i(b, e, q + 1);
            }
        }
    }
    if o >= e {
        return 0;
    }
    store8(b + o, '}');
    rj_n = o + 1;
    return 0;
}
