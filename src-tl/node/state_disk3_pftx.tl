// state_disk3_pftx.tl: the block node/import.tl runs and the fields of
// each decoded transaction disk3's cold-read prefetch derives its keys from (node/state_disk3_pf.tl's v3k_*
// take them), read as node/handler.tl reads them: the fee token, every
// call's target and data, and the expiring nonce. Linked where the handler
// is: STATE_FILES=disk3 node builds (node/sources.sh) and
// tests/node/v3_pf_keys/run.sh's traced builder, which checks the keys
// against every read the executor makes.

@deterministic;

var v3x_zero: [u8; 32];

@trusted("imp_env is node/import.tl's BE_SIZE-byte arena block (imp_init's arena_alloc(BE_SIZE), its only assignment; the arena never frees), nonzero (checked by the caller), and BE_COINBASE + 20 <= BE_SIZE: its 20-byte beneficiary") @span(return, 20) fn d3pf_coinbase() -> u64 {
    return imp_env + BE_COINBASE;
}

// The block node/import.tl is about to execute, when it runs one:
// imp_execute1 sets hd_hx_t0 and hd_hx_n (the block's first pool slot and
// its transaction count) right before state_begin_block, its senders
// recovered into imp_senders (imp_px_need marks those a TL_PAR worker
// still recovers), and clears hd_hx_n before and after the block, so any
// other state_begin_block (a driver's, a call's) sees 0 and reads nothing
// ahead. disk3's bk_state_begin_block calls this (node/state_disk3_pfb.tl
// reads the keys).
fn d3pf_block() -> u64 {
    if hd_hx_n == 0 || hd_hx_n > IMP_MAX_TX || imp_senders == 0 || imp_env == 0 {
        return 0;
    }
    return d3pf_txs(hd_hx_t0, hd_hx_n, imp_senders, imp_px_need, d3pf_coinbase());
}

// TL_D3_SHADOW (node/state_disk3_sh.tl): the block being built is not cut at
// its deadline (node/import.tl imp_b_deadline), so the shadow child and the
// validator after it run the same transactions.
fn d3pf_nocut() -> u64 {
    imp_b_deadline = 0;
    return 0;
}

// The block's transaction count as d3pf_block sees it (0 outside one).
fn d3pf_ntx() -> u64 {
    if hd_hx_n > IMP_MAX_TX {
        return 0;
    }
    return hd_hx_n;
}

// Transaction tx (a decoded pool slot) from sender snd: its keys into
// v3k's list (v3k_tx, v3k_call per call). 1 when it uses an expiring nonce
// (nonce key all 0xff bytes): its seen entry is keyed by v3k_exph's hash,
// which the caller adds (v3k_expiring), else 0.
@span(snd, 20) fn v3k_from_tx(tx: u64, snd: u64) -> u64 {
    let ty = TxType(pool_o(tx));
    let s = pool_v(tx);
    let aa = ty == TxType.Tempo;
    let has = 0;
    let ft = 0;
    if aa {
        ft = fld(s, T_FEE_TOKEN);
        if pool_p(ft) != 0 && pool_l(ft) == 20 {
            has = 1;
        }
    }
    if has == 1 {
        v3k_tx(snd, snd, pool_span(ft, 20), 1);
    } else {
        v3k_tx(snd, snd, mpt_sl(bufaddr(v3x_zero), 32, 0, 20), 0);
    }
    hd_calls_of(tx);
    let k = 0;
    while k < hd_ncalls && k < 1024 fuel 1024 {
        if hd_cto[k] != 0 && hd_ctol[k] == 20 {
            let l = hd_clen[k];
            v3k_call(snd, hd_cto_at(k), hd_cdata_at(k, l), l);
        }
        k = k + 1;
    }
    if aa {
        let nk = fld(s, 6);
        if pool_l(nk) == 32 {
            let p = pool_span(nk, 32);
            let i = 0;
            while i < 32 fuel 32 {
                if pf_r8(p, 32, i) != 255 {
                    return 0;
                }
                i = i + 1;
            }
            return 1;
        }
    }
    return 0;
}

// The expiring nonce hash of tx from snd into out, as node/handler.tl's
// hd_chctx_get makes it: keccak256(encode_for_signing(tx) || snd). 1, or
// 0 when tx has no signing hash (out zero). tx_sighash leaves sh_* and the
// encoder's buffer as recovering tx's sender does; the handler makes them
// again for every transaction it runs (tests/node/v3_pf_keys/run.sh
// compares this hash with the handler's for every transaction).
@grant(decode) @span(snd, 20, out, 32) fn v3k_exph(tx: u64, snd: u64, out: u64) -> u64 {
    if tx_sighash(tx, out) != 0 || wp + 20 > ENC_CAP {
        pf_zero(out, 32);
        return 0;
    }
    rlp_copy_from(enc_at(wp, 20), 20, 0, snd, 20, 0, 20);
    let n = wp + 20;
    keccak256(enc_at(0, n), n, out);
    return 1;
}
