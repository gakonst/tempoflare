// cf/tx_probe.tl: per-transaction execution & state-cache telemetry hooks for
// Tempoflare (replaces src-tl/xe/xe_none.tl when CF_TX_PROBE=1 in cf-tlc.sh).
// Every xe_* hook preserves xe_none.tl's exact return values (xe_run_tx always
// returns XE_PASS), so block execution is unchanged; it snapshots cf/store.tl's
// cs_stat counters around each transaction and logs compact structured lines to
// the host's tf_log (intercepted by host/worker.js BlockProbe).

var txp_buf: [u8; 256];
var txp_dd: [u8; 20];
var txp_hx: [u8; 16] = "0123456789abcdef";
var txp_s0: [u64; 8];
var txp_t: u64;
var txp_in: u64;

@total fn txp_put(k: u64, c: u64) -> u64 {
    if k < 256 {
        txp_buf[k] = c & 255;
        return k + 1;
    }
    return k;
}

@total fn txp_dec(k: u64, v: u64) -> u64 {
    let n = 0;
    let x = v;
    while n < 20 fuel 20 {
        txp_dd[19 - n] = '0' + x % 10;
        n = n + 1;
        x = x / 10;
        if x == 0 {
            break;
        }
    }
    let j = 20 - n;
    let o = k;
    while j < 20 && o < 256 fuel 20 {
        txp_buf[o] = txp_dd[j];
        o = o + 1;
        j = j + 1;
    }
    return o;
}

@trusted("reads 20-byte sender address from imp_sender_at(k), which returns a 32-byte span") fn txp_hex20(k: u64, ptr: u64) -> u64 {
    let o = k;
    let i = 0;
    while i < 20 && o + 2 <= 256 fuel 20 {
        let b = load8(ptr + i);
        txp_buf[o] = txp_hx[(b >> 4) & 15];
        txp_buf[o + 1] = txp_hx[b & 15];
        o = o + 2;
        i = i + 1;
    }
    return o;
}

@total fn txp_sp_dec(k: u64, v: u64) -> u64 {
    return txp_dec(txp_put(k, ' '), v);
}

@total fn xe_init() -> u64 { return 0; }
@total fn xe_mode_bad() -> u64 { return 0; }
@total @span(a20, 20) fn xe_seed(a20: u64) -> u64 { return 0; }

@trusted("emits txs <n> via tf_log; returns 0 like xe_none.tl") fn xe_block_begin(t0: u64, n: u64, env: u64, ok: u64) -> u64 {
    txp_in = 0;
    let k = 0;
    k = txp_put(k, 't'); k = txp_put(k, 'x'); k = txp_put(k, 's');
    k = txp_sp_dec(k, n);
    if k > 256 { k = 256; }
    tf_log(bufaddr(txp_buf), k);
    return 0;
}

@trusted("snapshots cs_stat before tx k and emits txb <k> via tf_log; returns XE_PASS") fn xe_run_tx(k: u64, t: u64, env: u64) -> u64 {
    txp_t = t;
    txp_in = 1;
    txp_s0[0] = cs_stat(0);
    txp_s0[1] = cs_stat(1);
    txp_s0[2] = cs_stat(2);
    txp_s0[3] = cs_stat(3);
    txp_s0[4] = cs_stat(4);
    txp_s0[5] = cs_stat(17);
    txp_s0[6] = cs_stat(18);
    let o = 0;
    o = txp_put(o, 't'); o = txp_put(o, 'x'); o = txp_put(o, 'b');
    o = txp_sp_dec(o, k);
    if o > 256 { o = 256; }
    tf_log(bufaddr(txp_buf), o);
    return XE_PASS;
}

@trusted("emits txe line with exact cs_stat deltas after tx k finishes") fn xe_after(k: u64, s: u64) -> u64 {
    if txp_in == 0 {
        return 0;
    }
    txp_in = 0;
    let o = 0;
    o = txp_put(o, 't'); o = txp_put(o, 'x'); o = txp_put(o, 'e');
    o = txp_sp_dec(o, k);
    o = txp_sp_dec(o, if_success);
    o = txp_sp_dec(o, if_gas_used);
    let ty = dec_txl_type(txp_t);
    o = txp_sp_dec(o, ty);
    o = txp_put(o, ' ');
    if k < IMP_MAX_TX {
        o = txp_hex20(o, imp_sender_at(k));
    } else {
        o = txp_put(o, '0');
    }
    o = txp_sp_dec(o, wsub(cs_stat(0), txp_s0[0]));
    o = txp_sp_dec(o, wsub(cs_stat(1), txp_s0[1]));
    o = txp_sp_dec(o, wsub(cs_stat(2), txp_s0[2]));
    o = txp_sp_dec(o, wsub(cs_stat(3), txp_s0[3]));
    o = txp_sp_dec(o, wsub(cs_stat(4), txp_s0[4]));
    o = txp_sp_dec(o, wsub(cs_stat(17), txp_s0[5]));
    o = txp_sp_dec(o, wsub(cs_stat(18), txp_s0[6]));
    if o > 256 { o = 256; }
    tf_log(bufaddr(txp_buf), o);
    return 0;
}

@total fn xe_owns(k: u64) -> u64 { return 0; }
@total fn xe_leave() -> u64 { return 0; }
@total fn xe_summary() -> u64 { return 0; }
@total fn xe_hot_base() -> u64 { return 0; }
@total fn xe_hot_skip() -> u64 { return 0; }
@total fn xe_vfy_begin(hdr: u64) -> u64 { return 0; }
@total fn xe_vfy_end(e: u64) -> u64 { return 0; }
@total fn xe_vfy_lazy() -> u64 { return 0; }
@total fn xe_vfy_pf_skip() -> u64 { return 0; }
@total @span(out, 32) fn xe_rroot(out: u64) -> u64 { return 0; }
@total @span(d32, 32) fn xe_fin_note(d32: u64) -> u64 { return 0; }
@total @span(d32, 32) fn xe_fin_hx(d32: u64) -> u64 { return 0; }
@init @total fn xe_warm() -> u64 { return 0; }
@init @total fn x4_warm() -> u64 { return 0; }
@total @span(par, 32, cb, 20) fn xe_sv_begin(par: u64, ts_ms: Millis, bf: u64, gl: u64, cb: u64) -> u64 { return 0; }
@total @span(recs, n) fn xe_sv_chunk(recs: u64, n: u64, k: u64) -> u64 { return 0; }
@total fn xe_sv_end() -> u64 { return 18446744073709551615; }
@total fn xe_sv_abort() -> u64 { return 0; }
@total fn xe_sv_close(e: u64) -> u64 { return 0; }
