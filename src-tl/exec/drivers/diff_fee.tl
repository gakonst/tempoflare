// tl-exec differential, fee mode: dump.tl's fee hook in the build that links
// the node's handler.tl (tests/evm/diff.sh FEES=1; build list there). tx_run's
// Tempo seams tempo_tx_pre/post are handler.tl's, so a Tempo-fork case with
// fees moves them in pathUSD as the node does. This file sets up what
// hd_exec_tx sets before na_exec_tx for a non-0x76 tx: the block env record
// (coinbase, base fee), sender = fee payer, keychain off, and the fee token
// (hd_resolve_token's non-AA path for one call: the fee manager's stored
// user token, a TIP-20 transfer target that is a USD fee token, else pathUSD;
// T13+ falls back pathUSD -> OUSD by balance and rejects when neither covers
// the max fee), with setUserToken calls and DEX swaps through handler.tl's
// hd_fee_set_user / hd_fee_dex_in.
//
// handler.tl is not checked yet, so its hd_* API and globals are reached
// through the one-line @trusted forwarders below; the rest of this file checks.
const DF_ENV = 264;  // BE_SIZE + 64
var df_env: u64;
var df_b: u64;

fn df_init() -> u64 {
    if df_env != 0 {
        return 0;
    }
    df_env = rt_alloc(DF_ENV);
    df_b = rt_alloc(64);
    return 0;
}

@span(return, DF_ENV) fn df_e() -> u64 {
    if df_env == 0 { rt_fatal(93); return 0; }
    return df_env;
}

@span(return, 64) fn df_bp() -> u64 {
    if df_b == 0 { rt_fatal(93); return 0; }
    return df_b;
}

@trusted("dp_txw is the 32 * TX_N-byte block dp_init allocates (its only assignment); halts on 0") @span(return, 32 * TX_N) fn df_tx() -> u64 { if dp_txw == 0 { rt_fatal(93); return 0; } return dp_txw; }
@trusted("tz_data is the TZ_DATACAP-byte buffer tz_init allocates (its only assignment); halts on 0") @span(return, TZ_DATACAP) fn df_data() -> u64 { if tz_data == 0 { rt_fatal(93); return 0; } return tz_data; }

@trusted("handler.tl's tx globals, not checked yet: block env e (BE_SIZE bytes), no fee log, keychain off, no unsupported route, sender = fee payer = address word w") @span(e, BE_SIZE, w, 32) fn df_hd_tx(e: u64, w: u64) -> u64 { hd_env = e; hd_fee_log = 0; hd_kc_on = 0; hd_nunsup = 0; df_addr20(hd_fee_payer, w); hd_sender = hd_fee_payer; return 0; }
@trusted("handler.tl's hd_fee_set_user, not checked yet: the 32-byte to (none when h is 0, a create) and n calldata bytes at data") @span(to, 32, data, n) fn df_hd_set_user(h: u64, to: u64, data: u64, n: u64) -> u64 { if h == 0 { return hd_fee_set_user(0, 0, data, n); } return hd_fee_set_user(1, to, data, n); }
@total @span(to, 32, data, n) fn df_hd_dex_in(h: u64, to: u64, data: u64, n: u64) -> u64 { if h == 0 { return hd_fee_dex_in(0, data, n); } return hd_fee_dex_in(to, data, n); }
@span(return, 32) fn df_hd_tw(k: u64) -> u64 { if k >= 24 { rt_fatal(93); return 0; } return hd_tw(k); }
@trusted("handler.tl's hd_map, not checked yet: mapping slot of the 20-byte fee payer at base slot into the 32 bytes at k") @span(k, 32) fn df_hd_map_payer(k: u64, slot: u64) -> u64 { return hd_map(k, hd_fee_payer, 20, slot); }
@trusted("handler.tl's hd_fsload, not checked yet: slot k of fee contract t (0 fee manager, 1 pathUSD, 2 OUSD) into the 32 bytes at v") @span(k, 32, v, 32) fn df_hd_fsload(t: u64, k: u64, v: u64) -> u64 { if t == 0 { return hd_fsload(hd_a_fm, k, v); } if t == 1 { return hd_fsload(hd_a_path, k, v); } return hd_fsload(hd_a_ousd, k, v); }
@trusted("handler.tl's hd_fee_token, not checked yet: copies the 20-byte token at a20 when t is 0, else fee contract t (1 pathUSD, else OUSD)") @span(a20, 20) fn df_hd_set_token(a20: u64, t: u64) -> u64 { if t == 0 { return hd_copy(hd_fee_token, a20, 20); } if t == 1 { return hd_copy(hd_fee_token, hd_a_path, 20); } return hd_copy(hd_fee_token, hd_a_ousd, 20); }

// 20 big-endian bytes of address WORD w at dst.
@span(dst, 20) fn df_addr20(dst: u64, w: u64) -> u64 {
    let b = df_bp();
    w_to_be(b, 0, w);
    ex_copy_s(dst, b + 12, 20);
    return 0;
}

// the 4-byte selector of n calldata bytes at data (0 when n < 4)
@span(data, n) fn df_sel(data: u64, n: u64) -> u64 {
    if n < 4 {
        return 0;
    }
    return (span_ld8(data, n, 0) << 24) | (span_ld8(data, n, 1) << 16) | (span_ld8(data, n, 2) << 8) | span_ld8(data, n, 3);
}

fn dp_fee_before() -> u64 {
    if fork_is(dp_tempo, Fork.None) {
        return 0;
    }
    df_init();
    hd_init();
    hd_fp_init();
    let fk = tz_fork;
    if fk >= 4294967296 {
        return TxErr.Funds;
    }
    gas_set_fork(fk, tz_tempo);  // as tx_run will: the resolution reads gas_tempo
    let e = df_e();
    ex_zero_s(e, BE_SIZE);
    df_addr20(e + BE_COINBASE, dp_env + 32 * ENV_COINBASE);
    store64(e + BE_NUMBER, w_low64(dp_env + 32 * ENV_NUMBER));
    store64(e + BE_TIMESTAMP, w_low64(dp_env + 32 * ENV_TIMESTAMP));
    store64(e + BE_GAS_LIMIT, w_low64(dp_env + 32 * ENV_GASLIMIT));
    store64(e + BE_BASE_FEE, w_low64(dp_env + 32 * ENV_BASEFEE));
    store64(e + BE_CHAIN_ID, 1);
    df_hd_tx(e, df_tx() + 32 * TX_SENDER);
    // max fee: gas limit * (max fee per gas, else gas price), scaled up
    let tw = df_tx();
    let maxw = w_new();
    let gl = w_low64(tw + 32 * TX_GASLIMIT);
    if w_le64(tw + 32 * TX_TYPE, 1) {
        hd_spend(maxw, gl, tw + 32 * TX_GASPRICE);
    } else {
        hd_spend(maxw, gl, tw + 32 * TX_MAX_FEE);
    }
    let r = df_resolve(maxw);
    if r != 0 {
        return r;
    }
    // the rest of resolve_fee_context, as hd_exec_tx runs it: TIP-20 USD fee
    // token and balance >= max fee (not only the effective-price collection)
    if hd_fee_check(maxw) != IfRes.Ok {
        return TxErr.Funds;
    }
    return 0;
}

@total fn w_le64(a: u64, v: u64) -> u64 {
    return w_fits64(a) && w_low64(a) <= v;
}

// v[0..32] == 0
@span(v, 32) fn df_zero32(v: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        if span_ld8(v, 32, i) != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

fn df_resolve(maxw: u64) -> u64 {
    hd_fr_n = 0;
    let to = rt_alloc(32);
    let hasto = w_is_zero(dp_txw + 32 * TX_IS_CREATE);
    if hasto {
        df_addr20(to, dp_txw + 32 * TX_TO);
    }
    if df_hd_set_user(hasto, to, df_data(), tz_dlen) {
        return 0;
    }
    // stored user preference
    let k = df_hd_tw(13);
    df_hd_map_payer(k, HD_FM_USER);
    let v = df_hd_tw(14);
    df_hd_fsload(0, k, v);        // tempo_tx_pre reads it again in the journal
    if df_zero32(v) == 0 {
        df_hd_set_token(v + 12, 0);
        return 0;
    }
    // a TIP-20 transfer / transferWithMemo (pre-T7 also 0x940a4e45) call
    if hasto {
        let s = df_sel(df_data(), tz_dlen);
        let ok = s == 0xa9059cbb || s == 0x95777d59;
        if tempo_before(Fork.T7) && s == 0x940a4e45 {
            ok = 1;
        }
        if ok {
            let vt = hd_valid_fee_token(to);
            if vt == 2 {
                return TxErr.Funds;
            }
            if vt == 1 {
                df_hd_set_token(to, 0);
                return 0;
            }
        }
    }
    let dx = df_hd_dex_in(hasto, to, df_data(), tz_dlen);
    if dx == 2 {
        return TxErr.Funds;
    }
    if dx == 1 {
        return 0;
    }
    if tempo_before(Fork.T13) || w_is_zero(maxw) {
        df_hd_set_token(to, 1);
        return 0;
    }
    let bw = df_hd_tw(15);
    df_hd_map_payer(k, HD_T20_BALANCES);
    df_hd_fsload(1, k, v);
    w_from_be(bw, v, 0, 32);
    if w_lt(bw, maxw) == 0 {
        df_hd_set_token(to, 1);
        return 0;
    }
    df_hd_fsload(2, k, v);
    w_from_be(bw, v, 0, 32);
    if w_lt(bw, maxw) == 0 {
        df_hd_set_token(to, 2);
        return 0;
    }
    return TxErr.Funds;
}

// The fee Transfer(payer, fee manager, actual) log handler.tl appends to
// the receipt (hd_logs_build) after the tx's own logs.
fn dp_fee_logs() -> u64 {
    if fork_is(dp_tempo, Fork.None) {
        return 0;
    }
    return hd_fee_log;
}

// The same actual fields and order as handler.tl's hd_logs_build, copied
// from its initialized fixed-size buffers; no reference-derived log data.
@trusted("handler.tl is not checked yet: hd_init allocates the 20/32/20/20/32-byte fee buffers; hd_logs_build reads these same fields when hd_fee_log == 1; destination is 124 bytes") @span(dst, 124) fn df_hd_fee_fields(dst: u64) -> u64 {
    hd_copy(dst, hd_fee_token, 20);
    hd_copy(dst + 20, hd_topic, 32);
    hd_copy(dst + 52, hd_fee_payer, 20);
    hd_copy(dst + 72, hd_a_fm, 20);
    hd_copy(dst + 92, hd_fee_amt, 32);
    return 0;
}

fn dp_fee_dump_logs() -> u64 {
    if dp_fee_logs() == 0 {
        return 0;
    }
    let f = rt_alloc(124);
    df_hd_fee_fields(f);
    put_s('l', 'o', 'g', ' ');
    dp_log_hex(f, 20);
    put(' ');
    dp_log_hex(f + 20, 32);
    put(' ');
    dp_log_address_topic(f + 52);
    put(' ');
    dp_log_address_topic(f + 72);
    put_s(' ', ':', ' ', 0);
    dp_log_hex(f + 92, 32);
    put('\n');
    return 0;
}
