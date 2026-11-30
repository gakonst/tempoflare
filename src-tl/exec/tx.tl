// tl-exec tx.tl: one transaction against the state (abi.tl's tx contract).
// Validation happens before any state change, so an invalid transaction
// leaves the state untouched; then buy gas, bump the nonce, warm the
// EIP-2929 set, execute, refund (capped), pay the priority fee to the
// coinbase and finalize (EIP-6780 deletions, EIP-161 touched-empty).

@deterministic;

const TZ_DATACAP = 16777216;
const TZ_MAXAL = 65536;    // Tempo's 30M tx cap (T7+) / 2400 per address = 12500; Ethereum forks without a cap up to 157M gas
const TZ_MAXKEYS = 65536;
const TZ_M32 = 4294967295;
const TZ_MAXAUTH = 16384;  // Tempo's 30M tx cap / 25000 per tuple = 1200; Ethereum forks without a cap up to 409M gas

var tz_inited: u64;
@range(140737488355328) var tz_w: u64;          // TX_N words
@range(140737488355328) var tz_data: u64;
@range(16777216) var tz_dlen: u64;       // at most TZ_DATACAP
@range(140737488355328) var tz_al: u64;         // access list address words
@range(65536) var tz_nal: u64;          // at most TZ_MAXAL
@range(140737488355328) var tz_keys: u64;       // key words
@range(65536) var tz_keyj: [u64; TZ_MAXKEYS];   // access list indexes, below TZ_MAXAL
@range(65536) var tz_nkeys: u64;        // at most TZ_MAXKEYS
var tz_fork: u64;
@range(140737488355328) var tz_t: u64;          // scratch words
var tz_tempo: Fork;     // Fork.None for Ethereum
@range(140737488355328) var tz_auth: u64;       // EIP-7702 authorizations: 6 words each (chain, address, nonce, y, r, s)
@range(16384) var tz_nauth: u64;        // at most TZ_MAXAUTH
@range(140737488355328) var tz_ab: u64;         // 128 bytes: authorization signing message
var tz_gas_used: Gas;   // of the last applied transaction
var tz_status: u64;     // frame status of the last applied transaction
var tz_refund: Gas;     // gas refund applied to the last transaction (after the cap)
// 1: an eth_call / eth_estimateGas simulation (reth prepare_call_env,
// node/rpc_call.tl): no block gas limit, transaction gas cap, base fee or
// EIP-3607 sender-code checks.
var tz_rpc: u64;
// 1: validation only (node/rpc_pool.tl's admission): tx_run returns once
// every check before the apply passed, without running the transaction.
var tz_vonly: u64;

const TZ_TOP = 140737488355328;   // 2^47: every arena block lies below it

// Authorization j's six words (chain, address, nonce, y, r, s).
@trusted("tz_auth is 0 or tz_init's rt_alloc(32 * 6 * TZ_MAXAUTH) (its only assignment), so for j < TZ_MAXAUTH the 192 bytes at tz_auth + 192 * j lie inside; halts on 0") @pre(j < TZ_MAXAUTH) @span(return, 192) fn tz_authj(j: u64) -> u64 {
    if tz_auth == 0 { rt_fatal(99); return 0; }
    return tz_auth + 192 * j;
}

fn tz_init() -> u64 {
    if tz_inited == 1 {
        return 0;
    }
    tz_inited = 1;
    sx_init();
    ev_init();
    let w = rt_alloc(32 * TX_N);
    let d = rt_alloc(TZ_DATACAP);
    let al = rt_alloc(32 * TZ_MAXAL);
    let ks = rt_alloc(32 * TZ_MAXKEYS);
    let t = rt_alloc(32 * 16);
    let au = rt_alloc(32 * 6 * TZ_MAXAUTH);
    let ab = rt_alloc(128);
    if w >= TZ_TOP { rt_fatal(99); return 0; }
    if d >= TZ_TOP { rt_fatal(99); return 0; }
    if al >= TZ_TOP { rt_fatal(99); return 0; }
    if ks >= TZ_TOP { rt_fatal(99); return 0; }
    if t >= TZ_TOP { rt_fatal(99); return 0; }
    if au >= TZ_TOP { rt_fatal(99); return 0; }
    if ab >= TZ_TOP { rt_fatal(99); return 0; }
    tz_w = w;
    tz_data = d;
    tz_al = al;
    tz_keys = ks;
    tz_t = t;
    tz_auth = au;
    tz_ab = ab;
    w_set64(ev_env + 32 * ENV_CHAINID, 1);
    return 0;
}

@trusted("tz_t is 0 or the 32 * 16-byte block tz_init made (its only assignment); k < 16 checked; halts otherwise") @span(return, 32) @pre(k < 16) fn tz_tw(k: u64) -> u64 {
    if tz_t == 0 || k >= 16 { rt_fatal(99); return 0; }
    return tz_t + 32 * k;
}

// Scratch words k and k + 1 as one 64-byte block.
@trusted("tz_t is 0 or the 32 * 16-byte block tz_init made (its only assignment); k < 15 checked; halts otherwise") @span(return, 64) @pre(k < 15) fn tz_tw2(k: u64) -> u64 {
    if tz_t == 0 || k >= 15 { rt_fatal(99); return 0; }
    return tz_t + 32 * k;
}

@trusted("tz_ab is 0 or the 128-byte block tz_init made (its only assignment); halts on 0") @span(return, 128) fn tz_abp() -> u64 {
    if tz_ab == 0 { rt_fatal(99); return 0; }
    return tz_ab;
}

@trusted("tz_data is 0 or the TZ_DATACAP-byte block tz_init made (its only assignment); n <= TZ_DATACAP checked; halts otherwise") @span(return, n) fn tz_datawin(n: u64) -> u64 {
    if n > TZ_DATACAP || tz_data == 0 { rt_fatal(99); return 0; }
    return tz_data;
}

@trusted("tz_data is 0 or the TZ_DATACAP-byte block tz_init made (its only assignment); halts on 0") @span(return, TZ_DATACAP) fn tz_datap() -> u64 {
    if tz_data == 0 { rt_fatal(99); return 0; }
    return tz_data;
}

@halts("unreviewed") fn env_set(k: u64, w: u64) -> u64 {
    if k >= ENV_N { rt_fatal(99); return 0; }
    w_copy(ev_env + 32 * k, w);
    return 0;
}

@total fn tx_reset() -> u64 {
    let i = 0;
    while i < TX_N fuel 64 {
        w_zero(tz_w + 32 * i);
        i = i + 1;
    }
    tz_dlen = 0;
    tz_nal = 0;
    tz_nkeys = 0;
    tz_nauth = 0;
    ev_nblobs = 0;
    return 0;
}

@halts("unreviewed") fn tx_set(k: u64, w: u64) -> u64 {
    if k >= TX_N { rt_fatal(99); return 0; }
    w_copy(tz_w + 32 * k, w);
    return 0;
}

@total fn tx_set_data(buf: u64, off: u64, n: u64) -> u64 {
    if n > TZ_DATACAP {
        evm_unsupported = 1;
        return 0;
    }
    ev_move(tz_data, wadd(buf, off), n);
    tz_dlen = n;
    return 0;
}

@total fn tx_add_access(w: u64) -> u64 {
    let j = tz_nal;
    if j >= TZ_MAXAL {
        evm_unsupported = 41;
        return j;
    }
    w_copy(tz_al + 32 * j, w);
    tz_nal = j + 1;
    return j;
}

@total fn tx_add_access_key(j: u64, w: u64) -> u64 {
    let k = tz_nkeys;
    if k >= TZ_MAXKEYS || j >= TZ_MAXAL {
        evm_unsupported = 41;
        return 0;
    }
    w_copy(tz_keys + 32 * k, w);
    tz_keyj[k] = j;
    tz_nkeys = k + 1;
    return 0;
}

@total fn tx_add_blob_hash(w: u64) -> u64 {
    let n = ev_nblobs;
    if n < 64 {
        w_copy(ev_blobs + 32 * n, w);
        ev_nblobs = n + 1;
    }
    return 0;
}

@total fn tx_set_fork(f: u64) -> u64 {
    tz_fork = f;
    return 0;
}

// Tempo hardfork (Fork); Tempo forks run on Osaka (tx_set_fork(FORK_OSAKA)).
@total fn tx_set_tempo(t: Fork) -> u64 {
    tz_tempo = t;
    return 0;
}

// EIP-7702 authorization tuple (chain_id, address, nonce, y_parity, r, s),
// each a word. Returns its index.
@total fn tx_add_auth(chain: u64, addr: u64, nonce: u64, y: u64, r: u64, s: u64) -> u64 {
    let j = tz_nauth;
    if j >= TZ_MAXAUTH {
        evm_unsupported = 40;
        return j;
    }
    let a = tz_auth + 192 * j;
    w_copy(a, chain);
    w_copy(a + 32, addr);
    w_copy(a + 64, nonce);
    w_copy(a + 96, y);
    w_copy(a + 128, r);
    w_copy(a + 160, s);
    tz_nauth = j + 1;
    return j;
}

// RLP of word w as an integer at tz_ab[p..]; returns the new end (at most
// p + 33).
@pre(p <= 64) fn tz_rlp_word(p: u64, w: u64) -> u64 {
    let n = w_bytelen(w);
    if n == 0 {
        span_st8(tz_abp(), 128, p, 0x80);
        return p + 1;
    }
    if n > 32 { rt_fatal(99); return 0; }
    let t = tz_tw(14);
    w_to_be(t, 0, w);
    let last = span_ld8(t, 32, 31) & 255;
    if n == 1 && last < 0x80 {
        span_st8(tz_abp(), 128, p, last);
        return p + 1;
    }
    span_st8(tz_abp(), 128, p, 0x80 + n);
    ev_move(tz_ab + p + 1, tz_t + 32 * 14 + 32 - n, n);
    return p + 1 + n;
}

// Signing hash keccak(0x05 || rlp([chain_id, address, nonce])) of
// authorization j into ec_in[0..32] (EIP-7702 MAGIC = 0x05).
@pre(j < TZ_MAXAUTH) fn tz_auth_hash(j: u64) -> u64 {
    let a = tz_auth + 192 * j;
    let p = tz_rlp_word(3, tz_authj(j));   // 3: room for 0x05 and a long list header
    if p > 36 { rt_fatal(99); return 0; }
    span_st8(tz_abp(), 128, p, 0x94);
    w_to_be(tz_tw(15), 0, a + 32);
    ev_move(tz_ab + p + 1, tz_t + 32 * 15 + 12, 20);
    p = p + 21;
    p = tz_rlp_word(p, tz_authj(j) + 64);
    if p < 3 || p > 90 { rt_fatal(99); return 0; }
    let len = p - 3;
    let d = tz_tw(15);
    if len < 56 {
        span_st8(tz_abp(), 128, 2, 0xc0 + len);
        span_st8(tz_abp(), 128, 1, 0x05);
        keccak256(tz_ab + 1, p - 1, d);
    } else {
        span_st8(tz_abp(), 128, 1, 0xf8);
        span_st8(tz_abp(), 128, 2, len);
        span_st8(tz_abp(), 128, 0, 0x05);
        keccak256(tz_ab, p, d);
    }
    let i = 0;
    while i < 32 fuel 32 {
        ec_in[i] = span_ld8(d, 32, i) & 255;
        i = i + 1;
    }
    return 0;
}

// Applies EIP-7702 authorizations (after the sender's nonce bump, before
// execution). Invalid tuples are skipped. Each valid one warms the
// authority, sets its code to 0xef0100 || address (cleared for the zero
// address), bumps its nonce and refunds GP_AUTH_REFUND when the authority
// already existed. Returns the number applied.
@unspecced("bumps sx_nonce of each authority through sx_set_nonce: no g[x] clause yet (its index or value is no parameter, or a call or loop ends the cell fact)") fn tz_apply_auths() -> u64 {
    let applied = 0;
    let half = tz_tw(9);
    span_st64(half, 4, 0, 0xDFE92F46681B20A0);
    span_st64(half, 4, 1, 0x5D576E7357A4501D);
    span_st64(half, 4, 2, 18446744073709551615);
    span_st64(half, 4, 3, 0x7FFFFFFFFFFFFFFF);
    let na = tz_nauth;
    if na > TZ_MAXAUTH { rt_fatal(99); return 0; }
    let j = 0;
    while j < na fuel TZ_MAXAUTH {
        let a = tz_auth + 192 * j;
        let ok = 1;
        if w_is_zero(a) == 0 && w_eq(a, ev_env + 32 * ENV_CHAINID) == 0 {
            ok = 0;
        }
        if ok == 1 && (w_fits64(a + 64) == 0 || w_low64(a + 64) == 18446744073709551615) {
            ok = 0;
        }
        if ok == 1 && (w_fits64(a + 96) == 0 || w_low64(a + 96) > 1 || w_gt(a + 160, half)) {
            ok = 0;
        }
        let auth = 0;
        if ok == 1 {
            tz_auth_hash(j);
            w_to_be(tz_tw(12), 0, a + 128);
            w_to_be(tz_tw(13), 0, a + 160);
            // r || s: 64 bytes in scratch slots 12 and 13.
            let i = 0;
            while i < 64 fuel 64 {
                ec_in[32 + i] = span_ld8(tz_tw2(12), 64, i) & 255;
                i = i + 1;
            }
            if ecrecover_address(w_low64(a + 96)) == 0 {
                ok = 0;
            } else {
                let aw = tz_tw(8);
                w_zero(aw);
                let k = 0;
                while k < 20 fuel 20 {
                    span_st8(tz_abp(), 128, k, ec_addr[k]);
                    k = k + 1;
                }
                w_from_be(aw, tz_ab, 0, 20);
                auth = sx_slot(aw);
            }
        }
        if auth >= SX_MAXA { rt_fatal(99); return 0; }
        if ok == 1 {
            sx_warm_acct(auth);
            if sx_clen[auth] != 0 && ev_delegate(auth) == 0 {
                ok = 0;
            } else if sx_nonce[auth] != w_low64(a + 64) {
                ok = 0;
            }
        }
        if ok == 1 {
            if sx_live[auth] == 1 {
                sx_refund_add(gp(GP_AUTH_REFUND));
            }
            if w_is_zero(a + 32) {
                sx_set_code(auth, tz_abp(), 0);
            } else {
                span_st8(tz_abp(), 128, 0, 0xef);
                span_st8(tz_abp(), 128, 1, 0x01);
                span_st8(tz_abp(), 128, 2, 0x00);
                w_to_be(tz_tw(15), 0, a + 32);
                ev_move(tz_ab + 3, tz_t + 32 * 15 + 12, 20);
                let cb = sx_halloc(23);      // sx_set_code keeps the pointer
                ev_move(cb, tz_ab, 23);
                sx_set_code(auth, cb, 23);
            }
            sx_make_live(auth);
            sx_touch_j(auth);
            let nn = sx_nonce[auth];
            if nn >= 18446744073709551615 { rt_fatal(99); return 0; }
            sx_set_nonce(auth, nn + 1);
            applied = wadd(applied, 1);   // no wrap: at most na
        }
        j = j + 1;
    }
    return applied;
}

// EIP-7918 (Osaka) next block's excess blob gas: when the reserve price
// BLOB_BASE_COST * base_fee exceeds the blob fee of the parent's excess,
// excess grows by blob_gas_used * (max - target) / max instead of shrinking.
// alloy-eips 2.5.0 eip7840.rs:132 next_block_excess_blob_gas_osaka; before
// Osaka the EIP-4844 rule (excess + used - target, floored at 0).
fn tz_next_excess_blob_gas(fork: u64, excess: u64, used: u64, basefee: u64) -> Gas {
    let target = 6 * 131072;
    let frac = 5007716;
    if fork == FORK_CANCUN {
        target = 3 * 131072;
        frac = 3338477;
    }
    let s = wadd(excess, used);
    if s < excess { rt_fatal(99); return 0; }   // excess + used overflows
    if s < target {
        return 0;
    }
    if fork >= FORK_OSAKA {
        let f = tz_tw(6);
        let rhs = tz_tw(7);
        let l = tz_tw(8);
        tz_blob_fee(f, excess, frac);
        tz_mul64(rhs, f, 131072);
        w_set64(l, 8192);            // BLOB_BASE_COST
        tz_mul64(l, l, basefee);
        if w_gt(l, rhs) {
            if used > 6148914691236517205 { rt_fatal(99); return 0; }   // used * 3 overflows
            let r = wadd(excess, used * (9 - 6) / 9);
            if r < excess { rt_fatal(99); return 0; }
            return r;
        }
    }
    return s - target;
}

@trusted("tz_w is 0 or the 32 * TX_N-byte block tz_init made (its only assignment); k < TX_N checked; halts otherwise") @span(return, 32) @pre(k < TX_N) fn tz_f(k: u64) -> u64 {
    if tz_w == 0 || k >= TX_N { rt_fatal(99); return 0; }
    return tz_w + 32 * k;
}

// d = a * m (m a u64); returns 1 when the product overflows 256 bits.
@span(d, 32, a, 32) fn tz_mul64(d: u64, a: u64, m: u64) -> u64 {
    let ml = m & TZ_M32;
    let mh = m >> 32;
    let carry = 0;
    let k = 0;
    while k < 4 fuel 4 {
        let x = span_ld64(a, 4, k);
        let xl = x & TZ_M32;
        let xh = x >> 32;
        let ll = xl * ml;
        let lh = xl * mh;
        let hl = xh * ml;
        let hh = xh * mh;
        let mid = (ll >> 32) + (lh & TZ_M32) + (hl & TZ_M32);
        let lo = (ll & TZ_M32) | ((mid & TZ_M32) << 32);
        let hi = hh + (lh >> 32) + (hl >> 32) + (mid >> 32);
        let lo2 = wadd(lo, carry);
        if lo2 < lo {
            hi = wadd(hi, 1);    // no wrap: x * m + carry < 2^128
        }
        span_st64(d, 4, k, lo2);
        carry = hi;
        k = k + 1;
    }
    return carry != 0;
}

// d = a + b; returns the carry out of 256 bits.
@total fn tz_addc(d: u64, a: u64, b: u64) -> u64 {
    return w_add_c(d, a, b);
}

// EIP-4844 fake_exponential(1, excess, fraction) into d.
fn tz_blob_fee(d: u64, excess: u64, frac: u64) -> u64 {
    let acc = tz_tw(10);
    let outw = tz_tw(11);
    let num = tz_tw(12);
    let den = tz_tw(13);
    w_set64(acc, frac);
    w_zero(outw);
    w_set64(num, excess);
    let c = 0;
    while c < 1000000 fuel 1000000 {
        if w_is_zero(acc) != 0 {
            break;
        }
        let i = c + 1;
        w_add(outw, outw, acc);
        w_mul(acc, acc, num);
        if mulhi(frac, i) != 0 { rt_fatal(99); return 0; }   // frac * i overflows
        w_set64(den, wmul(frac, i));
        w_div(acc, acc, den);
        c = c + 1;
    }
    if w_is_zero(acc) == 0 { rt_fatal(99); return 0; }   // out of fuel
    w_set64(den, frac);
    w_div(d, outw, den);
    return 0;
}

@total fn tz_is_precompile_addr(w: u64) -> u64 {
    if w_fits64(w) == 0 {
        return 0;
    }
    return pc_is_precompile(w_low64(w), tp_pc_fork(tz_fork));
}

// a + g * n, halting where the trapping arithmetic it replaces would.
fn tz_madd(a: u64, g: u64, n: u64) -> u64 {
    if mulhi(g, n) != 0 { rt_fatal(99); return 0; }
    let s = wadd(a, wmul(g, n));
    if s < a { rt_fatal(99); return 0; }
    return s;
}

// Calls into files not checked yet, each forwarding as is.
// The embedder's fee hooks: node handler.tl, the SPF's zhandler.tl or
// exec's tempo_iface_stub.tl.
@total fn tz_tempo_tx_pre(chain: ChainOk, sender: u64, gl: Gas) -> u64 {
    if chain == 0 {
        return 1;
    }
    return tempo_tx_pre(chain, sender, gl);
}

// chain (a ghost parameter, erased): fees are settled only on a path that
// holds tz_chain_ok's check, as tz_tempo_tx_pre collects them.
@total @ghost(chain) fn tz_tempo_tx_post(sender: u64, used: Gas, gl: Gas, chain: ChainOk) -> u64 {
    return tempo_tx_post(sender, used, gl);
}

// Type-state (tl0c/units.tl): a transaction is applied only with these.
sealed TxValid = tx_run;
sealed ChainOk = tz_chain_ok;

// validate_chain_id (evm2 ethereum/mod.rs:367, TX_CHAIN_ID_CHECK): a typed
// or EIP-155 legacy tx must name this chain; a pre-EIP-155 legacy tx names
// none. Simulations (tz_rpc) skip it. 1: it passes, 0: TxErr.Other.
@total fn tz_chain_ok() -> ChainOk {
    if tz_rpc == 0 && w_low64(tz_f(TX_HAS_CHAIN)) == 1 && w_eq(tz_f(TX_CHAIN), ev_env + 32 * ENV_CHAINID) == 0 {
        return 0;
    }
    return 1;
}

fn tx_run() -> TxErr {
    let fork = tz_fork;
    if fork >= 4294967296 { rt_fatal(99); return TxErr.None; }
    gas_set_fork(fork, tz_tempo);
    ev_fork = tz_fork;
    ev_logs = 0;
    let tempo = fork_isnt(tz_tempo, Fork.None);
    let ty = w_low64(tz_f(TX_TYPE));
    if ty > 4 || (ty == 4 && tz_fork < FORK_PRAGUE) {
        return TxErr.Type;
    }
    if tempo && ty == 3 {
        return TxErr.Type;           // Tempo registers types 0, 1, 2, 4 (handler/config.rs:571) and 0x76
    }
    // validate_chain_id (evm2 ethereum/mod.rs:367, TX_CHAIN_ID_CHECK): a
    // typed or EIP-155 legacy tx must name this chain; a pre-EIP-155 legacy
    // tx names none. Simulations (tz_rpc) skip it.
    let chain = tz_chain_ok();
    if chain == 0 {
        return TxErr.Other;
    }
    // Tempo has no native value (handler/config.rs:562 validate_no_native_value,
    // in every prepare_* before any state access).
    if tempo && w_is_zero(tz_f(TX_VALUE)) == 0 {
        return TxErr.Other;
    }
    let is_create = w_low64(tz_f(TX_IS_CREATE)) == 1;
    if ty == 4 && (is_create || tz_nauth == 0) {
        return TxErr.Other;          // EIP-7702: a call with a non-empty authorization list
    }
    // gas limit
    if w_fits64(tz_f(TX_GASLIMIT)) == 0 {
        return TxErr.Gaslimit;
    }
    let gl = w_low64(tz_f(TX_GASLIMIT));
    if tz_rpc == 0 && w_lt(ev_env + 32 * ENV_GASLIMIT, tz_f(TX_GASLIMIT)) {
        return TxErr.Gaslimit;
    }
    if tz_rpc == 0 && gp(GP_TX_GAS_CAP) != 0 && gl > gp(GP_TX_GAS_CAP) {
        return TxErr.Gaslimit;
    }
    // fees
    let basefee = ev_env + 32 * ENV_BASEFEE;
    let maxfee = tz_tw(0);
    if ty >= 2 {
        if w_gt(tz_f(TX_MAX_PRIORITY), tz_f(TX_MAX_FEE)) {
            return TxErr.Fee;
        }
        if tz_rpc == 0 && w_lt(tz_f(TX_MAX_FEE), basefee) {
            return TxErr.Fee;
        }
        w_copy(maxfee, tz_f(TX_MAX_FEE));
        let t = tz_tw(1);
        if tz_addc(t, basefee, tz_f(TX_MAX_PRIORITY)) == 0 && w_lt(t, maxfee) {
            w_copy(ev_price, t);
        } else {
            w_copy(ev_price, maxfee);
        }
    } else {
        if tz_rpc == 0 && w_lt(tz_f(TX_GASPRICE), basefee) {
            return TxErr.Fee;
        }
        w_copy(maxfee, tz_f(TX_GASPRICE));
        w_copy(ev_price, maxfee);
    }
    // sender and nonce
    let sender = sx_slot(tz_f(TX_SENDER));
    if sender >= SX_MAXA { rt_fatal(99); return TxErr.None; }
    let nonce = sx_nonce[sender];
    if w_fits64(tz_f(TX_NONCE)) == 0 || w_low64(tz_f(TX_NONCE)) != nonce {
        return TxErr.Nonce;
    }
    if nonce >= 18446744073709551615 {
        return TxErr.Nonce;
    }
    // T14+ root-key retirement (configurable_account/mod.rs:414 via
    // config.rs:226 adjust_intrinsic_gas): a registered configurable
    // account's primitive key no longer signs; charges no gas for the sender.
    if tempo && tp_root_key_retired(sender) {
        return TxErr.Other;
    }
    if tz_rpc == 0 && sx_clen[sender] != 0 && ev_delegate(sender) == 0 {
        return TxErr.SenderCode;
    }
    // intrinsic gas
    if is_create && tz_dlen > gp(GP_MAX_INITCODE) {
        return TxErr.Initcode;
    }
    let dlen = tz_dlen;
    let zeros = 0;
    let i = 0;
    while i < dlen fuel TZ_DATACAP {
        if span_ld8(tz_datap(), TZ_DATACAP, i) == 0 {
            zeros = wadd(zeros, 1);      // no wrap: at most dlen
        }
        i = i + 1;
    }
    if zeros > dlen { rt_fatal(99); return TxErr.None; }
    let nonzero = dlen - zeros;
    let intr = tz_madd(tz_madd(gp(GP_TX), gp(GP_TX_DATA_ZERO), zeros), gp(GP_TX_DATA_NONZERO), nonzero);
    if is_create {
        intr = tz_madd(tz_madd(intr, gp(GP_TX_CREATE), 1), gp(GP_INITCODE_WORD), ev_words(dlen));
    }
    intr = tz_madd(tz_madd(intr, gp(GP_TX_ACCESS_ADDR), tz_nal), gp(GP_TX_ACCESS_KEY), tz_nkeys);
    intr = tz_madd(intr, gp(GP_AUTH_EMPTY), tz_nauth);
    // TIP-1000 (T1+, non-AA txs): NEW_ACCOUNT_COST per would-be new account:
    // the sender when its nonce is 0, and each authorization with nonce 0
    // (tempo crates/evm/src/handler/config.rs adjust_intrinsic_gas). The T14
    // configurable-account validation gas is 0 for non-AA txs on L1 (see
    // tempo.tl tp_root_key_retired); initial_state_gas is 0 too: Tempo
    // builds its version with EIP-8037 off (config.rs:159 version(.., false),
    // hardfork/src/gas_params.rs:57), so NewAccountState keeps Osaka's 0.
    if tempo && fork_at(tz_tempo, Fork.T1) {
        let newacc = 0;
        if nonce == 0 {
            newacc = 1;
        }
        let na = tz_nauth;
        if na > TZ_MAXAUTH { rt_fatal(99); return TxErr.None; }
        let ja = 0;
        while ja < na fuel TZ_MAXAUTH {
            if w_is_zero(tz_auth + 192 * ja + 64) {
                newacc = wadd(newacc, 1);    // no wrap: at most na + 1
            }
            ja = ja + 1;
        }
        intr = tz_madd(intr, gp(GP_NEW_ACCOUNT), newacc);
    }
    let floor = 0;
    if gp(GP_TX_FLOOR_PER_TOKEN) != 0 {
        floor = tz_madd(gp(GP_TX), gp(GP_TX_FLOOR_PER_TOKEN), zeros + 4 * nonzero);
    }
    if gl < intr || gl < floor {
        return TxErr.IntrinsicGas;
    }
    // blobs
    let blobgas = 0;
    if tp_blobfee_fixed == 0 {
        w_zero(ev_blobfee);
    }
    let frac = 3338477;
    let maxblobs = 6;
    if tz_fork >= FORK_PRAGUE {
        frac = 5007716;
        maxblobs = 9;
    }
    if tz_fork >= FORK_OSAKA {
        maxblobs = 6;                // EIP-7594 MAX_BLOBS_PER_TX_FUSAKA
    }
    if tp_blobfee_fixed == 1 {
        // the zone SPF sets ev_blobfee per block from its chain spec's blob params
    } else if w_fits64(ev_envw(ENV_EXCESS_BLOB_GAS)) {
        tz_blob_fee(ev_blobfeep(), w_low64(ev_envw(ENV_EXCESS_BLOB_GAS)), frac);
    }
    let nb = ev_nblobs;
    if ty == 3 {
        if is_create || nb == 0 || nb > maxblobs {
            return TxErr.Blob;
        }
        let b = 0;
        while b < nb fuel 64 {
            if (span_ld64(ev_blobsp(), 256, 4 * b + 3) >> 56) != 1 {
                return TxErr.Blob;
            }
            b = b + 1;
        }
        if w_lt(tz_f(TX_MAX_BLOB_FEE), ev_blobfee) {
            return TxErr.Blob;
        }
        blobgas = tz_madd(0, gp(GP_BLOB_GAS_PER_BLOB), nb);
    }
    if ty != 3 && nb != 0 {
        return TxErr.Blob;
    }
    // funds: gl * maxfee + value + blobgas * maxblobfee
    let need = tz_tw(2);
    let t2 = tz_tw(3);
    if tz_mul64(need, maxfee, gl) {
        return TxErr.Funds;
    }
    if tz_addc(need, need, tz_f(TX_VALUE)) {
        return TxErr.Funds;
    }
    if blobgas != 0 {
        if tz_mul64(t2, tz_f(TX_MAX_BLOB_FEE), blobgas) {
            return TxErr.Funds;
        }
        if tz_addc(need, need, t2) {
            return TxErr.Funds;
        }
    }
    if tempo == 0 && w_lt(acct_balance(sender), need) {
        return TxErr.Funds;          // Tempo: fees go through the fee manager (BALANCE_CHECK off)
    }

    // ---- apply ----
    if tz_vonly == 1 {
        return TxErr.None;
    }
    let v: TxValid = 1;
    return tz_apply(v, chain, sender, nonce, gl, intr, floor, blobgas, is_create);
}

// The validity checks tx_run made (tx_run alone makes a TxValid; a
// ChainOk comes only from tz_chain_ok), so no path applies a transaction
// that skipped them (tl0c/units.tl).
@unspecced("debits the heap balance word of the sender (sx_set_bal) and bumps sx_nonce[sender] (sx_set_nonce): no term for either yet") @grant(rawstate) @pre(sender < SX_MAXA && nonce < 18446744073709551615 && intr <= gl && floor <= gl) fn tz_apply(v: TxValid, chain: ChainOk, sender: u64, nonce: Nonce, gl: Gas, intr: Gas, floor: Gas, blobgas: Gas, is_create: u64) -> TxErr {
    let tempo = fork_isnt(tz_tempo, Fork.None);
    let basefee = ev_env + 32 * ENV_BASEFEE;
    let t2 = tz_tw(3);
    sx_tx_begin();
    ev_ftop = 0;
    ev_origin = sender;
    let cost = tz_tw(4);
    tz_mul64(cost, ev_pricep(), gl);
    if blobgas != 0 {
        tz_mul64(t2, ev_blobfeep(), blobgas);
        w_add(cost, cost, t2);
    }
    if tempo == 0 {
        w_sub(t2, acct_balance(sender), cost);
        sx_set_bal(sender, t2);
    }
    sx_set_nonce(sender, nonce + 1);
    sx_make_live(sender);    // a sender absent from the state exists from here (zero-cost txs)
    sx_touch_j(sender);
    // EIP-2929 / 3651 warm set
    sx_warm_acct(sender);
    tp_warming = 1;                  // warm-only: no lazy-load retry (tempo.tl)
    let cb0 = sx_slot(ev_env + 32 * ENV_COINBASE);
    if cb0 >= SX_MAXA { rt_fatal(99); return TxErr(0); }
    sx_warm_acct(cb0);
    tp_warm_precompiles(tz_fork);    // Tempo: Prague's set before T1C (tempo.tl tp_pc_fork)
    let nal = tz_nal;
    if nal > TZ_MAXAL { rt_fatal(99); return TxErr(0); }
    let j = 0;
    while j < nal fuel TZ_MAXAL {
        let aj = sx_slot(tz_al + 32 * j);
        if aj >= SX_MAXA { rt_fatal(99); return TxErr(0); }
        sx_warm_acct(aj);
        j = j + 1;
    }
    let nk = tz_nkeys;
    if nk > TZ_MAXKEYS { rt_fatal(99); return TxErr(0); }
    let k = 0;
    while k < nk fuel TZ_MAXKEYS {
        let kj = tz_keyj[k];
        if kj >= TZ_MAXAL { rt_fatal(99); return TxErr(0); }
        let ai = sx_slot(tz_al + 32 * kj);
        let e = sx_sfind(0, ai, tz_keys + 32 * k, 1);
        if e == 0 || e > SX_MAXS { rt_fatal(99); return TxErr(0); }
        sx_warm_slot(e - 1);
        k = k + 1;
    }
    tp_warming = 0;
    // Tempo fee collection seam (evm2 eip1559.rs:86 before_execution): after
    // the nonce bump and warm set, before auths and the frame, inside the tx
    // journal. tempo_tx_pre may fail only before it writes; on failure the
    // tx is invalid and every write since sx_tx_begin is undone.
    if tempo {
        if tz_tempo_tx_pre(chain, sender, gl) != 0 {
            jr_revert(0);
            lg_sync();
            sx_tx_end();
            return TxErr.Funds;
        }
    }
    if tz_nauth != 0 {
        tz_apply_auths();
    }
    let gas = gl - intr;
    let left = 0;
    let st = EvStatus.Ok;
    let value = tz_f(TX_VALUE);
    if is_create {
        let aw = tz_tw(6);
        ev_create_addr(aw, sender, nonce);
        let t = sx_slot(aw);
        if t >= SX_MAXA { rt_fatal(99); return TxErr(0); }
        sx_warm_acct(t);
        let cdl = tz_dlen;
        st = ev_do_create(EV_REC, sender, t, value, tz_datawin(cdl), cdl, gas, 0);
        left = ev_r_gas;
    } else {
        let t = sx_slot(tz_f(TX_TO));
        if t >= SX_MAXA { rt_fatal(99); return TxErr(0); }
        sx_warm_acct(t);
        let codei = t;
        let dl = ev_delegate(t);
        if dl != 0 {
            if dl > SX_MAXA { rt_fatal(99); return TxErr(0); }
            codei = dl - 1;
            sx_warm_acct(codei);
        }
        let snap = jr_n;
        let pre = tz_is_precompile_addr(tz_f(TX_TO)) || (tempo && tp_is_precompile(tz_f(TX_TO)));
        if tr_on == 1 {
            tr_enter(TraceKind.Call, acct_addr(sender), acct_addr(t), value, tz_data, tz_dlen, gas);   // trace.tl
            if pre {
                tr_mark_pre();
            }
            ev_r_len = 0;
        }
        if sx_live[t] == 0 && pre == 0 && w_is_zero(value) {
            left = gas;
        } else {
            sx_make_live(t);
            sx_touch_j(t);
            ev_transfer(sender, t, value);
            if codei >= SX_MAXA { rt_fatal(99); return TxErr(0); }
            if pre {
                tp_caller = sender + 1;
                let tdl = tz_dlen;
                st = ev_precompile(t, tz_datawin(tdl), tdl, gas);
                tp_caller = 0;
            } else if sx_clen[codei] == 0 {
                ev_r_gas = gas;
            } else {
                let tcl = sx_clen[codei];
                st = ev_exec_frame(EV_REC, ev_sxcode(codei, tcl), tcl, t, sender, value, tz_data, tz_dlen, 0, gas, 0);
            }
            left = ev_r_gas;
            if st != EvStatus.Ok {
                jr_revert(snap);
            }
        }
        if tr_on == 1 {
            tr_exit(st, left, ev_r_out, ev_r_len);
        }
    }
    tz_status = st;
    tp_settle_credits(st == EvStatus.Ok);
    if left > gl { rt_fatal(99); return TxErr(0); }
    let used = gl - left;
    let rf = sx_refund;
    if slt(rf, 0) {
        rf = 0;
    }
    let q = gp(GP_MAX_REFUND_QUOTIENT);
    if q == 0 { rt_fatal(99); return TxErr(0); }
    let cap = used / q;
    if rf > cap {
        rf = cap;
    }
    tz_refund = rf;
    if rf > used { rt_fatal(99); return TxErr(0); }
    used = used - rf;
    if used < floor {
        used = floor;
    }
    tz_gas_used = used;
    if tempo {
        lg_sync();
        tz_tempo_tx_post(sender, used, gl, chain);   // fee settlement (post-refund), node handler.tl
        lg_sync();
        sx_tx_end();
        return TxErr.None;
    }
    // refund unused gas to the sender
    if used > gl { rt_fatal(99); return TxErr(0); }
    tz_mul64(t2, ev_pricep(), gl - used);
    w_add(t2, acct_balance(sender), t2);
    sx_set_bal(sender, t2);
    // priority fee to the coinbase
    let cb = sx_slot(ev_env + 32 * ENV_COINBASE);
    if cb >= SX_MAXA { rt_fatal(99); return TxErr(0); }
    let tip = tz_tw(7);
    w_sub(tip, ev_price, basefee);
    tz_mul64(tip, tip, used);
    sx_make_live(cb);
    sx_touch_j(cb);
    w_add(t2, acct_balance(cb), tip);
    sx_set_bal(cb, t2);
    lg_sync();
    sx_tx_end();
    return TxErr.None;
}
unitless tx_add_auth.nonce "the address of the authorization's 32-byte nonce word (copied with w_copy), not a u64 nonce";
unitless tx_set_data.off "a byte offset into buf (callers pass 0); kept u64: seed/tlc inlines this small helper and binds a literal or const argument as an immediate only for a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
@kinds("compares FORK_ kinds as numbers: those families are not enums yet");
