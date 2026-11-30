// node adm_fast.tl: the RPC pool's admission fast path for the common 0x76
// shape (txgen's tip20: one call, an expiring nonce, a direct secp256k1
// signature, pathUSD fees, no fee payer, key authorization, access list or
// authorization list), checked. node/rpc_pool.tl pl_exec calls af_admit
// first. It only ever accepts: 1 when every condition under which
// node/handler.tl hd_aa (validation only, hd_vonly, the block's base fee 0
// as pl_exec sets it) accepts this shape is verified simply, else 0 and
// pl_exec runs unchanged, so every rejection, its code and message still
// come from pl_exec. One-sided by construction: a fast accept implies
// pl_exec accepts. pl_exec opens a block, runs hd_aa and drops both
// (state_abort), so an accept here leaves the state and the pool as
// pl_exec's would.
//
// hd_aa's acceptance for the shape, the fork from T12 to T15, the last one
// gas.tl's Fork knows (expiring nonces with any nonce, the T1B replay hash),
// checked per transaction:
//   chain id == the head's (hd_chain_ok); priority <= max fee (hd_aa's
//   inv 1 with base fee 0); gas <= the head's gas limit and the fork's
//   per-tx cap (inv 2, 21); valid_after <= now < valid_before (inv 3, 4,
//   16); one call, not a create, value 0 (inv 6, 7, 8); a plain secp256k1
//   signature (sig_parse, sg_type SigType.Secp, no keychain user: inv 9, 23,
//   no access-key paths); intrinsic gas (tp_aa_intrinsic for one call:
//   GP_TX + calldata tokens * GP_TX_DATA_ZERO, plus HD_EXP_GAS, and the
//   EIP-7623 floor; hd_intr_ok, inv 10); the fee token the tx's own
//   (hd_resolve_token), pathUSD; max_fee = ceil(gas * max fee / 1e12)
//   (hd_spend) nonzero and pathUSD balances[sender] >= max_fee
//   (hd_fee_check, inv 31; the collected fee, at the priority fee, is at
//   most max_fee, so hd_fee_pre's debit passes too, inv 19); the sender has
//   no code (EIP-3607, inv 14); the nonce precompile's
//   check_and_mark_expiring_nonce completes (inv 17; its completes
//   clauses in examples/precompiles/nonce.tl, T11+): valid_before - now <=
//   300, seen[replay hash] fits a u64 and is <= now, and the ring slot at
//   the pointer is empty or holds an expired hash.
// From T14 (TIP-1113/1114, handler.tl's validate_state block) the shape
// adds one check: the sender's root key is not retired (tp_root_key_retired:
// its config commitment, exec/tempo.tl tp_cc_load, is zero, read IfRes.Ok, or
// exec_tx would make the tx unavailable, tp_cc_bad). Its roles add no gas:
// no configurable signature (sg_prim SigType.Secp), no keychain, key
// authorization or fee payer, so hd_ca_role and hd_t14_roles charge 0 and
// the intrinsic gas is T12's; ca_seed only writes transient storage; one
// call, so tp_aa_access_gas's T14 rule is not reached; gas_set_fork's T14
// change is the 0xef opcode (and zone gas, not Tempo L1's). The T14
// beneficiary rule (node/propose.tl pr_fee_own) decides the coinbase of the
// blocks built, not the head env both paths read, so the validator token
// read below is unchanged. T15 adds the DKG boundary check (node/dkg.tl),
// block-level only.
// Per head (af_facts, from the state as pl_exec's block reads it):
// pathUSD's currency is "USD" in the short form (hd_usd), it is not paused
// (hd_paused_peek), its transfer policy is ALLOW_ALL (token_policy_id, T9+:
// the registry binding, else the token's legacy field), so np_fee_warm's
// is_authorized_as passes every payer (T8+: the sender role only); the
// beneficiary's validator token is pathUSD (hd_validator_token: the fee
// route is the token itself, no AMM reservation); the ring slot above is
// free; the fork's gas constants (gas_set_fork as pl_exec runs it). Keyed by
// pl_head_env's head key (rpc_n_blocks + 1, rs_head + 1) and af_gen, which
// node/spv.tl spv_apply bumps whenever the mempool process applies a
// replayed write set: a new head or any replayed state change relearns.
// From T14 also: the head's coinbase commitment read answers IfRes.Ok (the
// state answers commitments at all). Per transaction three state reads:
// the sender's account, pathUSD balances[sender] and seen[replay hash], and
// from T14 the sender's config commitment (once per sender and key, with
// the first two: af_sender). TL_ADM_FAST=0 (rpc_pool.tl pl_init) turns it
// off; tests/node/adm_fast compares the two, tests/node/adm_fast_diff
// compares af_admit with the full path transaction by transaction under
// T11..T15, with canaries.
//
// The front workers' share (TL_ADM_PRE, default on: rpc_pool.tl pl_init).
// Everything above that needs no state or pool is a function of the
// transaction's bytes and of the head env's chain id, gas limit, timestamp
// and the fork's four gas constants, so a front worker
// (node/rpc_pool.tl rfr_dispatch, node/rpc_fw.tl fw_sender) computes it
// once per call into the call's ring entry (af_wpre, af_wfin): af_shape,
// the head checks (af_hchk) against the head the mempool process published
// (af_pub, when it learns a key's facts), the replay hash with the sender
// the worker recovered, and that hash's seen slot. The entry carries the
// values it was computed against (its stamp); af_admit uses the entry
// (af_take) only when the stamp equals its own head's values now, else
// (a head that moved, a torn read of the published words, no entry) it
// computes all of it itself, so its verdict is the same either way. A
// worker never answers: every verdict is still pl_admit's.

@deterministic;

const AF_MAXCD = 65536;       // calldata bytes the fast path counts
const AF_EXPIRY = 300;        // the nonce precompile's MAX_EXPIRY_SECS (T11+)
const AF_RING_CAP = 3000000;  // its ring capacity (T11+)
const AF_PB = 4096;           // signing payload + sender bytes the replay hash takes here

var af_on: u64;               // TL_ADM_FAST: 0 off, else on (default 1)
var af_gen: u64;              // bumped by every replayed state change (node/spv.tl)
var af_ok: u64;               // 1: the per-head facts hold at the key below
var af_kn: u64;               // the key they were learned at (0: none)
var af_kh: u64;
var af_kg: u64;
var af_gtx: u64;              // gp(GP_TX), gp(GP_TX_DATA_ZERO), gp(GP_TX_FLOOR_PER_TOKEN), gp(GP_TX_GAS_CAP)
var af_gzero: u64;
var af_gfloor: u64;
var af_gcap: u64;
var af_t14: u64;              // 1: the head's fork is T14 or later (af_facts)
var af_tok: u64;              // af_shape: the calldata's tokens, gas limit, valid_before
var af_gl: u64;
var af_vb: u64;
var af_n_fast: u64;           // counts: accepted here, heads learned, heads whose facts failed
var af_n_learn: u64;
var af_n_nofact: u64;
var af_pre: u64;              // TL_ADM_PRE: 0 the front workers' share unused, else used (default 1)
var af_n_pre: u64;            // af_admit: entries taken whole, taken but stale (their stamp not the head's)
var af_n_stale: u64;
var af_tk: u64;               // af_take: vr_n_fr + 1 at the last take (one per vr_fr_one call)
var af_pf: u64;               // the taken entry's flags (0: none)
var af_pv: u64;               // af_pub: the last version published
var af_sv: [u64; 7];          // the taken entry's stamp (AFE_ST)
var af_sk: [u8; 32];          // its seen slot and sender
var af_snd: [u8; 32];

var af_path: [u8; 32];        // pathUSD 0x20c0.., the fee manager 0xfeec.., the TIP-403
var af_fm: [u8; 32];          // registry 0x403c.., the nonce precompile 0x4e4f4e4345..
var af_403: [u8; 32];
var af_non: [u8; 32];
var af_ke: [u8; 32];          // keccak("")
var af_bal: [u8; 32];
var af_ch: [u8; 32];
var af_sl: [u8; 32];
var af_v: [u8; 32];
var af_bw: [u8; 32];
var af_mw: [u8; 32];
var af_mf: [u8; 32];
var af_hh: [u8; 32];
var af_rk: [u8; 32];
var af_mb: [u8; 64];
var af_pb: [u8; 4096];
// Senders at the key (state is constant under it: pl_exec drops every
// block it opens): AF_SC entries of 64 bytes, the generation (af_sgen at
// the fill) at 0, the address at 8, the pathUSD balance at 32, filled only
// for a sender without code.
const AF_SC = 16384;
var af_sc: [u8; 1048576];
var af_sgen: u64;             // bumped at every key change: older entries are stale

// A front worker's ring entry (node/rpc_fw.tl rfr_ent) past the call's
// header: the precompute's flags (1: af_shape and af_hchk passed at the
// stamp; 3: and the seen slot is there), the stamp (chain id, gas limit,
// timestamp, gp(GP_TX), gp(GP_TX_DATA_ZERO), gp(GP_TX_FLOOR_PER_TOKEN),
// gp(GP_TX_GAS_CAP)), af_shape's af_tok, af_gl, af_vb and af_mw, the
// signing payload's length; then in the answer's message area, which the
// validator writes only after admitting the call: the seen slot
// (keccak(replay hash || 1)) and the signing payload, the sender after it.
const AFE_FL = 128;
const AFE_ST = 136;
const AFE_TOK = 192;
const AFE_GL = 200;
const AFE_VB = 208;
const AFE_MW = 216;
const AFE_PN = 248;
const AFE_SEEN = 256;
const AFE_PB = 288;
const AFE_PMAX = 4044;        // RFR_EDATA - AFE_PB - 20
// The published head: worker header slot AF_PUB (node/rpc_fw.tl rfr_hdr,
// a slot no worker has): its version at +0 (0 none, odd while written),
// then the stamp's seven words.
const AF_PUB = 62;

// 1 when the 20 bytes at a are pathUSD (0x20c0 and 18 zero bytes).
@ensures(result <= 1)
@total @span(a, 20) fn af_is_path(a: u64) -> u64 {
    return load8(a) == 0x20 && load8(a + 1) == 0xc0 && hd_iszero(a + 2, 18);
}

// out32 = keccak256(pad32(key[0..klen]) || pad32(slot)): a mapping's slot.
@ensures(result == 0)
@span(out32, 32, key, klen) @pre(klen <= 32) fn af_map(out32: u64, key: u64, klen: u64, slot: u64) -> u64 {
    let b = bufaddr(af_mb);
    hd_zero(b, 64);
    hd_copy(b + 32 - klen, key, klen);
    hd_put64be(b + 56, slot);
    keccak256(b, 64, out32);
    return 0;
}

// The four system addresses (20 bytes, zero padded) and keccak("").
@ensures(result == 0)
@total fn af_addrs() -> u64 {
    let p = bufaddr(af_path);
    hd_zero(p, 32);
    store8(p, 0x20);
    store8(p + 1, 0xc0);
    let f = bufaddr(af_fm);
    hd_zero(f, 32);
    store8(f, 0xfe);
    store8(f + 1, 0xec);
    let r = bufaddr(af_403);
    hd_zero(r, 32);
    store8(r, 0x40);
    store8(r + 1, 0x3c);
    let n = bufaddr(af_non);
    hd_zero(n, 32);
    store8(n, 0x4e);
    store8(n + 1, 0x4f);
    store8(n + 2, 0x4e);
    store8(n + 3, 0x43);
    store8(n + 4, 0x45);
    keccak256(bufaddr(af_mb), 0, bufaddr(af_ke));
    return 0;
}

// The pl_exec flags before exec_tx (moved from node/rpc_pool.tl): no
// simulation, validation only unless TL_POOL_EXEC=1 (xmode), the halt and
// return state cleared.
@ensures(result == 0 && hd_rpc == 0 && tz_rpc == 0 && hd_inv_last == 0 && ev_halt_set == 0 && ev_halt_create == 0 && ev_r_out == 0 && ev_r_len == 0 && na_txerr == TxErr.None && hd_fc_last == 0)
@modifies(hd_rpc, tz_rpc, hd_inv_last, hd_vonly, tz_vonly, ev_halt_set, ev_halt_create, ev_r_out, ev_r_len, na_txerr, hd_fc_last)
fn af_pre(xmode: u64) -> u64 {
    hd_rpc = 0;
    tz_rpc = 0;
    hd_inv_last = 0;
    if xmode == 0 {
        hd_vonly = 1;
        tz_vonly = 1;
    }
    ev_halt_set = 0;
    ev_halt_create = 0;
    ev_r_out = 0;
    ev_r_len = 0;
    na_txerr = TxErr.None;
    hd_fc_last = 0;
    return 0;
}

// The shape's stateless checks of decoded tx t: 1 when they pass (af_tok,
// af_gl, af_vb and af_mw, max_fee, set), else 0.
@ensures(result <= 1)
fn af_shape(t: u64) -> u64 {
    if t >= POOL || TxType(pool_o(t)) != TxType.Tempo || dec_txl(t) != 0 {
        return 0;
    }
    let s = pool_v(t);
    if pool_l(fld(s, T_AUTHS)) != 0 || pool_p(fld(s, T_KEYAUTH)) != 0 || pool_p(fld(s, T_FEE_PAYER)) != 0 || pool_l(fld(s, 5)) != 0 {
        return 0;
    }
    let cs = fld(s, 4);
    if pool_l(cs) != 1 {
        return 0;
    }
    let c = fld(cs, 0);
    let tf = fld(c, 0);
    if pool_p(tf) == 0 || pool_l(tf) != 20 {
        return 0;                    // a create
    }
    let vf = fld(c, 1);
    let vl = pool_l(vf);
    if vl > 32 {
        return 0;
    }
    if vl != 0 && hd_iszero(pool_span(vf, vl), vl) == 0 {
        return 0;                    // value
    }
    let df = fld(c, 2);
    let dl = pool_l(df);
    if dl > AF_MAXCD {
        return 0;
    }
    let dp = pool_span(df, dl);
    let tok = 0;
    let i = 0;
    while i < dl fuel AF_MAXCD {
        if load8(dp + i) == 0 {
            tok = wadd(tok, 1);      // at most 4 * AF_MAXCD: no wrap
        } else {
            tok = wadd(tok, 4);
        }
        i = i + 1;
    }
    let ft = fld(s, T_FEE_TOKEN);
    if pool_p(ft) == 0 || pool_l(ft) != 20 || af_is_path(pool_span(ft, 20)) == 0 {
        return 0;
    }
    // the nonce key: all ones (expiring)
    let nk = fld(s, 6);
    if pool_l(nk) != 32 {
        return 0;
    }
    let np = pool_span(nk, 32);
    i = 0;
    while i < 32 fuel 32 {
        if load8(np + i) != 255 {
            return 0;
        }
        i = i + 1;
    }
    let fp = fld(s, 1);
    let fm = fld(s, 2);
    let pn = pool_l(fp);
    let mn = pool_l(fm);
    if pn > 8 || mn > 8 {
        return 0;
    }
    let prio = np_be(pool_span(fp, pn), pn);
    let maxf = np_be(pool_span(fm, mn), mn);
    if prio > maxf || maxf == 0 {
        return 0;
    }
    let f = fld(s, T_SIG);
    let fl = pool_l(f);
    if sig_parse(DEC_DEP, pool_span(f, fl), fl, SigMode.Tempo) != 0 || sg_type != SigType.Secp || sg_prim != SigType.Secp || sg_user != 0 {
        return 0;
    }
    let gl: Gas = pool_v(fld(s, 3));
    let mw: AmountW = bufaddr(af_mw);
    let mf: PriceW = bufaddr(af_mf);
    w_set64(mf, maxf);
    hd_spend(mw, gl, mf);
    if w_is_zero(mw) {
        return 0;
    }
    af_tok = tok;
    af_gl = gl;
    af_vb = pool_v(fld(s, 8));
    return 1;
}

// The per-head facts for env (header above): 1 when they all hold.
@ensures(result <= 1)
@span(env, BE_SIZE) fn af_facts(env: u64) -> u64 {
    let hf = hf_load(env + BE_HARDFORK);
    let fk = na_tempo(hf);
    if hf_is(hf, Hardfork.Genesis) || fork_before(fk, Fork.T12) || fork_after(fk, Fork.T15) {
        return 0;
    }
    af_t14 = 0;
    if fork_at(fk, Fork.T14) {
        af_t14 = 1;
    }
    gas_set_fork(FORK_OSAKA, fk);
    af_gtx = gp(GP_TX);
    af_gzero = gp(GP_TX_DATA_ZERO);
    af_gfloor = gp(GP_TX_FLOOR_PER_TOKEN);
    af_gcap = gp(GP_TX_GAS_CAP);
    if af_gtx > 1048576 || af_gzero > 1048576 || af_gfloor > 1048576 {
        return 0;
    }
    af_addrs();
    let pa = bufaddr(af_path);
    let sl = bufaddr(af_sl);
    let v = bufaddr(af_v);
    // currency (slot 4): "USD", short form (length 3: last byte 6)
    hd_u64_32(sl, HD_T20_CURRENCY);
    if tp_if_sload(pa, sl, v) != IfRes.Ok || load8(v + 31) != 6 || load8(v) != 0x55 || load8(v + 1) != 0x53 || load8(v + 2) != 0x44 {
        return 0;
    }
    // not paused (slot 12)
    hd_u64_32(sl, 12);
    if tp_if_sload(pa, sl, v) != IfRes.Ok || hd_iszero(v, 32) == 0 {
        return 0;
    }
    // transfer policy ALLOW_ALL (1): the registry's binding (slot 4,
    // is_set byte 23, id bytes 24..31) when set, else the token's slot 7,
    // bytes 4..11
    af_map(sl, pa, 20, 4);
    if tp_if_sload(bufaddr(af_403), sl, v) != IfRes.Ok {
        return 0;
    }
    if load8(v + 23) != 0 {
        if np_be(v + 24, 8) != 1 {
            return 0;
        }
    } else {
        hd_u64_32(sl, 7);
        if tp_if_sload(pa, sl, v) != IfRes.Ok || np_be(v + 4, 8) != 1 {
            return 0;
        }
    }
    // the beneficiary's validator token (fee manager slot 0): pathUSD
    af_map(sl, env + BE_COINBASE, 20, 0);
    if tp_if_sload(bufaddr(af_fm), sl, v) != IfRes.Ok {
        return 0;
    }
    if hd_iszero(v, 32) == 0 && af_is_path(v + 12) == 0 {
        return 0;
    }
    // T14+: the state answers the coinbase's config commitment (hd_aa loads
    // the coinbase: a status other than IfRes.Ok makes every tx unavailable)
    if af_t14 == 1 && tp_if_cc(env + BE_COINBASE, v) != IfRes.Ok {
        return 0;
    }
    // the expiring-nonce ring slot at the pointer: empty, or its hash expired
    let an = bufaddr(af_non);
    hd_u64_32(sl, 3);
    if tp_if_sload(an, sl, v) != IfRes.Ok || hd_iszero(v, 28) == 0 {
        return 0;
    }
    let ptr = hd_be64(v);
    if ptr >= AF_RING_CAP {
        return 0;
    }
    let rk = bufaddr(af_rk);
    hd_u64_32(rk, ptr);
    af_map(sl, rk, 32, 2);
    if tp_if_sload(an, sl, rk) != IfRes.Ok {
        return 0;
    }
    if hd_iszero(rk, 32) == 0 {
        af_map(sl, rk, 32, 1);
        if tp_if_sload(an, sl, v) != IfRes.Ok || hd_iszero(v, 24) == 0 || hd_be64(v) > load64(env + BE_TIMESTAMP) {
            return 0;
        }
    }
    return 1;
}

// Sender a20 at the key: 0 when it has code, from T14 a nonzero config
// commitment (its root key retired: hd_aa's inv 70), or a read failed;
// else 1 with its pathUSD balance in v (32 bytes BE), from the sender cache
// or the state (sl: scratch).
@ensures(result <= 1)
@span(a20, 20, sl, 32, v, 32) fn af_sender(a20: u64, sl: u64, v: u64) -> u64 {
    let i = wmul(load64(a20 + 12), 0x9e3779b97f4a7c15) >> 50;   // AF_SC = 2^14 buckets
    let e = bufaddr(af_sc) + 64 * i;
    if load64(e) == af_sgen && hd_eq(e + 8, a20, 20) {
        hd_copy(v, e + 32, 32);
        return 1;
    }
    if tp_if_account(a20, bufaddr(af_bal), bufaddr(af_ch)) != IfRes.Ok || hd_eq(bufaddr(af_ch), bufaddr(af_ke), 32) == 0 {
        return 0;
    }
    if af_t14 == 1 && (tp_if_cc(a20, v) != IfRes.Ok || hd_iszero(v, 32) == 0) {
        return 0;
    }
    af_map(sl, a20, 20, HD_T20_BALANCES);
    if tp_if_sload(bufaddr(af_path), sl, v) != IfRes.Ok {
        return 0;
    }
    store64(e, af_sgen);
    hd_copy(e + 8, a20, 20);
    hd_copy(e + 32, v, 32);
    return 1;
}

// af_admit's checks of decoded tx t (af_shape ran: af_tok, af_gl, af_vb)
// against a head's chain id, gas limit, timestamp and gas constants: 1
// when they pass.
@ensures(result <= 1)
fn af_hchk(t: u64, chain: u64, glh: u64, now: u64, gtx: u64, gzero: u64, gfloor: u64, gcap: u64) -> u64 {
    if t >= POOL {
        return 0;
    }
    let s = pool_v(t);
    let gl = af_gl;
    let va = pool_v(fld(s, 9));
    let vb = af_vb;
    if pool_v(fld(s, 0)) != chain || gl > glh || (gcap != 0 && gl > gcap) {
        return 0;
    }
    if (va != 0 && now < va) || vb <= now || vb - now > AF_EXPIRY {
        return 0;
    }
    let tok = af_tok;
    if tok > 4 * AF_MAXCD || gtx > 1048576 || gzero > 1048576 || gfloor > 1048576 {
        return 0;
    }
    let need = gtx + tok * gzero + HD_EXP_GAS;
    let floor = 0;
    if gfloor != 0 {
        floor = gtx + gfloor * tok;
    }
    if gl < need || gl < floor {
        return 0;
    }
    return 1;
}

// The mempool process: the head env's stamp values published for the
// front workers (ok 1), or none (ok 0); written only when they change.
@ensures(result == 0)
@span(env, BE_SIZE) fn af_pub(env: u64, ok: u64) -> u64 {
    if fw_ring == 0 {
        return 0;
    }
    let h = rfr_hdr(AF_PUB);
    if ok == 0 || af_pre == 0 {
        if load64(h) != 0 {
            store64(h, 0);
        }
        return 0;
    }
    if load64(h) != 0 && load64(h) == af_pv && load64(h + 8) == load64(env + BE_CHAIN_ID) && load64(h + 16) == load64(env + BE_GAS_LIMIT) && load64(h + 24) == load64(env + BE_TIMESTAMP) && load64(h + 32) == af_gtx && load64(h + 40) == af_gzero && load64(h + 48) == af_gfloor && load64(h + 56) == af_gcap {
        return 0;
    }
    store64(h, 1);
    store64(h + 8, load64(env + BE_CHAIN_ID));
    store64(h + 16, load64(env + BE_GAS_LIMIT));
    store64(h + 24, load64(env + BE_TIMESTAMP));
    store64(h + 32, af_gtx);
    store64(h + 40, af_gzero);
    store64(h + 48, af_gfloor);
    store64(h + 56, af_gcap);
    af_pv = wadd(af_pv, 2);
    if af_pv == 0 {
        af_pv = 2;
    }
    store64(h, af_pv);
    return 0;
}

// A front worker: the stateless part of af_admit for decoded tx t staged
// in ring entry e (node/rpc_fw.tl fw_sender), right after recover_sender
// recovered or queued its sender, so the encoder still holds tx_sighash's
// payload (wb, wp bytes; used only when it hashes to the signing hash
// recover_sender took, sh_hash): af_shape and af_hchk against the
// published head, the stamp and af_shape's values, the payload kept for
// af_wfin. Flags 1 when all of it passed, else 0 (the validator then
// computes it, its own verdict either way). ok, a ghost, is that
// recover_sender's verdict was IfRes.Ok (node/sighash.tl SenderOk).
@ensures(result == 0)
@ghost(ok) @span(e, RFR_ES) fn af_wpre(t: u64, e: u64, ok: SenderOk) -> u64 {
    store64(e + AFE_FL, 0);
    if fw_ring == 0 {
        return 0;
    }
    let h = rfr_hdr(AF_PUB);
    let v = load64(h);
    if v == 0 || (v & 1) == 1 {
        return 0;
    }
    let chain = load64(h + 8);
    let glh = load64(h + 16);
    let now = load64(h + 24);
    let gtx = load64(h + 32);
    let gzero = load64(h + 40);
    let gfloor = load64(h + 48);
    let gcap = load64(h + 56);
    if load64(h) != v || af_shape(t) == 0 || af_hchk(t, chain, glh, now, gtx, gzero, gfloor, gcap) == 0 {
        return 0;
    }
    let wn = wp;
    if wn == 0 || wn > AFE_PMAX {
        return 0;
    }
    let pb = enc_at(0, wn);
    keccak256(pb, wn, bufaddr(af_rk));
    if hd_eq(bufaddr(af_rk), bufaddr(sh_hash), 32) == 0 {
        return 0;
    }
    hd_copy(e + AFE_PB, pb, wn);
    store64(e + AFE_PN, wn);
    store64(e + AFE_ST, chain);
    store64(e + AFE_ST + 8, glh);
    store64(e + AFE_ST + 16, now);
    store64(e + AFE_ST + 24, gtx);
    store64(e + AFE_ST + 32, gzero);
    store64(e + AFE_ST + 40, gfloor);
    store64(e + AFE_ST + 48, gcap);
    store64(e + AFE_TOK, af_tok);
    store64(e + AFE_GL, af_gl);
    store64(e + AFE_VB, af_vb);
    hd_copy(e + AFE_MW, bufaddr(af_mw), 32);
    store64(e + AFE_FL, 1);
    return 0;
}

// A front worker: entry e's sender (at +48) is known: the replay hash
// (hd_aa, T1B+: keccak(signing payload || sender)) and its seen slot
// (flags 3).
@ensures(result == 0)
@span(e, RFR_ES) fn af_wfin(e: u64) -> u64 {
    let wn = load64(e + AFE_PN);
    if load64(e + AFE_FL) != 1 || wn == 0 || wn > AFE_PMAX {
        return 0;
    }
    hd_copy(e + AFE_PB + wn, e + 48, 20);
    keccak256(e + AFE_PB, wn + 20, e + AFE_SEEN);
    af_map(e + AFE_SEEN, e + AFE_SEEN, 32, 1);
    store64(e + AFE_FL, 3);
    return 0;
}

// The mempool process: the ring entry node/val_rpc.tl vr_fr_one is
// admitting (vr_fr_e), at most once per call (vr_n_fr counts the calls):
// its flags (0: none, or no precompute), its values into af_sv, af_tok,
// af_gl, af_vb, af_mw and, with flags 3, its seen slot and sender into
// af_sk, af_snd.
@ensures(result <= 3 && af_pf <= 3)
fn af_take() -> u64 {
    af_pf = 0;
    let p = vr_fr_e;
    let tk = wadd(vr_n_fr, 1);
    if af_pre == 0 || p == 0 || fw_ring == 0 || af_tk == tk || p < wadd(fw_ring, 8192) {
        return 0;
    }
    af_tk = tk;
    let k = wsub(wsub(p, fw_ring), 8192) / RFR_ES;
    if k >= FW_MAX * RFR_N {
        return 0;
    }
    let e = rfr_ent(k / RFR_N, k % RFR_N);
    if e != p {
        return 0;
    }
    let f = load64(e + AFE_FL);
    if f != 1 && f != 3 {
        return 0;
    }
    let i = 0;
    while i < 7 fuel 7 {
        af_sv[i] = load64(e + AFE_ST + 8 * i);
        i = i + 1;
    }
    af_tok = load64(e + AFE_TOK);
    af_gl = load64(e + AFE_GL);
    af_vb = load64(e + AFE_VB);
    hd_copy(bufaddr(af_mw), e + AFE_MW, 32);
    if f == 3 && (load64(e + 8) & 1) == 1 {
        hd_copy(bufaddr(af_sk), e + AFE_SEEN, 32);
        hd_copy(bufaddr(af_snd), e + 48, 20);
    } else {
        f = 1;
    }
    af_pf = f;
    return f;
}

// AfOk: the fast lane's acceptance (af_admit's 1), which only af_admit
// makes (115 elsewhere); 0 is unknown, and pl_exec then opens the block.
sealed AfOk = af_admit;

// Admission of decoded tx t from a20 at the head env (pl_exec's caller ran
// pl_head_env, whose key is kn, kh; xmode is TL_POOL_EXEC): 1 accepted
// (pl_exec accepts it), 0 unknown. A front worker's entry (af_take) stands
// in for af_shape, for af_hchk when its stamp is this head's, and for the
// replay hash and its seen slot when its sender is a20.
@ensures(result <= 1)
@grant(decode) @span(a20, 20, env, BE_SIZE) fn af_admit(t: u64, a20: u64, env: u64, xmode: u64, kn: u64, kh: u64) -> AfOk {
    if af_on == 0 || xmode != 0 {
        return 0;
    }
    let pf = af_take();
    if pf == 0 && af_shape(t) == 0 {
        return 0;
    }
    if af_kn != kn || af_kh != kh || af_kg != af_gen {
        af_kn = kn;
        af_kh = kh;
        af_kg = af_gen;
        af_sgen = wadd(af_sgen, 1);
        af_ok = af_facts(env);
        if af_ok == 1 {
            af_n_learn = wadd(af_n_learn, 1);
        } else {
            af_n_nofact = wadd(af_n_nofact, 1);
        }
        af_pub(env, af_ok);
    }
    if af_ok == 0 {
        return 0;
    }
    let now = load64(env + BE_TIMESTAMP);
    let chain = load64(env + BE_CHAIN_ID);
    let glh = load64(env + BE_GAS_LIMIT);
    if pf == 0 || af_sv[0] != chain || af_sv[1] != glh || af_sv[2] != now || af_sv[3] != af_gtx || af_sv[4] != af_gzero || af_sv[5] != af_gfloor || af_sv[6] != af_gcap {
        if pf != 0 {
            af_n_stale = wadd(af_n_stale, 1);
            pf = 0;
        }
        if af_hchk(t, chain, glh, now, af_gtx, af_gzero, af_gfloor, af_gcap) == 0 {
            return 0;
        }
    }
    // the sender has no code; its pathUSD balance (cached at the key)
    let sl = bufaddr(af_sl);
    let v = bufaddr(af_v);
    if af_sender(a20, sl, v) == 0 {
        return 0;
    }
    let bw = bufaddr(af_bw);
    w_from_be(bw, v, 0, 32);
    if w_lt(bw, bufaddr(af_mw)) {
        return 0;
    }
    if pf == 3 && hd_eq(bufaddr(af_snd), a20, 20) {
        // the worker's replay hash, with this sender: its seen slot
        hd_copy(sl, bufaddr(af_sk), 32);
        af_n_pre = wadd(af_n_pre, 1);
    } else {
        // the replay hash (hd_aa, T1B+): keccak(signing payload || sender)
        let hh = bufaddr(af_hh);
        if tx_sighash(t, hh) != 0 {
            return 0;
        }
        let wn = wp;
        if wn > AF_PB - 20 {
            return 0;
        }
        let pb = bufaddr(af_pb);
        hd_copy(pb, enc_at(0, wn), wn);
        hd_copy(pb + wn, a20, 20);
        keccak256(pb, wn + 20, hh);
        af_map(sl, hh, 32, 1);
    }
    // seen[replay hash] fits a u64 and is <= now; noted as a seen slot
    // (node/handler.tl hd_seen_note: disk3's mempool answers it from the
    // owner's seen set, node/state_disk3_rds.tl)
    hd_seen_note(sl);
    if tp_if_sload(bufaddr(af_non), sl, v) != IfRes.Ok || hd_iszero(v, 24) == 0 || hd_be64(v) > now {
        return 0;
    }
    af_n_fast = wadd(af_n_fast, 1);
    return 1;
}
