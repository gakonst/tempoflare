// node pc_fee.tl: TipFeeManager / TIPFeeAMM ABI at 0xfeec..
// Reference: tempoxyz/tempo crates/precompiles/src/
// tip_fee_manager/{mod.rs,amm.rs,dispatch.rs}. Layout: validator_tokens 0,
// user_tokens 1, collected_fees 2, pools 3 (Pool: reserve_user_token u128
// low half, reserve_validator_token u128 high half), total_supply 4,
// liquidity_balances 5. The fee path itself (collect_fee_pre/post_tx) is
// handler.tl's.
//
// pending_fee_swap_reservation 6 (transient u128, T1C+).
//
// Modelled (the constants and storage views are gen0's,
// pc_lg_fee_manager_node.tl, as are setUserToken and setValidatorToken over
// the hosts below, distributeFees over its host steps, and getPoolId and
// getPool over fe_pid_host's witness): mint, burn, rebalanceSwap.
// rebalanceSwap (after the validator-token pull) and distributeFees turn
// TIP-1060 credit minting off for the rest of the call (pc.tl np_nomint).

@deterministic;

const FE_E_INVALID_TOKEN = 0xc1ab6dc1;
const FE_E_INVALID_CURRENCY = 0xf5993428;
const FE_E_IDENTICAL = 0xbd969eb0;
const FE_E_INVALID_AMOUNT = 0x2c5211c6;
const FE_E_INSUFF_LIQ = 0xbb55fd27;
const FE_E_SAME_BLOCK = 0x82946ea1;
const FE_E_DIV_ZERO = 0x23d359a3;
const FE_E_SWAP_CALC = 0x337e5a83;
const FE_E_INSUFF_RES = 0x945e9268;

var fe_inited: u64;
var fe_b: [u8; 1024];    // scratch bytes (words 0..28: fe_bw)
var fe_tm: [u8; 32];     // Mint's topic
var fe_td: [u8; 32];     // FeesDistributed's
var fe_tb: [u8; 32];     // Burn's
var fe_tr: [u8; 32];     // RebalanceSwap's
var fe_fmb: [u8; 32];    // the fee manager's address 0xfeec00..00 (its first 20 bytes)
var fe_tpb: [u8; 128];   // an event's topics
var fe_dbb: [u8; 128];   // an event's data
var fe_pb: [u8; 64];     // fe_pool_id's preimage

@once @total fn fe_init() -> u64 {
    if fe_inited == 1 {
        return 0;
    }
    fe_inited = 1;
    np_put32(bufaddr(fe_tm), 0xf114ca9eb82947af, 0x39f957fa726280fd, 0x3d5d81c3d7635a4a, 0xeb5c302962856eba);
    np_put32(bufaddr(fe_td), 0xfe29ed2b7edbf126, 0xf3c1660fa23703a1, 0xc600aff44409f07b, 0x3c848bbb03631f95);
    np_put32(bufaddr(fe_tb), 0xa1306df62797fd30, 0x333308e15e2db0ae, 0xd324580be7f22c12, 0x4614a44310ec7fcc);
    np_put32(bufaddr(fe_tr), 0x1e9bc167ac8bc86f, 0x20f6d5c4c24338e5, 0x54a9ae0f92faa67d, 0x1e2f59fe4a89c97f);
    np_put32(bufaddr(fe_fmb), 0xfeec000000000000, 0, 0, 0);
    return 0;
}

@total @span(return, 32) @pre(k <= 28) fn fe_bw(k: u64) -> u64 {
    return bufaddr(fe_b) + 32 * k;      // k < 32
}

// TIP20Factory::is_tip20(token): prefix and deployed code, into np_flag.
@total @span(tok, 20) fn fe_is_tip20(tok: u64) -> PcStatus {
    np_flag = 0;
    if np_is_tip20(tok) == 0 {
        return PcStatus.Ok;
    }
    return np_acct_code(tok);
}

// pool_id = keccak(pad(user) || pad(validator)) (unmetered) into out32.
@total @span(user20, 20, val20, 20) fn fe_pool_id(user20: u64, val20: u64, out32: u64) -> u64 {
    let b = bufaddr(fe_pb);
    hd_zero(b, 64);
    hd_copy(b + 12, user20, 20);
    hd_copy(b + 44, val20, 20);
    keccak256(b, 64, out32);
    return 0;
}

// ensure_authorized_as(token, (user, role)): one pair against the token's policy np_pid.
@total fn fe_auth1(pid: u64, user20: u64, role: NpRole) -> PcStatus {
    let r = tlg_tip403_registry_do_is_authorized_as(pid, user20, role);
    if r != PcStatus.Ok {
        return r;
    }
    if tlg_tip403_registry_rd_auth_out == 0 {
        return np_rev(E_POLICY_FORBIDS);
    }
    return PcStatus.Ok;
}

// setUserToken and setValidatorToken are gen0's (pc_lg_fee_manager_node.tl);
// their host inputs, each at the token's (or the caller's) key word k0:
// TIP20Factory::is_tip20 (prefix and code, metered) into np_flag,
@total @span(k0, 32) fn fe_tip20_in(k0: u64) -> PcStatus {
    fe_init();
    let p = fe_bw(19);
    w_to_be(p, 0, k0);
    return fe_is_tip20(p + 12);
}

// validate_usd_currency's currency() == "USD" (every chunk of the string
// metered) into np_flag, for a token is_tip20 has passed (so its prefix
// check, TIP20Token::from_address, holds),
@total @span(k0, 32) fn fe_usd_in(k0: u64) -> PcStatus {
    fe_init();
    let p = fe_bw(19);
    w_to_be(p, 0, k0);
    let t = p + 12;
    np_flag = 0;
    if np_is_tip20(t) == 0 {
        return PcStatus.Ok;
    }
    return np_t20_is_usd(t);
}

// and whether the caller is this block's beneficiary (unmetered).
@total @span(k0, 32) fn fe_coinbase_in(k0: u64) -> u64 {
    fe_init();
    let p = fe_bw(19);
    w_to_be(p, 0, k0);
    return hd_eq(p + 12, wadd(np_env, BE_COINBASE), 20);
}


// distributeFees(validator, token): TIP-1060 credit minting off for the
// rest of the call (a no-op before T7, which has no credits).
// getPoolId's and getPool's witness: the pool id of the user and validator
// tokens at a and a + 32 into the module's pool_id_of (fe_pool_id's scratch
// is fe_pb, the tokens sit in words 4 and 5, mint's).
@total @span(a, 256) fn fe_pid_host(a: u64) -> PcStatus {
    fe_init();
    let b = fe_bw(4);
    w_to_be(b, 0, a);
    let c = fe_bw(5);
    w_to_be(c, 0, a + 32);
    fe_pool_id(b + 12, c + 12, bufaddr(tlg_fee_manager_node_in_pool_id_of));
    return PcStatus.Ok;
}

// distributeFees is gen0's (pc_lg_fee_manager_node.tl distribute_fees); its
// host steps: first, credit minting off for the rest of the call (pc.tl
// np_nomint), true;

@total fn fe_dist_begin(k0: u64) -> PcStatus {
    fe_init();
    np_nomint = 1;
    w_zero(fe_bw(18));
    np_flag = 1;
    return PcStatus.Ok;
}

// where the op writes paid, the nonzero amount it zeroed (kept);
@total fn fe_dist_paid(v: u64) -> PcStatus {
    w_copy(fe_bw(18), v);
    return PcStatus.Ok;
}

// after the op, for a kept amount: TIP20Token::from_address(token), the
// transfer to the validator, FeesDistributed(validator, token, amount).
@total @span(a, 256) fn fe_dist_send(a: u64) -> PcStatus {
    let amt = fe_bw(18);
    if w_is_zero(amt) {
        return PcStatus.Ok;
    }
    let b = fe_bw(17);
    w_to_be(b, 0, a + 32);
    let tok = b + 12;
    if np_is_tip20(tok) == 0 {
        return np_rev(FE_E_INVALID_TOKEN);
    }
    let vb = fe_bw(16);
    w_to_be(vb, 0, a);
    let val20 = vb + 12;
    let r = np_t20_xfer(tok, bufaddr(fe_fmb), val20, amt);
    if r != PcStatus.Ok {
        return r;
    }
    let tp = bufaddr(fe_tpb);
    hd_copy(tp, bufaddr(fe_td), 32);
    hd_zero(tp + 32, 12);
    hd_copy(tp + 44, val20, 20);
    hd_zero(tp + 64, 12);
    hd_copy(tp + 76, tok, 20);
    let d = bufaddr(fe_dbb);
    w_to_be(d, 0, amt);
    np_out_len = 0;
    return np_emit(bufaddr(fe_fmb), 3, tp, d, 32);
}


// rebalanceSwap's reservation (node input reserved host fe_resv_in
// metered): pending_fee_swap_reservation[pool at k0] (transient slot 6, a
// u128: the word's low 16 bytes) at out32 from T1C, 0 before.
@total @span(k0, 32, out32, 32) fn fe_resv_in(k0: u64, out32: u64) -> PcStatus {
    fe_init();
    hd_zero(out32, 32);
    if tempo_before(Fork.T1C) {
        return PcStatus.Ok;
    }
    let p = fe_bw(25);
    w_to_be(p, 0, k0);
    let k = fe_bw(26);
    hd_map(k, p, 32, 6);
    let v = fe_bw(27);
    let r = np_tload(bufaddr(fe_fmb), k, v);
    if r != PcStatus.Ok {
        return r;
    }
    hd_copy(out32 + 16, v + 16, 16);
    return PcStatus.Ok;
}

// rebalanceSwap's step after the op (gen0's rebalance_swap: the checks and
// the pool's write; a: userToken, validatorToken, amountOut, to, the
// caller): TIP20Token::from_address(validatorToken),
// system_transfer_from(fee manager, caller, amount_in), credit minting
// off, TIP20Token::from_address(userToken), the transfer of amountOut to
// to, RebalanceSwap(userToken, validatorToken, caller, amount_in,
// amountOut). amount_in = amountOut * N / SCALE + 1 again (amountOut is
// a u128 here).
@total @span(a, 256) fn fe_rebal_em(a: u64) -> PcStatus {
    fe_init();
    let ub = fe_bw(16);
    w_to_be(ub, 0, a);
    let ut = ub + 12;
    let vb = fe_bw(17);
    w_to_be(vb, 0, a + 32);
    let vt = vb + 12;
    let tb = fe_bw(18);
    w_to_be(tb, 0, a + 96);
    let to20 = tb + 12;
    let cb = fe_bw(19);
    w_to_be(cb, 0, a + 128);
    let caller20 = cb + 12;
    let aout = a + 64;
    let ain = np_tw(43);
    let t = np_tw(44);
    w_set64(t, 9985);
    w_mul(ain, aout, t);
    w_set64(t, 10000);
    w_div(ain, ain, t);
    w_set64(t, 1);
    w_add(ain, ain, t);
    if np_is_tip20(vt) == 0 {
        return np_rev(FE_E_INVALID_TOKEN);
    }
    // system_transfer_from(fee manager, caller, amount_in) on the validator token
    let r = np_t20_sys_move(vt, caller20, bufaddr(fe_fmb), ain);
    if r != PcStatus.Ok {
        return r;
    }
    np_nomint = 1;
    if np_is_tip20(ut) == 0 {
        return np_rev(FE_E_INVALID_TOKEN);
    }
    r = np_t20_xfer(ut, bufaddr(fe_fmb), to20, aout);
    if r != PcStatus.Ok {
        return r;
    }
    let tp = bufaddr(fe_tpb);
    hd_copy(tp, bufaddr(fe_tr), 32);
    hd_zero(tp + 32, 12);
    hd_copy(tp + 44, ut, 20);
    hd_zero(tp + 64, 12);
    hd_copy(tp + 76, vt, 20);
    hd_zero(tp + 96, 12);
    hd_copy(tp + 108, caller20, 20);
    let d = bufaddr(fe_dbb);
    w_to_be(d, 0, ain);
    w_to_be(d, 32, aout);
    return np_emit(bufaddr(fe_fmb), 4, tp, d, 64);
}

// burn's and mint's inputs (gen0's, node input .. host .. metered), at the
// token's key word k0: validate_usd_currency (InvalidToken for a non-TIP-20
// prefix, else currency() == "USD" into np_flag), and from T8 the
// authorizations under the token's policy (PolicyForbids; np_flag 1, and
// before T8 with no read) of the call's arguments (fe_args, the witness
// host's: userToken, validatorToken, amount, to, the caller).
var fe_args: u64;

@total @span(k0, 32) fn fe_usd_chk(k0: u64) -> PcStatus {
    fe_init();
    let p = fe_bw(19);
    w_to_be(p, 0, k0);
    let t = p + 12;
    if np_is_tip20(t) == 0 {
        return np_rev(FE_E_INVALID_TOKEN);
    }
    return np_t20_is_usd(t);
}

// The policy of the token at k0 (T8+): its id into
// tlg_tip403_registry_rd_view_out; np_uns(164) before the witness host.
@total @span(k0, 32) fn fe_pol_in(k0: u64) -> PcStatus {
    if fe_args == 0 {
        return np_uns(164);                     // unreachable: the witness host sets it first
    }
    let p = fe_bw(19);
    w_to_be(p, 0, k0);
    return tlg_tip403_registry_do_token_policy_id(p + 12);
}

// Argument word k's address (fe_args + 32 k) at scratch word s.
@total @span(return, 20) @pre(k <= 4 && s <= 28) fn fe_arg20(k: u64, s: u64) -> u64 {
    let b = fe_bw(s);
    w_to_be(b, 0, wadd(fe_args, 32 * k));   // fe_args: the arguments, an arena pointer
    return b + 12;
}

// burn: the caller a sender.
@total @span(k0, 32) fn fe_sender_in(k0: u64) -> PcStatus {
    fe_init();
    np_flag = 1;
    if tempo_before(Fork.T8) {
        return PcStatus.Ok;
    }
    let r = fe_pol_in(k0);
    if r != PcStatus.Ok {
        return r;
    }
    r = fe_auth1(tlg_tip403_registry_rd_view_out, fe_arg20(4, 20), NpRole.Sender);
    np_flag = 1;
    return r;
}

// mint, the user token: the caller a sender, the fee manager and to
// recipients.
@total @span(k0, 32) fn fe_mint_ut_in(k0: u64) -> PcStatus {
    fe_init();
    np_flag = 1;
    if tempo_before(Fork.T8) {
        return PcStatus.Ok;
    }
    let r = fe_pol_in(k0);
    if r != PcStatus.Ok {
        return r;
    }
    let pid = tlg_tip403_registry_rd_view_out;
    r = fe_auth1(pid, fe_arg20(4, 20), NpRole.Sender);
    if r != PcStatus.Ok {
        return r;
    }
    r = fe_auth1(pid, bufaddr(fe_fmb), NpRole.Recipient);
    if r != PcStatus.Ok {
        return r;
    }
    r = fe_auth1(pid, fe_arg20(3, 21), NpRole.Recipient);
    np_flag = 1;
    return r;
}

// mint, the validator token: to a recipient.
@total @span(k0, 32) fn fe_mint_vt_in(k0: u64) -> PcStatus {
    fe_init();
    np_flag = 1;
    if tempo_before(Fork.T8) {
        return PcStatus.Ok;
    }
    let r = fe_pol_in(k0);
    if r != PcStatus.Ok {
        return r;
    }
    r = fe_auth1(tlg_tip403_registry_rd_view_out, fe_arg20(3, 21), NpRole.Recipient);
    np_flag = 1;
    return r;
}

// burn's and mint's witness host: the pool id (fe_pid_host), and the
// arguments for their inputs and host steps.
@total @span(a, 256) fn fe_pid_args(a: u64) -> PcStatus {
    fe_args = a;
    return fe_pid_host(a);
}

// mint's host step (node hook mint step, v the amount), where the reference
// transfers: system_transfer_from(fee manager, caller, amount) on the
// validator token.
@total @span(v, 32) fn fe_mint_xfer(v: u64) -> PcStatus {
    fe_init();
    let vt = fe_arg20(1, 17);
    let caller20 = fe_arg20(4, 20);
    if np_is_tip20(vt) == 0 {                    // usd_ok proved it; Tip20Addr wants it here
        return np_rev(FE_E_INVALID_TOKEN);
    }
    return np_t20_sys_move(vt, caller20, bufaddr(fe_fmb), v);
}

// mint's step after the op: Mint(caller, to, userToken, validatorToken,
// amount, liquidity), the liquidity in the ghost out.
@total @span(a, 256) fn fe_mint_em(a: u64) -> PcStatus {
    fe_init();
    fe_args = 0;
    let ub = fe_bw(16);
    w_to_be(ub, 0, a);
    let vb = fe_bw(17);
    w_to_be(vb, 0, a + 32);
    let tb = fe_bw(18);
    w_to_be(tb, 0, a + 96);
    let cb = fe_bw(20);
    w_to_be(cb, 0, a + 128);
    let liq = np_tw(43);
    tlg_fee_manager_node_get(liq, tlg_fee_manager_node_S_out, a, a);
    let tp = bufaddr(fe_tpb);
    hd_copy(tp, bufaddr(fe_tm), 32);
    hd_zero(tp + 32, 12);
    hd_copy(tp + 44, tb + 12, 20);
    hd_zero(tp + 64, 12);
    hd_copy(tp + 76, ub + 12, 20);
    hd_zero(tp + 96, 12);
    hd_copy(tp + 108, vb + 12, 20);
    let d = bufaddr(fe_dbb);
    hd_zero(d, 12);
    hd_copy(d + 12, cb + 12, 20);
    w_to_be(d, 32, a + 64);
    w_to_be(d, 64, liq);
    return np_emit(bufaddr(fe_fmb), 4, tp, d, 96);
}

// burn's step after the op (gen0's burn: the checks and the writes; a:
// userToken, validatorToken, liquidity, to, the caller; the amounts in its
// ghosts out and out_b): the user token's transfer of its amount to to,
// the validator token's, Burn(caller, userToken, validatorToken, amounts,
// liquidity, to).
@total @span(a, 256) fn fe_burn_em(a: u64) -> PcStatus {
    fe_init();
    fe_args = 0;
    let ub = fe_bw(16);
    w_to_be(ub, 0, a);
    let ut = ub + 12;
    let vb = fe_bw(17);
    w_to_be(vb, 0, a + 32);
    let vt = vb + 12;
    let tb = fe_bw(18);
    w_to_be(tb, 0, a + 96);
    let to20 = tb + 12;
    let cb = fe_bw(20);
    w_to_be(cb, 0, a + 128);
    let au = np_tw(43);
    let av = np_tw(44);
    tlg_fee_manager_node_get(au, tlg_fee_manager_node_S_out, a, a);
    tlg_fee_manager_node_get(av, tlg_fee_manager_node_S_out_b, a, a);
    if np_is_tip20(ut) == 0 || np_is_tip20(vt) == 0 {   // usd_ok proved both; Tip20Addr wants it here
        return np_rev(FE_E_INVALID_TOKEN);
    }
    let r = np_t20_xfer(ut, bufaddr(fe_fmb), to20, au);
    if r != PcStatus.Ok {
        return r;
    }
    r = np_t20_xfer(vt, bufaddr(fe_fmb), to20, av);
    if r != PcStatus.Ok {
        return r;
    }
    let tp = bufaddr(fe_tpb);
    hd_copy(tp, bufaddr(fe_tb), 32);
    hd_zero(tp + 32, 12);
    hd_copy(tp + 44, cb + 12, 20);
    hd_zero(tp + 64, 12);
    hd_copy(tp + 76, ut, 20);
    hd_zero(tp + 96, 12);
    hd_copy(tp + 108, vt, 20);
    let d = bufaddr(fe_dbb);
    w_to_be(d, 0, au);
    w_to_be(d, 32, av);
    w_to_be(d, 64, a + 64);
    hd_zero(d + 96, 12);
    hd_copy(d + 108, to20, 20);
    return np_emit(bufaddr(fe_fmb), 4, tp, d, 128);
}

