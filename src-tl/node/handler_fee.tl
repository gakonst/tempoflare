// node handler_fee.tl: fee paths of the transaction handler
// (node/handler.tl), checked: the fee-manager setUserToken call that names
// the fee token, and the fee AMM liquidity reservation (TipFeeManager
// reserve_fee_liquidity). Globals and helpers stay in handler.tl, which is
// built first.

@deterministic;

// resolve_fee_token's call-named tokens (evm/src/fee_manager.rs), for the
// first call (to20, data, n bytes; to20 0 for a create). The calls are
// decoded with alloy's default abi_decode on every fork: no validation, so
// an address is the low 20 bytes of its word and trailing bytes are fine.
// setUserToken(token) to the fee manager: token into hd_fee_token, 1.
// has_to is 0 for a create (to20 is then not read), else to20 holds 20 bytes.
@span(to20, 20, data, n) fn hd_fee_set_user(has_to: u64, to20: u64, data: u64, n: u64) -> u64 {
    if has_to == 0 {
        return 0;
    }
    if hd_eqs(to20, hd_afm(), 20) == 0 {
        return 0;
    }
    if n < 36 {
        return 0;
    }
    if hd_get32be(data) != 0xe7897444 {
        return 0;
    }
    hd_copy(hd_ftok(), data + 16, 20);
    return 1;
}

// reserve_fee_liquidity (tip_fee_manager/mod.rs:190) after hd_fee_route:
// T1C+, a direct route writes pending_fee_swap_reservation[pool_id(user,
// validator)] = compute_amount_out(max) (hd_fpw(8)); a two-hop route (T5+)
// writes out1 for pool (user, mid), out2 (hd_fpw(11)) for pool (mid,
// validator) and two_hop_intermediate = mid. Unmetered journaled transient
// writes. Returns 1 when an amount does not fit u128 (under_overflow: the
// transaction is invalid).
const HD_FM_RESV = 6;
const HD_FM_HOP = 7;

fn hd_fee_reserve() -> u64 {
    if tempo_before(Fork.T1C) || hd_eqs(hd_ftok(), hd_vtok(), 20) {
        return 0;
    }
    if hd_iszero(hd_fhop(), 20) {
        return hd_fee_resv(hd_ftok(), hd_vtok(), hd_fpw(8));
    }
    let t = hd_fpw(12);
    w_to_be(t, 0, hd_fpw(8));
    if hd_iszero(t, 16) == 0 {
        return 1;
    }
    let mid = hd_fpw(14);
    hd_zero(mid, 32);
    hd_copy(mid + 12, hd_fhop(), 20);
    hd_fee_resv(hd_ftok(), mid + 12, hd_fpw(8));
    hd_fee_resv(mid + 12, hd_vtok(), hd_fpw(11));
    let k = hd_fpw(13);
    hd_zero(k, 32);
    store8(k + 31, HD_FM_HOP);
    return hd_fm_twrite(k, mid);
}

// pending_fee_swap_reservation[pool_id(user20, val20)] = amt (word, u128).
@span(user20, 20, val20, 20) fn hd_fee_resv(user20: Addr20, val20: Addr20, amt: AmountW) -> u64 {
    let t = hd_fpw(12);
    w_to_be(t, 0, amt);
    if hd_iszero(t, 16) == 0 {
        return 1;
    }
    let b = hd_fpb();
    hd_zero(b, 64);
    hd_copy(b + 12, user20, 20);
    hd_copy(b + 44, val20, 20);
    let k = hd_fpw(13);
    keccak256(b, 64, k);
    hd_map(k, k, 32, HD_FM_RESV);
    return hd_fm_twrite(k, t);
}

