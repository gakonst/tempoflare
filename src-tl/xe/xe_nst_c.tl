// xe_nst_c.tl: the node-state accessors xe's two backends share
// (src-tl/xe/xe_nst.tl over store/state.tl, src-tl/xe/xe_nst_d3.tl over
// disk3): reads through the node's state interface that keep no record
// handle and read no journal. Linked before either.
//
// Checked.

@deterministic;

// The record of slot k32 of a20, 0 when there is none yet.
@span(a20, 20, k32, 32) fn xn_find(a20: u64, k32: u64) -> u64 {
    return state_hint_find(a20, k32);
}

// 1 when the account at a20 exists (a record that is not deleted).
@span(a20, 20) fn xn_exists(a20: u64) -> u64 {
    if state_exists(a20) != 0 {
        return 1;
    }
    return 0;
}

// The configuration commitment of the account at a20 (TIP-1111, T14+; zero
// for none) into out32. 1 when the state answered.
@span(a20, 20, out32, 32) fn xn_cc(a20: u64, out32: u64) -> u64 {
    if state_config_commitment(a20, out32) != IfRes.Ok {
        return 0;
    }
    return 1;
}

// The trie key t32 = keccak256(k32) of slot key k32, for the next write
// that makes k32's record (it would hash it again otherwise).
@total @span(k32, 32, t32, 32) fn xn_offer(k32: u64, t32: u64) -> u64 {
    return state_hslot_offer(k32, t32);
}

// The account at a20: its nonce (if_nonce) and whether it has code, as
// 2 * nonce + (code != empty); the balance and code hash into the 64 bytes
// at b. U64 max when the state did not answer.
@span(a20, 20, b, 64) fn xn_acct(a20: u64, b: u64) -> u64 {
    if state_account(a20, b, b + 32) != IfRes.Ok {
        return 18446744073709551615;
    }
    let n = if_nonce;
    if n > 4611686018427387903 {
        n = 4611686018427387903;
    }
    let c = 0;
    // keccak256 of empty code: c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470
    if load64(b + 32) != 0x3c23f7860146d2c5 || load64(b + 40) != 0xc003c7dcb27d7e92 || load64(b + 48) != 0x3b2782ca53b600e5 || load64(b + 56) != 0x70a4855d04d8fa7b {
        c = 1;
    }
    return 2 * n + c;
}
