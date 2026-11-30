// node pc_chan.tl: TIP-1034 TIP20ChannelReserve 0x4d50500000.. at the node
// level. Reference: tempoxyz/tempo
// crates/precompiles/src/tip20_channel_reserve/{mod.rs,dispatch.rs},
// tip20/mod.rs channel_reserve_transfer, storage_credits/mod.rs.
//
// open, topUp, requestClose, settle, close and withdraw on every fork
// (pre-T12: ensure_authorized_as role checks, system_transfer_from into the
// reserve and TIP20 transfer out of it, with the state write or delete
// before the transfer; T12+: channel_reserve_transfer, state committed after
// delivery), with the handler-seeded open context hash (handler.tl
// hd_chctx), and the views, getChannelStatesBatch and getVoucherDigest
// included.
//
// Layout: channel_states 0 (mapping bytes32 -> PackedChannelState: settled
// u96 bytes 20..32, deposit u96 bytes 8..20, close_requested_at u32 bytes
// 4..8, uses_logical_receive_policy_sender byte 3), channel_storage_credits
// 1 (mapping address -> u64), transient opened_this_tx 2 (mapping bytes32 ->
// bool) and channel_open_context_hash 3. StorageCredits 0x1060..: balance slot =
// account word (persistent), TransientState at the same key (transient:
// limbs [mode, budget, 0, pending_refunds]).

@deterministic;

const CH_GRACE = 900;
const CH_E_NOT_FOUND = 0x1e07dd94;
const CH_E_NOT_PAYER = 0x1435e357;
const CH_E_NOT_PAYEE_OP = 0x626a2a3d;
const CH_E_INVALID_SIG = 0x8baa579f;
const CH_E_EXCEEDS = 0xbd0d7138;
const CH_E_NOT_INCREASING = 0x32d2c1a3;
const CH_E_CAPTURE = 0xc91833a1;
const CH_E_NOT_READY = 0x02b81e29;
const CH_E_OVERFLOW = 0x1132981b;
const CH_E_INVALID_TOKEN = 0xc1ab6dc1;   // TIP20Error::InvalidToken()
const CH_E_ROOT_RETIRED = 0x5eb7b977;    // RootKeyRetired(address)

var ch_inited: u64;
var ch_a: u64;           // 0x4d50.. (20 of 32 bytes), for the generated module; this file names ch_ab
var ch_ab: [u8; 32];     // the reserve's address
var ch_acb: [u8; 32];    // the same 32 bytes, ch_a's (the generated module's)

@total @span(return, 32) fn ch_acb_at() -> u64 {
    return bufaddr(ch_acb);
}
var ch_b_buf: [u8; 1024]; // scratch words (ch_bw)
var ch_idb: [u8; 32];    // channel id
var ch_skb: [u8; 32];    // channel state slot
var ch_cib: [u8; 288];   // compute_channel_id_inner's preimage
var ch_stb: [u8; 32];    // channel state value
var ch_tb: [u8; 192];    // event signatures, 32 each at CH_T_*
const CH_T_TOPUP = 0;
const CH_T_CANCEL = 1;
const CH_T_CLOSEREQ = 2;
const CH_T_SETTLED = 3;
const CH_T_CLOSED = 4;
const CH_T_OPENED = 5;
var ch_evb: [u8; 128];   // an event's four topics
var ch_db: [u8; 128];    // an event's data (up to 96 bytes)
var ch_kb: [u8; 96];     // mainnet and testnet domain separators, the voucher typehash
var ch_dgb: [u8; 96];    // ch_digest's preimages
var ch_ptb: [u8; 32];    // resolved payee of open / topUp (20)
var ch_domb: [u8; 160];  // domain_separator_inner's ABI encoding

@once @total fn ch_init() -> u64 {
    if ch_inited == 1 {
        return 0;
    }
    ch_inited = 1;
    np_put20(ch_acb_at(), 0x4d505000);
    ch_a = ch_acb_at();
    store8(bufaddr(ch_ab), 0x4d);
    store8(bufaddr(ch_ab) + 1, 0x50);
    store8(bufaddr(ch_ab) + 2, 0x50);
    np_put32(bufaddr(ch_tb) + 0, 0x2a96f534665f3150, 0x977dd4c35d91373c, 0x74030288edbb3cf8, 0x3c527dd25012364f);
    np_put32(bufaddr(ch_tb) + 32, 0x6bbcbc59913c43e5, 0x67847487b95410b0, 0xb65cf253531b1c65, 0x05b21f8359c838fe);
    np_put32(bufaddr(ch_tb) + 64, 0xf5a36fc00a96cbb9, 0xcf1f8f59299165e1, 0xd8ffffe94396d829, 0x04b4da524d16bbce);
    np_put32(bufaddr(ch_tb) + 96, 0x11c4e4c79ad88024, 0x31b44c15047ed1dd, 0xb82fbfc1abd452c7, 0x65f7ee3990df1399);
    np_put32(bufaddr(ch_tb) + 128, 0x5613aed96d5bf39f, 0x928408dbe1d41434, 0x90b9bb5957eac2dd, 0x8e69b5dc4b2206e6);
    np_put32(bufaddr(ch_tb) + 160, 0xdebaba36f0e9c797, 0x8f536fed432d9360, 0xb1f9646d7ca88531, 0xc34c3eae43f154a7);
    np_put32(bufaddr(ch_kb), 0x6465ffa0b0c1e7cf, 0xc1a894ba54d79615, 0xbc06fd7cc9cfec55, 0x8f3df82189d17367);
    np_put32(bufaddr(ch_kb) + 32, 0xa3aa475070603a80, 0x823360e5a4a0d3b4, 0xfe2cd4e82a109ee3, 0xc21a4640a199688d);
    np_put32(bufaddr(ch_kb) + 64, 0x4730b4b2fe8de522, 0x475e80e010877c5b, 0x58ad10eb07fd0436, 0x615ee123f743bbe8);
    // EIP712_DOMAIN_TYPEHASH, NAME_HASH ("TIP20 Channel Reserve"), VERSION_HASH ("1")
    np_put32(bufaddr(ch_domb), 0x8b73c3c69bb8fe3d, 0x512ecc4cf759cc79, 0x239f7b179b0ffaca, 0xa9a75d522b39400f);
    np_put32(bufaddr(ch_domb) + 32, 0x131992c67b15deae, 0x2fea2ee6e0448ff6, 0x217787c4722ce1b4, 0x6fba946132054433);
    np_put32(bufaddr(ch_domb) + 64, 0xc89efdaa54c0f20c, 0x7adf612882df0950, 0xf5a951637e0307cd, 0xcb4c672f298b8bc6);
    hd_copy(bufaddr(ch_domb) + 140, bufaddr(ch_ab), 20);
    return 0;
}

@total @span(return, 32) @pre(k <= 31) fn ch_bw(k: u64) -> u64 {
    return bufaddr(ch_b_buf) + 32 * k;      // k < 32
}

// ---- descriptor (7 static words at argument 0) ------------------------------

@total @span(return, 20) fn ch_payer(inp: u64) -> u64 { return np_arg_addr(inp, 0); }
@total @span(return, 20) fn ch_payee(inp: u64) -> u64 { return np_arg_addr(inp, 1); }
@total @span(return, 20) fn ch_oper(inp: u64) -> u64 { return np_arg_addr(inp, 2); }
@total @span(return, 20) fn ch_token(inp: u64) -> u64 { return np_arg_addr(inp, 3); }
@total @span(return, 20) fn ch_signer(inp: u64) -> u64 { return np_arg_addr(inp, 5); }

// Before T11 alloy decodes without validation: an address keeps its low 20
// bytes and a uint96 its low 12, and Rust re-encodes them clean into the
// channel-id preimage, the digest, events, storage and echoed descriptors.
// The static head words of sel are copied to ch_cin with those high bytes
// zeroed (bit i of am: address word i, of um: uint96 word i), so every
// raw-word use reads the decoded value; dynamic bytes stay in the raw input.
var ch_cin: [u8; 324];   // 4 + 32 * 10

@total @span(inp, n) fn ch_canon(inp: u64, n: u64, sel: u64) -> u64 {
    let nw = 0;
    let am = 0;
    let um = 0;
    if sel == 0xdc48471e || sel == 0x675402e5 || sel == 0x97fb5104 || sel == 0x73b57f74 || sel == 0x41e2c664 || sel == 0xeef95313 || sel == 0x185eeeac {
        nw = 7;
        am = 0x2f;                             // payer, payee, operator, token, signer
        if sel == 0xdc48471e { nw = 8; um = 0x80; }
        if sel == 0x97fb5104 { nw = 8; um = 0x80; }
        if sel == 0x73b57f74 { nw = 9; um = 0x180; }
    } else if sel == 0xedc53b00 {
        nw = 6;
        am = 0x27;                             // payee, operator, token, signer
        um = 0x08;                             // deposit
    } else if sel == 0xf3b349e8 {
        nw = 2;
        um = 0x02;
    }
    if nw == 0 || tempo_at(Fork.T11) || n < 4 + 32 * nw {
        return inp;
    }
    let c = bufaddr(ch_cin);
    let len = 4 + 32 * nw;                 // nw <= 9: len <= 292
    hd_copy(mem_sl(c, 324, 0, len), mem_sl(inp, n, 0, len), len);
    let i = 0;
    while i < nw fuel 10 {
        if (am >> i) & 1 {
            hd_zero(c + 4 + 32 * i, 12);
        }
        if (um >> i) & 1 {
            hd_zero(c + 4 + 32 * i, 20);
        }
        i = i + 1;
    }
    return c;
}

// compute_channel_id_inner over the descriptor (7 words at argument 0 of
// inp) into bufaddr(ch_idb).
@total fn ch_compute_id(inp: u64) -> PcStatus {
    let b = bufaddr(ch_cib);
    let i = 0;
    while i < 7 fuel 7 {
        hd_copy(b + 32 * i, np_arg(inp, i), 32);
        i = i + 1;
    }
    return ch_hash_id();
}

// compute_channel_id_inner over the 7 words already in ch_cib into bufaddr(ch_idb).
@total fn ch_hash_id() -> PcStatus {
    let b = bufaddr(ch_cib);
    hd_zero(b + 224, 12);
    hd_copy(b + 236, bufaddr(ch_ab), 20);
    hd_zero(b + 256, 24);
    hd_put64be(b + 280, np_chain);
    return np_t20_keccak(b, 288, bufaddr(ch_idb));
}

// channel_states[bufaddr(ch_idb)] into bufaddr(ch_stb) (slot bufaddr(ch_skb)).
@total fn ch_load() -> PcStatus {
    hd_map(bufaddr(ch_skb), bufaddr(ch_idb), 32, 0);
    return np_sload(bufaddr(ch_ab), bufaddr(ch_skb), bufaddr(ch_stb));
}

@total fn ch_exists() -> u64 {
    return hd_iszero(bufaddr(ch_stb) + 8, 12) == 0;
}

// Field words (u96 as a word) of bufaddr(ch_stb).
@total fn ch_settled(d: u64) -> u64 {
    w_zero(d);
    w_from_be(d, bufaddr(ch_stb), 20, 12);
    return 0;
}

@total fn ch_deposit(d: u64) -> u64 {
    w_zero(d);
    w_from_be(d, bufaddr(ch_stb), 8, 12);
    return 0;
}

@total fn ch_close_at() -> u64 {
    return np_be(bufaddr(ch_stb) + 4, 4);
}

// Stores word w (< 2^96) into bufaddr(ch_stb) bytes off..off+12.
@total @pre(off <= 20) fn ch_put96(off: Off, w: u64) -> u64 {
    let t = ch_bw(24);
    w_to_be(t, 0, w);
    hd_copy(bufaddr(ch_stb) + off, t + 20, 12);
    return 0;
}

@total fn ch_fits96(w: u64) -> u64 {
    let t = ch_bw(24);
    w_to_be(t, 0, w);
    return hd_iszero(t, 20);
}

// preserve_storage_credits(self) (T7+).
@total fn ch_preserve() -> PcStatus {
    if tempo_before(Fork.T7) {
        return PcStatus.Ok;
    }
    return tlg_storage_credits_do_end_budget(bufaddr(ch_ab));
}

// ensure_transfer_authorized(from, to) (is_transfer_authorized).
@total @span(tok, 20, from20, 20, to20, 20) fn ch_xfer_auth(tok: u64, from20: u64, to20: u64) -> PcStatus {
    let r = tlg_tip403_registry_do_token_policy_id(tok);
    if r != PcStatus.Ok {
        return r;
    }
    let pid = tlg_tip403_registry_rd_view_out;
    r = tlg_tip403_registry_do_is_authorized_as(pid, from20, NpRole.Sender);
    if r != PcStatus.Ok {
        return r;
    }
    let s = tlg_tip403_registry_rd_auth_out;
    if tempo_at(Fork.T2) && s == 0 {
        return np_rev(E_POLICY_FORBIDS);
    }
    r = tlg_tip403_registry_do_is_authorized_as(pid, to20, NpRole.Recipient);
    if r != PcStatus.Ok {
        return r;
    }
    if s == 0 || tlg_tip403_registry_rd_auth_out == 0 {
        return np_rev(E_POLICY_FORBIDS);
    }
    return PcStatus.Ok;
}

// ensure_receive_policy_authorized(sender, receiver).
@total fn ch_recv_auth(tok: u64, sender20: u64, recv20: u64) -> PcStatus {
    let r = tlg_tip403_registry_do_check_receive_policy(tok, sender20, recv20);
    if r != PcStatus.Ok {
        return r;
    }
    if tlg_tip403_registry_rd_view_out != 0 {
        return np_rev(E_POLICY_FORBIDS);
    }
    return PcStatus.Ok;
}

// TIP20 channel_reserve_transfer(from, to, amount word, receive_policy_sender).
fn ch_crt(tok: Tip20Addr, from20: u64, to20: u64, amount: u64, rps20: u64) -> PcStatus {
    let r = np_t20_paused(tok);
    if r != PcStatus.Ok {
        return r;
    }
    if np_flag {
        return np_rev(E_PAUSED);
    }
    if np_is_tip20(to20) {
        return np_rev(E_INVALID_RECIPIENT);
    }
    if np_nz20(to20) == 0 {
        return np_rev(E_INVALID_RECIPIENT);
    }
    r = np_kc_authorize(from20, tok, amount);
    if r != PcStatus.Ok {
        return r;
    }
    if hd_eq(to20, np_a_guard, 20) {
        return np_rev(E_ADDRESS_RESERVED);
    }
    r = ch_recv_auth(tok, rps20, to20);
    if r != PcStatus.Ok {
        return r;
    }
    return np_t20_move(tok, from20, to20, amount);
}

// Recipient::resolve(a20).target for the admission checks of open and
// topUp (no transfer goes to it): the master of a registered virtual
// address (copied out), else a20.
@total @span(a20, 20, return, 20) fn ch_target(a20: u64) -> u64 {
    if np_rv == 0 {
        return a20;
    }
    np_rv = 0;
    hd_copy(bufaddr(ch_ptb), bufaddr(np_rvmb), 20);
    return bufaddr(ch_ptb);
}

// A T12 payout from the reserve: Recipient::resolve(to), with auth20
// ensure_transfer_authorized(auth20, target) when ck, channel_reserve_transfer to
// the target (its Transfer names a virtual to), then the forwarding
// Transfer(virtual, master).
fn ch_payout(tok: Tip20Addr, to20: u64, amount: u64, rps20: u64, auth20: u64, ck: u64) -> PcStatus {
    let r = np_t20_recipient(to20);
    if r != PcStatus.Ok {
        return r;
    }
    let t = np_t20_rto(to20);
    if ck != 0 {
        r = ch_xfer_auth(tok, auth20, t);
    }
    if r == PcStatus.Ok {
        r = ch_crt(tok, bufaddr(ch_ab), t, amount, rps20);
    }
    if r == PcStatus.Ok {
        r = np_t20_hop(tok, amount);
    }
    np_rv = 0;
    return r;
}

// receive_policy_sender of bufaddr(ch_stb) for payer.
@total fn ch_rps(payer20: u64) -> u64 {
    if load8(bufaddr(ch_stb) + 3) != 0 {
        return payer20;
    }
    return bufaddr(ch_ab);
}

// Event with topics (signature k, bufaddr(ch_idb), payer, payee) and n data bytes at
// data.
@total @span(payer20, 20, payee20, 20, data, n) @pre(k <= CH_T_OPENED && n <= 192) fn ch_emit(k: u64, payer20: u64, payee20: u64, data: u64, n: u64) -> PcStatus {
    let tp = bufaddr(ch_evb);
    hd_copy(tp, bufaddr(ch_tb) + 32 * k, 32);
    hd_copy(tp + 32, bufaddr(ch_idb), 32);
    hd_zero(tp + 64, 12);
    hd_copy(tp + 76, payer20, 20);
    hd_zero(tp + 96, 12);
    hd_copy(tp + 108, payee20, 20);
    return np_emit(bufaddr(ch_ab), 4, tp, data, n);
}

// The domain separator for the env's chain into out32.
@total @span(out32, 32) fn ch_domain(out32: u64) -> PcStatus {
    let c = np_chain;
    if c == 4217 {
        hd_copy(out32, bufaddr(ch_kb), 32);
        return PcStatus.Ok;
    }
    if c == 42431 {
        hd_copy(out32, bufaddr(ch_kb) + 32, 32);
        return PcStatus.Ok;
    }
    // domain_separator_inner(chain_id): keccak(abi_encode(typehash, name,
    // version, chain_id, address)), unmetered.
    hd_put64be(bufaddr(ch_domb) + 120, c);
    keccak256(bufaddr(ch_domb), 160, out32);
    return PcStatus.Ok;
}

// get_voucher_digest_inner(bufaddr(ch_idb)-like id32, cumulative word at cum32) into out32.
@total @span(id32, 32, cum32, 32) fn ch_digest(id32: u64, cum32: u64, out32: u64) -> PcStatus {
    let b = bufaddr(ch_dgb);
    hd_copy(b, bufaddr(ch_kb) + 64, 32);
    hd_copy(b + 32, id32, 32);
    hd_copy(b + 64, cum32, 32);
    let sh = ch_bw(25);
    let r = np_t20_keccak(b, 96, sh);
    if r != PcStatus.Ok {
        return r;
    }
    store8(b, 0x19);
    store8(b + 1, 0x01);
    r = ch_domain(b + 2);
    if r != PcStatus.Ok {
        return r;
    }
    hd_copy(b + 34, sh, 32);
    return np_t20_keccak(b, 66, out32);
}

// validate_voucher: the signature (bytes argument at head index si) over
// (bufaddr(ch_idb), cum32) must recover the expected signer. raw is the call input as
// sent, inp its canonical head (ch_cin or raw).
@total @span(raw, n, cum32, 32) fn ch_voucher(inp: u64, raw: u64, n: u64, si: u64, cum32: u64) -> PcStatus {
    let o = np_arg_boff(raw, n, si);
    let sl = np_dn;
    if o > n || sl > n - o {
        return np_rev_empty();
    }
    let dg = ch_bw(26);
    let r = ch_digest(bufaddr(ch_idb), cum32, dg);
    if r != PcStatus.Ok {
        return r;
    }
    let who = ch_bw(27);
    r = np_sig_at(dg, raw + o, n - o, sl, who);
    // recover's errors all map to InvalidSignature, OutOfGas from its
    // base verification charge included (np_use spends nothing on failure,
    // as GasTracker::deduct_gas)
    if r == PcStatus.Rev || r == PcStatus.Oog {
        return np_rev(CH_E_INVALID_SIG);
    }
    if r != PcStatus.Ok {
        return r;
    }
    let sg = ch_signer(inp);
    if hd_iszero(sg, 20) {
        if hd_eq(who, ch_payer(inp), 20) == 0 {
            return np_rev(CH_E_INVALID_SIG);
        }
        return PcStatus.Ok;
    }
    if hd_eq(who, sg, 20) == 0 {
        return np_rev(CH_E_INVALID_SIG);
    }
    return PcStatus.Ok;
}

// The voucher signer: sg20, or dflt20 when sg20 is zero.
@total @span(sg20, 20, dflt20, 20, return, 20) fn ch_signer_or(sg20: u64, dflt20: u64) -> u64 {
    if hd_iszero(sg20, 20) {
        return dflt20;
    }
    return sg20;
}

// ensure_payee_or_operator(caller).
@total @span(caller20, 20) fn ch_payee_or_op(inp: u64, caller20: u64) -> PcStatus {
    if hd_eqs(caller20, ch_payee(inp), 20) {
        return PcStatus.Ok;
    }
    if hd_iszero(ch_oper(inp), 20) == 0 && hd_eqs(caller20, ch_oper(inp), 20) {
        return PcStatus.Ok;
    }
    return np_rev(CH_E_NOT_PAYEE_OP);
}

// channel_storage_credits is a Mapping<Address, u64>: the reference reads it
// with u64::from_word, which fails with under_overflow, Panic(0x11), when the
// stored word is above u64::MAX (as StorageCredits' balanceOf, tempolang#673;
// gen0 checks its own cells so, tests/gen0/bad_narrow_ret.tl). The word at v
// fits, or the call reverts with Panic(0x11).
fn ch_credits_fit(v: u64) -> PcStatus {
    if hd_iszero(v, 24) == 1 {
        return PcStatus.Ok;
    }
    np_rev(0x4e487b71);
    hd_zero(np_o() + 4, 32);
    store8(np_o() + 35, 0x11);
    np_out_len = 36;
    return PcStatus.Rev;
}

// credit_channel_storage_slots(payer, slots).
fn ch_credit_slots(payer20: u64, slots: u64) -> PcStatus {
    if slots == 0 {
        return PcStatus.Ok;
    }
    let k = ch_bw(28);
    hd_map(k, payer20, 20, 1);
    let v = ch_bw(29);
    let r = np_sload(bufaddr(ch_ab), k, v);
    if r != PcStatus.Ok {
        return r;
    }
    r = ch_credits_fit(v);
    if r != PcStatus.Ok {
        return r;
    }
    let cur = np_be(v + 24, 8);
    let up = wadd(cur, slots);
    if up < cur {
        up = TP_MAX;
    }
    hd_zero(v, 24);
    hd_put64be(v + 24, up);
    if cur != 0 {
        return np_sstore(bufaddr(ch_ab), k, v);
    }
    // with_budget(self, 1, write): Direct with budget 1, measure, back to Preserve
    r = tlg_storage_credits_do_set_budget(bufaddr(ch_ab), 1);
    if r != PcStatus.Ok {
        return r;
    }
    r = tlg_storage_credits_read_credits(bufaddr(ch_ab));
    if r != PcStatus.Ok {
        return r;
    }
    let before = tlg_storage_credits_rd_credits;
    r = np_sstore(bufaddr(ch_ab), k, v);
    if r != PcStatus.Ok {
        return r;
    }
    r = tlg_storage_credits_read_credits(bufaddr(ch_ab));
    if r != PcStatus.Ok {
        return r;
    }
    let after = tlg_storage_credits_rd_credits;
    r = tlg_storage_credits_do_end_budget(bufaddr(ch_ab));
    if r != PcStatus.Ok {
        return r;
    }
    if before != wadd(after, 1) {      // after + 1 cannot wrap: the clear minted 1
        return np_uns(84);  // Fatal in the reference; unreachable: the clear minted 1, the write spends 1
    }
    return PcStatus.Ok;
}

// delete_channel_state_and_credit_payer(bufaddr(ch_idb), payer).
fn ch_delete(payer20: u64) -> PcStatus {
    let z = ch_bw(30);
    hd_zero(z, 32);
    if tempo_before(Fork.T7) {
        return np_sstore(bufaddr(ch_ab), bufaddr(ch_skb), z);
    }
    let r = tlg_storage_credits_read_credits(bufaddr(ch_ab));
    if r != PcStatus.Ok {
        return r;
    }
    let before = tlg_storage_credits_rd_credits;
    r = np_sstore(bufaddr(ch_ab), bufaddr(ch_skb), z);
    if r != PcStatus.Ok {
        return r;
    }
    r = tlg_storage_credits_read_credits(bufaddr(ch_ab));
    if r != PcStatus.Ok {
        return r;
    }
    if tlg_storage_credits_rd_credits < before {
        return np_uns(85);   // Fatal in the reference; unreachable: a clear only mints
    }
    return ch_credit_slots(payer20, tlg_storage_credits_rd_credits - before);
}

// ---- operations ---------------------------------------------------------------
// T12+ moves tokens with channel_reserve_transfer after the policy checks;
// before T12 each operation keeps its legacy order: ensure_authorized_as,
// the state write or delete, then TIP20 transfer(self, ...) (settle, close,
// withdraw) or system_transfer_from (topUp).

// ensure_authorized_as([(who, role)]) on token tok.
@total fn ch_auth_as(tok: u64, who20: u64, role: NpRole) -> PcStatus {
    let r = tlg_tip403_registry_do_token_policy_id(tok);
    if r != PcStatus.Ok {
        return r;
    }
    r = tlg_tip403_registry_do_is_authorized_as(tlg_tip403_registry_rd_view_out, who20, role);
    if r != PcStatus.Ok {
        return r;
    }
    if tlg_tip403_registry_rd_auth_out == 0 {
        return np_rev(E_POLICY_FORBIDS);
    }
    return PcStatus.Ok;
}

// TIP20 transfer(self, {to, amount}): the reserve sends amount word.
fn ch_send(tok: Tip20Addr, to20: u64, amount: u64) -> PcStatus {
    return np_t20_xfer(tok, bufaddr(ch_ab), to20, amount);
}

// Common prologue: preserve, channel id, existing state.
@total fn ch_prologue(inp: u64) -> PcStatus {
    let r = ch_preserve();
    if r != PcStatus.Ok {
        return r;
    }
    r = ch_compute_id(inp);
    if r != PcStatus.Ok {
        return r;
    }
    r = ch_load();
    if r != PcStatus.Ok {
        return r;
    }
    if ch_exists() == 0 {
        return np_rev(CH_E_NOT_FOUND);
    }
    return PcStatus.Ok;
}

fn ch_top_up(caller20: u64, inp: u64) -> PcStatus {
    let r = ch_prologue(inp);
    if r != PcStatus.Ok {
        return r;
    }
    let payer = ch_payer(inp);
    if hd_eq(caller20, payer, 20) == 0 {
        return np_rev(CH_E_NOT_PAYER);
    }
    let add = np_tw(50);
    w_from_be(add, np_arg(inp, 7), 0, 32);
    let had = ch_close_at() != 0;
    if w_is_zero(add) && had == 0 {
        np_out_len = 0;
        return PcStatus.Ok;
    }
    let dep = np_tw(51);
    ch_deposit(dep);
    if w_is_zero(add) == 0 {
        // ensure_voucher_signer_active(expected_signer(descriptor))
        let sg = ch_signer_or(ch_signer(inp), payer);
        r = np_retired_root(sg);
        if r != PcStatus.Ok {
            return r;
        }
        if np_flag {
            return np_rev_addr(CH_E_ROOT_RETIRED, sg);
        }
        w_add(dep, dep, add);
        if ch_fits96(dep) == 0 {
            return np_rev(CH_E_OVERFLOW);
        }
        ch_put96(8, dep);
        let tok = ch_token(inp);
        if np_is_tip20(tok) == 0 {
            return np_rev(CH_E_INVALID_TOKEN);
        }
        r = np_t20_recipient(ch_payee(inp));             // Recipient::resolve(payee)
        if r != PcStatus.Ok {
            return r;
        }
        let payee = ch_target(ch_payee(inp));
        if tempo_at(Fork.T12) {
            r = ch_xfer_auth(tok, caller20, payee);
            if r != PcStatus.Ok {
                return r;
            }
            r = ch_recv_auth(tok, ch_rps(caller20), payee);
            if r != PcStatus.Ok {
                return r;
            }
            r = ch_crt(tok, caller20, bufaddr(ch_ab), add, caller20);
            if r != PcStatus.Ok {
                return r;
            }
        } else {
            r = ch_auth_as(tok, payee, NpRole.Recipient);
            if r != PcStatus.Ok {
                return r;
            }
            // system_transfer_from(self, payer, additional)
            r = np_t20_sys_move(tok, caller20, bufaddr(ch_ab), add);
            if r != PcStatus.Ok {
                return r;
            }
        }
    }
    if had {
        hd_zero(bufaddr(ch_stb) + 4, 4);
    }
    r = np_sstore(bufaddr(ch_ab), bufaddr(ch_skb), bufaddr(ch_stb));
    if r != PcStatus.Ok {
        return r;
    }
    if had {
        r = ch_emit(CH_T_CANCEL, payer, ch_payee(inp), bufaddr(ch_b_buf), 0);
        if r != PcStatus.Ok {
            return r;
        }
    }
    let d = bufaddr(ch_db);
    w_to_be(d, 0, add);
    w_to_be(d, 32, dep);
    r = ch_emit(CH_T_TOPUP, payer, ch_payee(inp), d, 64);
    if r != PcStatus.Ok {
        return r;
    }
    np_out_len = 0;
    return PcStatus.Ok;
}

fn ch_request_close(caller20: u64, inp: u64) -> PcStatus {
    let r = ch_prologue(inp);
    if r != PcStatus.Ok {
        return r;
    }
    let payer = ch_payer(inp);
    if hd_eq(caller20, payer, 20) == 0 {
        return np_rev(CH_E_NOT_PAYER);
    }
    np_out_len = 0;
    if ch_close_at() != 0 {
        return PcStatus.Ok;
    }
    let now = np_now;
    let n32 = now;
    if n32 > 4294967295 {
        n32 = 4294967295;
    }
    store8(bufaddr(ch_stb) + 4, (n32 >> 24) & 255);
    store8(bufaddr(ch_stb) + 5, (n32 >> 16) & 255);
    store8(bufaddr(ch_stb) + 6, (n32 >> 8) & 255);
    store8(bufaddr(ch_stb) + 7, n32 & 255);
    r = np_sstore(bufaddr(ch_ab), bufaddr(ch_skb), bufaddr(ch_stb));
    if r != PcStatus.Ok {
        return r;
    }
    let d = bufaddr(ch_db);
    hd_zero(d, 24);
    hd_put64be(d + 24, wadd(now, CH_GRACE));
    r = ch_emit(CH_T_CLOSEREQ, payer, ch_payee(inp), d, 32);
    np_out_len = 0;
    return r;
}

@span(raw, n) fn ch_settle(caller20: u64, inp: u64, raw: u64, n: u64) -> PcStatus {
    let r = ch_prologue(inp);
    if r != PcStatus.Ok {
        return r;
    }
    r = ch_payee_or_op(inp, caller20);
    if r != PcStatus.Ok {
        return r;
    }
    let cum = np_tw(50);
    w_from_be(cum, np_arg(inp, 7), 0, 32);
    let dep = np_tw(51);
    ch_deposit(dep);
    let set = np_tw(52);
    ch_settled(set);
    if w_gt(cum, dep) {
        return np_rev(CH_E_EXCEEDS);
    }
    if w_gt(cum, set) == 0 {
        return np_rev(CH_E_NOT_INCREASING);
    }
    r = ch_voucher(inp, raw, n, 8, np_arg(inp, 7));
    if r != PcStatus.Ok {
        return r;
    }
    let delta = np_tw(53);
    w_sub(delta, cum, set);
    let tok = ch_token(inp);
    if np_is_tip20(tok) == 0 {
        return np_rev(CH_E_INVALID_TOKEN);
    }
    let payer = ch_payer(inp);
    let payee = ch_payee(inp);
    if tempo_at(Fork.T12) {
        r = ch_payout(tok, payee, delta, ch_rps(payer), payer, 1);
        if r != PcStatus.Ok {
            return r;
        }
        ch_put96(20, cum);
        r = np_sstore(bufaddr(ch_ab), bufaddr(ch_skb), bufaddr(ch_stb));
        if r != PcStatus.Ok {
            return r;
        }
    } else {
        r = ch_auth_as(tok, payer, NpRole.Sender);
        if r != PcStatus.Ok {
            return r;
        }
        ch_put96(20, cum);
        r = np_sstore(bufaddr(ch_ab), bufaddr(ch_skb), bufaddr(ch_stb));
        if r != PcStatus.Ok {
            return r;
        }
        r = ch_send(tok, payee, delta);
        if r != PcStatus.Ok {
            return r;
        }
    }
    let d = bufaddr(ch_db);
    w_to_be(d, 0, cum);
    w_to_be(d, 32, delta);
    w_to_be(d, 64, cum);
    r = ch_emit(CH_T_SETTLED, payer, payee, d, 96);
    np_out_len = 0;
    return r;
}

@span(raw, n) fn ch_close(caller20: u64, inp: u64, raw: u64, n: u64) -> PcStatus {
    let r = ch_prologue(inp);
    if r != PcStatus.Ok {
        return r;
    }
    r = ch_payee_or_op(inp, caller20);
    if r != PcStatus.Ok {
        return r;
    }
    let cum = np_tw(50);
    w_from_be(cum, np_arg(inp, 7), 0, 32);
    let cap = np_tw(54);
    w_from_be(cap, np_arg(inp, 8), 0, 32);
    let dep = np_tw(51);
    ch_deposit(dep);
    let set = np_tw(52);
    ch_settled(set);
    if w_lt(cap, set) || w_gt(cap, cum) {
        return np_rev(CH_E_CAPTURE);
    }
    if w_gt(cap, dep) {
        return np_rev(CH_E_EXCEEDS);
    }
    if w_gt(cap, set) {
        r = ch_voucher(inp, raw, n, 9, np_arg(inp, 7));
        if r != PcStatus.Ok {
            return r;
        }
    }
    let delta = np_tw(53);
    w_sub(delta, cap, set);
    let refund = np_tw(55);
    w_sub(refund, dep, cap);
    let tok = ch_token(inp);
    let payer = ch_payer(inp);
    let payee = ch_payee(inp);
    if tempo_before(Fork.T12) {
        r = ch_delete(payer);
        if r != PcStatus.Ok {
            return r;
        }
        if np_is_tip20(tok) == 0 {
            return np_rev(CH_E_INVALID_TOKEN);
        }
        if w_is_zero(delta) == 0 {
            r = ch_auth_as(tok, payer, NpRole.Sender);
            if r != PcStatus.Ok {
                return r;
            }
            r = ch_send(tok, payee, delta);
            if r != PcStatus.Ok {
                return r;
            }
        }
        if w_is_zero(refund) == 0 {
            r = ch_send(tok, payer, refund);
            if r != PcStatus.Ok {
                return r;
            }
        }
        return ch_closed_ev(payer, payee, cap, refund);
    }
    if np_is_tip20(tok) == 0 {
        return np_rev(CH_E_INVALID_TOKEN);
    }
    if w_is_zero(delta) == 0 {
        r = ch_payout(tok, payee, delta, ch_rps(payer), payer, 1);
        if r != PcStatus.Ok {
            return r;
        }
    }
    if w_is_zero(refund) == 0 {
        r = ch_payout(tok, payer, refund, bufaddr(ch_ab), bufaddr(ch_ab), 0);
        if r != PcStatus.Ok {
            return r;
        }
    }
    r = ch_delete(payer);
    if r != PcStatus.Ok {
        return r;
    }
    return ch_closed_ev(payer, payee, cap, refund);
}

// ChannelClosed(id, payer, payee; settledToPayee, refundedToPayer).
@total @span(payer20, 20, payee20, 20) fn ch_closed_ev(payer20: u64, payee20: u64, settled: u64, refund: u64) -> PcStatus {
    w_to_be(bufaddr(ch_db), 0, settled);
    w_to_be(bufaddr(ch_db), 32, refund);
    let r = ch_emit(CH_T_CLOSED, payer20, payee20, bufaddr(ch_db), 64);
    np_out_len = 0;
    return r;
}

fn ch_withdraw(caller20: u64, inp: u64) -> PcStatus {
    let r = ch_prologue(inp);
    if r != PcStatus.Ok {
        return r;
    }
    let payer = ch_payer(inp);
    if hd_eq(caller20, payer, 20) == 0 {
        return np_rev(CH_E_NOT_PAYER);
    }
    let at = ch_close_at();
    if at == 0 || np_now < wadd(at, CH_GRACE) {          // at < 2^32: no wrap
        return np_rev(CH_E_NOT_READY);
    }
    let dep = np_tw(51);
    ch_deposit(dep);
    let set = np_tw(52);
    ch_settled(set);
    let refund = np_tw(55);
    w_sub(refund, dep, set);
    if tempo_before(Fork.T12) {
        r = ch_delete(payer);
        if r != PcStatus.Ok {
            return r;
        }
        if w_is_zero(refund) == 0 {
            let t = ch_token(inp);
            if np_is_tip20(t) == 0 {
                return np_rev(CH_E_INVALID_TOKEN);
            }
            r = ch_send(t, payer, refund);
            if r != PcStatus.Ok {
                return r;
            }
        }
        return ch_closed_ev(payer, ch_payee(inp), set, refund);
    }
    if w_is_zero(refund) == 0 {
        let tok = ch_token(inp);
        if np_is_tip20(tok) == 0 {
            return np_rev(CH_E_INVALID_TOKEN);
        }
        r = ch_payout(tok, payer, refund, bufaddr(ch_ab), bufaddr(ch_ab), 0);
        if r != PcStatus.Ok {
            return r;
        }
    }
    r = ch_delete(payer);
    if r != PcStatus.Ok {
        return r;
    }
    return ch_closed_ev(payer, ch_payee(inp), set, refund);
}

// State words (settled, deposit, closeRequestedAt) of bufaddr(ch_stb) at out.
@total @span(out, 96) fn ch_state_out(out: u64) -> u64 {
    hd_zero(out, 96);
    hd_copy(out + 20, bufaddr(ch_stb) + 20, 12);
    hd_copy(out + 52, bufaddr(ch_stb) + 8, 12);
    hd_copy(out + 92, bufaddr(ch_stb) + 4, 4);
    return 0;
}

// ---- open ----------------------------------------------------------------------

// Handler-seeded open context (channel_open_context_hash, transient slot 3):
// keccak256(encode_for_signing || sender) of the current transaction from
// handler.tl hd_chctx_get. Only open reads it, so the node keeps it outside
// the transient journal and charges the t_read here.

const CH_E_INVALID_PAYEE = 0xb387a238;
const CH_E_ZERO_DEPOSIT = 0x56316e87;
const CH_E_NO_CTX = 0x102f04a9;
const CH_E_EXISTS = 0x0ec0f149;
const CH_CODEBUG = 0;     // 1: CO/COR lines per open (tests/node/chan)

var ch_ow: [u8; 416];    // 7 id words (224) + event data (192)

// write_channel_state_spending_credit(payer, bufaddr(ch_idb) slot bufaddr(ch_skb), bufaddr(ch_stb)).
fn ch_write_spending(payer20: u64) -> PcStatus {
    if tempo_before(Fork.T7) {
        return np_sstore(bufaddr(ch_ab), bufaddr(ch_skb), bufaddr(ch_stb));
    }
    let k = ch_bw(18);
    hd_map(k, payer20, 20, 1);
    let v = ch_bw(19);
    let r = np_sload(bufaddr(ch_ab), k, v);
    if r != PcStatus.Ok {
        return r;
    }
    r = ch_credits_fit(v);
    if r != PcStatus.Ok {
        return r;
    }
    let cur = np_be(v + 24, 8);
    if cur == 0 {
        return np_sstore(bufaddr(ch_ab), bufaddr(ch_skb), bufaddr(ch_stb));
    }
    hd_zero(v, 32);
    r = np_sstore(bufaddr(ch_ab), k, v);
    if r != PcStatus.Ok {
        return r;
    }
    // with_budget(self, cur, write): Direct with budget cur, measure, Preserve
    r = tlg_storage_credits_do_set_budget(bufaddr(ch_ab), cur);
    if r != PcStatus.Ok {
        return r;
    }
    r = tlg_storage_credits_read_credits(bufaddr(ch_ab));
    if r != PcStatus.Ok {
        return r;
    }
    let before = tlg_storage_credits_rd_credits;
    let wr = np_sstore(bufaddr(ch_ab), bufaddr(ch_skb), bufaddr(ch_stb));
    if wr == PcStatus.Oog {
        return wr;
    }
    r = tlg_storage_credits_read_credits(bufaddr(ch_ab));
    if r != PcStatus.Ok {
        return r;
    }
    let after = tlg_storage_credits_rd_credits;
    r = tlg_storage_credits_do_end_budget(bufaddr(ch_ab));
    if r != PcStatus.Ok {
        return r;
    }
    if wr != PcStatus.Ok {
        return wr;
    }
    let spent = 0;
    if after < before {
        spent = before - after;
    }
    if spent != 1 {
        return np_uns(89);  // Fatal in the reference; unreachable: a fresh slot spends exactly 1
    }
    return ch_credit_slots(payer20, cur - spent);
}

// open(payee, operator, token, uint96 deposit, bytes32 salt, authorizedSigner).
@grant(rawstate) fn ch_open(caller20: u64, inp: u64) -> PcStatus {
    let r = ch_preserve();
    if r != PcStatus.Ok {
        return r;
    }
    let payee = np_arg_addr(inp, 0);
    let oper = np_arg_addr(inp, 1);
    let tok = np_arg_addr(inp, 2);
    let signer = np_arg_addr(inp, 5);
    if hd_iszero(payee, 20) || np_is_tip20(payee) || (np_is_virtual(payee) && (hd_iszero(oper, 20) || np_is_virtual(oper))) {
        return np_rev(CH_E_INVALID_PAYEE);
    }
    if np_is_tip20(tok) == 0 {
        return np_rev(CH_E_INVALID_TOKEN);
    }
    let dep = np_tw(51);
    w_from_be(dep, np_arg(inp, 3), 0, 32);
    if w_is_zero(dep) {
        return np_rev(CH_E_ZERO_DEPOSIT);
    }
    // ensure_voucher_signer_active(authorizedSigner, else msg_sender)
    let sg = ch_signer_or(signer, caller20);
    r = np_retired_root(sg);
    if r != PcStatus.Ok {
        return r;
    }
    if np_flag {
        return np_rev_addr(CH_E_ROOT_RETIRED, sg);
    }
    // enclosing_channel_open_context_hash: t_read of slot 3
    r = np_use(gp(GP_WARM));
    if r != PcStatus.Ok {
        return r;
    }
    let ctx = hd_chctx_get();
    if hd_iszero(ctx, 32) {
        return np_rev(CH_E_NO_CTX);
    }
    let w = bufaddr(ch_ow);
    hd_zero(w, 12);
    hd_copy(w + 12, caller20, 20);
    hd_copy(w + 32, np_arg(inp, 0), 32);
    hd_copy(w + 64, np_arg(inp, 1), 32);
    hd_copy(w + 96, np_arg(inp, 2), 32);
    hd_copy(w + 128, np_arg(inp, 4), 32);
    hd_copy(w + 160, np_arg(inp, 5), 32);
    hd_copy(w + 192, ctx, 32);
    hd_copy(bufaddr(ch_cib), w, 224);
    r = ch_hash_id();
    if r != PcStatus.Ok {
        return r;
    }
    r = ch_load();
    if r != PcStatus.Ok {
        return r;
    }
    if CH_CODEBUG == 1 {
        // "CO <block> <token> <payer> <state slot> <balance slot> <deposit>
        // <payer balance now>" (unmetered read)
        let bk = ch_bw(15);
        np_bal_slot(bk, caller20);
        let bv = ch_bw(14);
        w_to_be(bv, 0, sx_ent(hd_ent(tok, bk)) + 40);
        put(67); put(79); put(32); put_num(load64(hd_envp() + BE_NUMBER)); put(32);
        hd_phex(tok, 20); put(32); hd_phex(caller20, 20); put(32);
        hd_phex(bufaddr(ch_skb), 32); put(32); hd_phex(bk, 32); put(32);
        hd_phex(np_arg(inp, 3), 32); put(32); hd_phex(bv, 32); put(10);
    }
    if ch_exists() {
        return np_rev(CH_E_EXISTS);
    }
    let tk = ch_bw(16);
    hd_map(tk, bufaddr(ch_idb), 32, 2);
    let tv = ch_bw(17);
    r = np_tload(bufaddr(ch_ab), tk, tv);
    if r != PcStatus.Ok {
        return r;
    }
    if hd_iszero(tv, 32) == 0 {
        return np_rev(CH_E_EXISTS);
    }
    r = np_t20_recipient(payee);                       // Recipient::resolve(payee)
    if r != PcStatus.Ok {
        return r;
    }
    let pt = ch_target(payee);
    if tempo_at(Fork.T12) {
        r = ch_xfer_auth(tok, caller20, pt);
        if r != PcStatus.Ok {
            return r;
        }
        r = ch_recv_auth(tok, caller20, pt);
        if r != PcStatus.Ok {
            return r;
        }
        r = ch_crt(tok, caller20, bufaddr(ch_ab), dep, caller20);
        if r != PcStatus.Ok {
            return r;
        }
    } else {
        // ensure_authorized_as([(payee, Recipient)])
        r = tlg_tip403_registry_do_token_policy_id(tok);
        if r != PcStatus.Ok {
            return r;
        }
        r = tlg_tip403_registry_do_is_authorized_as(tlg_tip403_registry_rd_view_out, pt, NpRole.Recipient);
        if r != PcStatus.Ok {
            return r;
        }
        if tlg_tip403_registry_rd_auth_out == 0 {
            return np_rev(E_POLICY_FORBIDS);
        }
        // system_transfer_from(self, payer, deposit); the reserve is on the
        // T5+ implicit approval list
        r = np_t20_sys_move(tok, caller20, bufaddr(ch_ab), dep);
        if r != PcStatus.Ok {
            return r;
        }
    }
    hd_zero(bufaddr(ch_stb), 32);
    ch_put96(8, dep);
    if tempo_at(Fork.T12) {
        store8(bufaddr(ch_stb) + 3, 1);
    }
    r = ch_write_spending(caller20);
    if r != PcStatus.Ok {
        return r;
    }
    hd_zero(tv, 31);
    store8(tv + 31, 1);
    r = np_tstore(bufaddr(ch_ab), tk, tv);
    if r != PcStatus.Ok {
        return r;
    }
    // ChannelOpened(id, payer, payee; operator, token, signer, salt, hash, deposit)
    let d = bufaddr(ch_ow) + 224;
    hd_copy(d, np_arg(inp, 1), 32);
    hd_copy(d + 32, np_arg(inp, 2), 32);
    hd_copy(d + 64, np_arg(inp, 5), 32);
    hd_copy(d + 96, np_arg(inp, 4), 32);
    hd_copy(d + 128, ctx, 32);
    hd_copy(d + 160, np_arg(inp, 3), 32);
    r = ch_emit(CH_T_OPENED, caller20, payee, d, 192);
    if r != PcStatus.Ok {
        return r;
    }
    return np_ret32(bufaddr(ch_idb));
}

// ---- dispatch ------------------------------------------------------------------

// The channel reserve's selectors the generated module
// (pc_lg_tip20_channel_reserve_node.tl, examples/precompiles/
// tip20_channel_reserve_node.tl) does not run: it has charged the input,
// checked the selector's ABI and found sel none of its own.
@span(caller20, 20, inp, n) fn np_chan_rest(caller20: u64, inp: u64, n: u64, sel: u64) -> PcStatus {
    ch_init();
    let r = PcStatus.Ok;
    let raw = inp;
    let ci = ch_canon(raw, n, sel);
    if sel == 0xdc48471e || sel == 0x675402e5 || sel == 0x97fb5104 || sel == 0x73b57f74 || sel == 0x41e2c664 {
        let na = 7;
        if sel == 0xdc48471e { na = 8; }
        if sel == 0x97fb5104 { na = 9; }
        if sel == 0x73b57f74 { na = 10; }
        if np_need(n, na) == 0 {
            return np_rev_empty();
        }
        // the whole call decodes before anything runs: the voucher
        // signature's bytes (settle head 8, close head 9) too, even when
        // close skips the voucher
        if sel == 0x97fb5104 && np_arg_bytes(raw, n, 8) == 0 {
            return np_rev_empty();
        }
        if sel == 0x73b57f74 && np_arg_bytes(raw, n, 9) == 0 {
            return np_rev_empty();
        }
        let ms = np_mut();
        if ms != PcStatus.Ok {
            return ms;
        }
        if sel == 0xdc48471e { return ch_top_up(caller20, ci); }
        if sel == 0x675402e5 { return ch_request_close(caller20, ci); }
        if sel == 0x97fb5104 { return ch_settle(caller20, ci, raw, n); }
        if sel == 0x73b57f74 { return ch_close(caller20, ci, raw, n); }
        return ch_withdraw(caller20, ci);
    }
    if sel == 0xedc53b00 {
        // open(payee, operator, token, deposit, salt, authorizedSigner), all forks
        if np_need(n, 6) == 0 {
            return np_rev_empty();
        }
        r = np_mut();                           // mutate: static calls rejected
        if r != PcStatus.Ok {
            return r;
        }
        r = ch_open(caller20, ci);
        if CH_CODEBUG == 1 && r == PcStatus.Rev {
            // "COR <block> <revert selector>" (tests/node/chan)
            put(67); put(79); put(82); put(32); put_num(load64(hd_envp() + BE_NUMBER)); put(32);
            hd_phex(np_o(), 4); put(10);
        }
        return r;
    }
    if sel == 0xeef95313 {
        // getChannel(descriptor)
        if np_need(n, 7) == 0 {
            return np_rev_empty();
        }
        r = ch_compute_id(ci);
        if r != PcStatus.Ok {
            return r;
        }
        r = ch_load();
        if r != PcStatus.Ok {
            return r;
        }
        let npo1 = np_o();
        let j = 0;
        while j < 7 fuel 7 {
            hd_copy(npo1 + 32 * j, np_arg(ci, j), 32);
            j = j + 1;
        }
        ch_state_out(npo1 + 224);
        np_out_len = 320;
        return PcStatus.Ok;
    }
    if sel == 0x185eeeac {
        // computeChannelId(payer, payee, operator, token, salt, signer, nonceHash)
        if np_need(n, 7) == 0 {
            return np_rev_empty();
        }
        r = ch_compute_id(ci);
        if r != PcStatus.Ok {
            return r;
        }
        return np_ret32(bufaddr(ch_idb));
    }
    if sel == 0xf698da25 {
        // domainSeparator()
        r = ch_domain(ch_bw(31));
        if r != PcStatus.Ok {
            return r;
        }
        return np_ret32(ch_bw(31));
    }
    if sel == 0xf3b349e8 {
        // getVoucherDigest(bytes32 channelId, uint96 cumulativeAmount)
        if np_need(n, 2) == 0 {
            return np_rev_empty();
        }
        r = ch_digest(np_arg(ci, 0), np_arg(ci, 1), ch_bw(31));
        if r != PcStatus.Ok {
            return r;
        }
        return np_ret32(ch_bw(31));
    }
    if sel == 0xd1f4cda2 {
        // getChannelStatesBatch(bytes32[]) -> ChannelState[] (3 words each)
        if np_need(n, 1) == 0 || hd_iszero(np_arg(raw, 0), 24) == 0 {
            return np_rev_empty();
        }
        if n < 36 {
            return np_rev_empty();               // np_need(n, 1): n >= 36
        }
        let off = np_be(np_arg(raw, 0) + 24, 8);
        if off > n - 4 {
            return np_rev_empty();
        }
        let rem = wsub(n - 4, off);             // off <= n - 4: no wrap
        if rem < 32 {
            return np_rev_empty();
        }
        let ap = mem_sl(raw, n, 4 + off, 32);       // the array's length word
        if hd_iszero(ap, 24) == 0 {
            return np_rev_empty();
        }
        let cnt = np_be(ap + 24, 8);
        if cnt > wsub(rem, 32) / 32 {
            return np_rev_empty();
        }
        if cnt > (NP_OUTCAP - 64) / 96 {
            // past the output buffer: unreachable, 174763+ ids need ~5.6 MB
            // of calldata and 17M+ gas of warm SLOADs, above the per-tx gas cap
            return np_uns(88);
        }
        let i = 0;
        while i < cnt fuel 174763 {             // NP_OUTCAP / 96 + 1
            hd_copy(bufaddr(ch_idb), mem_sl(raw, n, 4 + off + 32 + 32 * i, 32), 32);
            r = ch_load();
            if r != PcStatus.Ok {
                return r;
            }
            ch_state_out(mem_sl(np_o(), NP_OUTCAP, 64 + 96 * i, 96));
            i = i + 1;
        }
        let npo2 = np_o();
        hd_zero(npo2, 64);
        store8(npo2 + 31, 32);
        hd_put64be(npo2 + 56, cnt);
        np_out_len = 64 + 96 * cnt;
        return PcStatus.Ok;
    }
    return np_unknown_sel(sel);
}
