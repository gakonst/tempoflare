// node pc_guard.tl: ReceivePolicyGuard (TIP-1028) at 0xB10C.. (T6+).
// Reference: tempoxyz/tempo crates/precompiles/src/receive_policy_guard/
// {mod.rs,dispatch.rs}, tip20/mod.rs validate_inbound_or_block and
// release_blocked_funds, crates/contracts/src/precompiles/
// receive_policy_guard.rs (ClaimReceiptV1, events, errors).
// Layout: nonce u64 slot 0, balances mapping(bytes32 => uint256) slot 1,
// keyed by keccak(abi_encode(ClaimReceiptV1)), the 10-word static struct
// (version 1, token, recoveryAuthority, originator, recipient, blockedAt,
// blockedNonce, blockedReason, kind, memo), metered 30 + 6 per word.
//
// A blocked inbound TIP-20 transfer or mint (pc_tip20.tl np_t20_inbound,
// T6+) leaves gd_pend set with the originator, receiver, reason and
// recovery authority; the transfer or mint then moves the funds to the
// guard and calls gd_store_m (store_blocked: next nonce, receipt balance,
// TransferBlocked).
//
// Also TIP-403 setReceivePolicy, receivePolicy and validateReceivePolicy
// (the policies the guard enforces; see the end).
//
// Modelled: balanceOf, claim (resume and reroute), burnBlockedReceipt,
// virtual recipients, receipts with dirty ABI words.
//
// balanceOf is gen0's (pc_lg_receive_policy_guard.tl, from
// examples/precompiles/receive_policy_guard.tl): its call decodes the
// receipt with gd_abi_key, and the selectors it does not declare come to
// np_guard_rest.

@deterministic;

const GD_E_INVALID_RECEIPT = 0xc0098aac;
const GD_E_INVALID_CLAIM_ADDR = 0x1f842a90;
const GD_E_UNAUTHORIZED = 0x5c4aa7dc;

var gd_inited: u64;
var gd_b: [u8; 512];     // scratch bytes (words 0..15: gd_bw)
var gd_rc: u64;          // receipt, 320 bytes
var gd_t_blocked: u64;
var gd_t_claimed: u64;
var gd_t_burned: u64;
var gd_pend: u64;        // 1: an inbound was blocked and waits for gd_store_m
var gd_orig: u64;        // 20
var gd_to: u64;          // 20
var gd_rec: u64;         // 20, recovery authority
var gd_virt: u64;        // 20, the virtual recipient of a blocked inbound (gd_hasv = 1)
var gd_hasv: u64;
var gd_recv: u64;        // 32, the receipt's receiver after resolve_recipient
var gd_reason: u64;
// The buffers above as global arrays (checked code names them through
// bufaddr): gd_rc, gd_orig, gd_to, gd_rec, gd_virt, the TransferBlocked
// topic, and store_blocked's event topics and data.
var gd_rcb: [u8; 320];
var gd_origb: [u8; 32];
var gd_tob: [u8; 32];
var gd_recb: [u8; 32];
var gd_virtb: [u8; 32];
var gd_tbb: [u8; 32];
var gd_tpb: [u8; 128];
var gd_db: [u8; 448];
// gd_recv, the claimed and burned topics, gd_rlog's topics and data, and
// BURN_BLOCKED_ROLE, as global arrays.
var gd_recvb: [u8; 32];
var gd_tclb: [u8; 32];
var gd_tbub: [u8; 32];
var gd_rtpb: [u8; 128];
var gd_rlb: [u8; 256];
var gd_rbbb: [u8; 32];

@once @total fn gd_init() -> u64 {
    if gd_inited == 1 {
        return 0;
    }
    gd_inited = 1;
    gd_rc = bufaddr(gd_rcb);
    gd_orig = bufaddr(gd_origb);
    gd_to = bufaddr(gd_tob);
    gd_rec = bufaddr(gd_recb);
    gd_virt = bufaddr(gd_virtb);
    gd_recv = bufaddr(gd_recvb);
    np_put32(bufaddr(gd_tbb), 0x361d86e46fd139dc, 0x3eac4148f16b5359, 0x7f0f8ddd9aba772a, 0xae0034bda5531b1c);
    gd_t_blocked = bufaddr(gd_tbb);
    np_put32(bufaddr(gd_tclb), 0xdfa88f3774430fdb, 0x1d282219332a6632, 0x36ccc8035ba8b9e0, 0xdf856b374a5db085);
    gd_t_claimed = bufaddr(gd_tclb);
    np_put32(bufaddr(gd_tbub), 0x61d14663748cd685, 0xc80a8434fc260ea4, 0xf4b27e213768b943, 0x75aa33b3985bf952);
    gd_t_burned = bufaddr(gd_tbub);
    np_put32(bufaddr(gd_rbbb), 0x7408fdc0d31c7bcb, 0x349eab611f5d1168, 0xacd4303574993f8c, 0xdc98b1cd18c41cae);
    return 0;
}

@total @span(return, 32) @pre(k <= 15) fn gd_bw(k: u64) -> u64 {
    return bufaddr(gd_b) + 32 * k;      // k < 16
}

// check_receive_policy blocked orig20 -> to20: its reason and recovery
// authority (the generated op's view_out and admin_out ghosts).
@total @span(orig20, 20, to20, 20) fn gd_block(orig20: u64, to20: u64) -> PcStatus {
    gd_init();
    gd_pend = 1;
    hd_copy(bufaddr(gd_origb), orig20, 20);
    hd_copy(bufaddr(gd_tob), to20, 20);
    gd_hasv = 0;
    if np_rv && to20 == np_rv_m {
        gd_hasv = 1;                 // the receipt names the virtual address
        hd_copy(bufaddr(gd_virtb), bufaddr(np_rvvb), 20);
    }
    gd_reason = tlg_tip403_registry_rd_view_out;
    let t = gd_bw(10);
    tlg_tip403_registry_get(t, tlg_tip403_registry_S_admin_out, t, t);
    let rb = gd_bw(11);
    w_to_be(rb, 0, t);
    hd_copy(bufaddr(gd_recb), rb + 12, 20);
    return PcStatus.Ok;
}

// receipt_key: storage.keccak256 of the receipt at gd_rc, metered, into
// gd_bw(15).
@total fn gd_hash() -> PcStatus {
    let r = np_use(30 + 6 * 10);
    if r != PcStatus.Ok {
        return r;
    }
    keccak256(bufaddr(gd_rcb), 320, gd_bw(15));
    return PcStatus.Ok;
}

// The guard's call (pc.tl np_call): the receipt argument the generated call
// decodes (np_arg_bytes: claim's second argument, the other selectors'
// first), its first 320 bytes kept at gd_cb when it has that many (gd_cn
// 320, else 0), so gd_receipt reads them through a global array. np_dp,
// np_dn and the scratch words np_arg_boff writes are the generated call's
// own again when it decodes the argument.
var gd_cb: [u8; 320];
var gd_cn: u64;

@total @span(c20, 20, inp, n) fn gd_abi(c20: u64, inp: u64, n: u64) -> PcStatus {
    gd_cap(inp, n);
    return tlg_receive_policy_guard_abi(c20, inp, n);
}

@total @span(inp, n) fn gd_cap(inp: u64, n: u64) -> u64 {
    gd_cn = 0;
    if n < 68 {
        return 0;                       // too short for the receipt (InvalidReceipt or a decode error)
    }
    let i = 0;
    if np_be(inp, 4) == 0xbb1757cf {
        i = 1;
    }
    let sp = np_dp;
    let sn = np_dn;
    let o = np_arg_boff(inp, n, i);
    let dn = np_dn;
    np_dp = sp;
    np_dn = sn;
    if o > n || dn < 320 {
        return 0;
    }
    return gd_cap_at(inp + o, n - o);
}

@total @span(q, qn) fn gd_cap_at(q: u64, qn: u64) -> u64 {
    if qn < 320 {
        return 0;                       // unreachable: np_arg_boff keeps the bytes inside the input
    }
    hd_copy(bufaddr(gd_cb), q, 320);
    gd_cn = 320;
    return 0;
}

// receipt_key[n] (node input receipt_key host gd_key_at): the key gd_store_m
// hashed for the receipt of nonce n, metered there.
@total @span(k0, 32, out32, 32) fn gd_key_at(k0: u64, out32: u64) -> PcStatus {
    hd_copy(out32, gd_bw(15), 32);
    return PcStatus.Ok;
}

// The generated balanceOf's receipt argument (node abi balance_of, arg key
// bytes gd_abi_key): the receipt np_arg_bytes left at np_dp, decoded as
// gd_receipt does (InvalidReceipt when short), and its key into the word
// at d.
@total @span(d, 32) fn gd_abi_key(d: u64) -> PcStatus {
    gd_init();
    let r = gd_receipt();
    if r != PcStatus.Ok {
        return r;
    }
    r = gd_hash();
    if r != PcStatus.Ok {
        return r;
    }
    w_from_be(d, gd_bw(15), 0, 32);
    return PcStatus.Ok;
}

// store_blocked(token, originator, to, recovery, amount word, reason, kind,
// memo32 or 0) for the pending block: the nonce word read here seeds the
// generated store_blocked (node entry store_blocked), which writes the next
// nonce and the receipt's balance; the receipt hashed here is its key
// (gd_key_at serves it).
// memo32 is the memo word (no memo: the zero word, which leaves the zeroed
// receipt's memo as it is).
@total @span(tok, 20, memo32, 32) @pre(kind <= 1) fn gd_store_m(tok: u64, amount: u64, kind: u64, memo32: u64) -> PcStatus {
    gd_pend = 0;
    let k = gd_bw(0);
    let v = gd_bw(1);
    np_u64_32(k, 0);
    let ga = np_agd_at();
    let r = np_sload(ga, k, v);
    if r != PcStatus.Ok {
        return r;
    }
    let nonce = np_be(v + 24, 8);
    if nonce == 0 {
        nonce = 1;
    }
    if nonce == 0xffffffffffffffff {
        return np_t20_ovf();
    }
    let at = kc_now();
    let reason = gd_reason;
    if reason > 255 {
        return np_uns(181);             // unreachable: a TIP-403 reason is a u8
    }
    let rc = bufaddr(gd_rcb);
    hd_zero(rc, 320);
    store8(rc + 31, 1);
    hd_copy(rc + 44, tok, 20);
    hd_copy(rc + 76, bufaddr(gd_recb), 20);
    hd_copy(rc + 108, bufaddr(gd_origb), 20);
    if gd_hasv {
        hd_copy(rc + 140, bufaddr(gd_virtb), 20);
    } else {
        hd_copy(rc + 140, bufaddr(gd_tob), 20);
    }
    hd_put64be(rc + 184, at);
    hd_put64be(rc + 216, nonce);
    store8(rc + 255, reason);
    store8(rc + 287, kind);
    hd_copy(rc + 288, memo32, 32);
    r = gd_hash();
    if r != PcStatus.Ok {
        return r;
    }
    let av = gd_bw(3);
    w_to_be(av, 0, amount);
    r = tlg_receive_policy_guard_do_store_blocked(gd_bw(15), av, gd_reason, kind, v);
    if r != PcStatus.Ok {
        return r;
    }
    // TransferBlocked(token indexed, receiver indexed, blockedNonce indexed,
    // amount, receiptVersion, receipt)
    let tp = bufaddr(gd_tpb);
    hd_copy(tp, bufaddr(gd_tbb), 32);
    hd_zero(tp + 32, 96);
    hd_copy(tp + 44, tok, 20);
    hd_copy(tp + 76, bufaddr(gd_tob), 20);
    hd_put64be(tp + 120, nonce);
    let d = bufaddr(gd_db);
    hd_copy(d, av, 32);
    np_u64_32(d + 32, 1);
    np_u64_32(d + 64, 96);
    np_u64_32(d + 96, 320);
    hd_copy(d + 128, rc, 320);
    return np_emit(ga, 4, tp, d, 448);
}

// ClaimReceiptV1::try_from(bytes at np_dp/np_dn) into gd_rc: InvalidReceipt
// when short. SolType::abi_decode does not validate on any fork: version
// and blockedReason keep their low byte, the addresses their low 20 bytes,
// blockedAt and blockedNonce their low 8, a kind past MINT is __Invalid
// (255), and bytes past the 10 words are ignored. gd_rc holds the canonical
// re-encoding, which the key and the events use.
@total fn gd_receipt() -> PcStatus {
    if np_dn < 320 {
        return np_rev(GD_E_INVALID_RECEIPT);
    }
    if gd_cn != 320 {
        return np_uns(183);             // unreachable: gd_cap kept the argument's first 320 bytes
    }
    let rc = bufaddr(gd_rcb);
    hd_copy(rc, bufaddr(gd_cb), 320);
    hd_zero(rc, 31);
    let i = 1;
    while i < 5 fuel 4 {
        hd_zero(rc + 32 * i, 12);
        i = i + 1;
    }
    hd_zero(rc + 160, 24);
    hd_zero(rc + 192, 24);
    hd_zero(rc + 224, 31);
    hd_zero(rc + 256, 31);
    if load8(rc + 287) > 1 {
        store8(rc + 287, 0xff);
    }
    return PcStatus.Ok;
}

// resolve_receipt: the receipt into gd_rc and its RecoveryMode into gd_mode
// (0 originator, 1 receiver, 2 third party).
var gd_mode: u64;

@total fn gd_resolve() -> PcStatus {
    let r = gd_receipt();
    if r != PcStatus.Ok {
        return r;
    }
    return gd_resolve_recv();
}

// resolve_recipient of the decoded receipt (gd_resolve's second half): its
// receiver at gd_recv and gd_mode.
@total fn gd_resolve_recv() -> PcStatus {
    let r = PcStatus.Ok;
    let rc = bufaddr(gd_rcb);
    let rauth = rc + 76;
    // resolve_recipient(receipt.recipient): a virtual recipient's master, an
    // unregistered one InvalidClaimAddress
    let recv0 = bufaddr(gd_recvb);
    hd_zero(recv0, 32);
    let recv = recv0 + 12;
    if tempo_at(Fork.T3) && np_is_virtual(rc + 140) {
        r = tlg_address_registry_read_master(np_be(rc + 140, 4), recv);
        if r == PcStatus.Oog {
            // resolve_recipient(..).map_err(|_| invalid_claim_address()):
            // running out of gas at the registry read is a revert too,
            // keeping what the read already charged
            return np_rev(GD_E_INVALID_CLAIM_ADDR);
        }
        if r != PcStatus.Ok {
            return r;
        }
        if hd_iszero(recv, 20) {
            return np_rev(GD_E_INVALID_CLAIM_ADDR);
        }
    } else {
        hd_copy(recv, rc + 140, 20);
    }
    gd_res = 1;
    gd_mode = 2;
    if hd_iszero(rauth, 20) {
        gd_mode = 0;
    } else if hd_eq(rauth, recv, 20) {
        gd_mode = 1;
    }
    return PcStatus.Ok;
}

// ReceiptBurned (to20 0) or ReceiptClaimed (to20 the claim's to) for the
// receipt at gd_rc and its amount at gd_bw(3): token, receiver (resolved)
// and blockedNonce indexed; blockedAt, receiptVersion, originator,
// recipient, recoveryAuthority, caller, [to,] amount. The call returns no data.
// hasto 0: no to (to20 is not read).
@total @span(topic, 32, caller20, 20, to20, 20) @pre(hasto <= 1) fn gd_rlog(topic: u64, caller20: u64, to20: u64, hasto: u64) -> PcStatus {
    let rc = bufaddr(gd_rcb);
    let tp = bufaddr(gd_rtpb);
    hd_copy(tp, topic, 32);
    hd_copy(tp + 32, rc + 32, 32);
    hd_copy(tp + 64, bufaddr(gd_recvb), 32);
    hd_copy(tp + 96, rc + 192, 32);
    let d = bufaddr(gd_rlb);
    hd_copy(d, rc + 160, 32);
    hd_copy(d + 32, rc, 32);
    hd_copy(d + 64, rc + 96, 32);
    hd_copy(d + 96, rc + 128, 32);
    hd_copy(d + 128, rc + 64, 32);
    hd_zero(d + 160, 32);
    hd_copy(d + 172, caller20, 20);
    let n = 224;
    if hasto {
        hd_zero(d + 192, 32);
        hd_copy(d + 204, to20, 20);
        hd_copy(d + 224, gd_bw(3), 32);
        n = 256;
    } else {
        hd_copy(d + 192, gd_bw(3), 32);
    }
    let r = np_emit(np_agd_at(), 4, tp, d, n);
    if r != PcStatus.Ok {
        return r;
    }
    np_out_len = 0;
    return PcStatus.Ok;
}

// burnBlockedReceipt(receipt), generated (tlg_receive_policy_guard_abi, node
// abi burn_blocked_receipt): its receipt argument resolves here, its release
// verdicts are the metered host inputs gd_paused_in, gd_may_burn_in and
// gd_owner_send_in, its TIP-20 burn the escrowed hook gd_burn_hook and its
// ReceiptBurned log gd_burn_log.

// The key of a burnBlockedReceipt call's receipt, into d (node abi
// burn_blocked_receipt ... arg key bytes gd_burn_key): resolve_receipt (a
// short receipt InvalidReceipt, an unregistered virtual recipient
// InvalidClaimAddress), then its hash.
@total @span(d, 32) fn gd_burn_key(d: u64) -> PcStatus {
    gd_init();
    let r = gd_resolve();
    if r != PcStatus.Ok {
        return r;
    }
    r = gd_hash();
    if r != PcStatus.Ok {
        return r;
    }
    w_from_be(d, gd_bw(15), 0, 32);
    return PcStatus.Ok;
}

// The policy subject of the receipt being burnt: its recipient, or with no
// recovery authority its original recipient.
@total @span(return, 20) fn gd_owner() -> u64 {
    if gd_mode == 0 {
        return bufaddr(gd_rcb) + 108;
    }
    return bufaddr(gd_recvb) + 12;
}

// token_paused (burn_blocked checks it from T3, before the guard): the receipt's token's pause flag, in
// np_flag.
@total @span(k0, 32) fn gd_paused_in(k0: u64) -> PcStatus {
    np_flag = 0;
    let tok = bufaddr(gd_rcb) + 44;
    if np_is_tip20(tok) == 0 {
        return np_uns(152);             // unreachable: a receipt of a non-TIP-20 has balance 0 (InvalidReceipt before)
    }
    return np_t20_paused(tok);
}

// may_burn_blocked[sender]: BURN_BLOCKED_ROLE, whose check reverts
// Unauthorized itself.
@total @span(k0, 32) fn gd_may_burn_in(k0: u64) -> PcStatus {
    let tok = bufaddr(gd_rcb) + 44;
    if np_is_tip20(tok) == 0 {
        return np_uns(152);             // unreachable: as in gd_paused_in
    }
    let p = gd_bw(10);
    w_to_be(p, 0, k0);
    let r = np_t20_role(tok, p + 12, bufaddr(gd_rbbb));
    np_flag = 1;
    return r;
}

// owner_may_send: the token's policy authorizes the receipt's owner as a
// sender, in np_flag.
@total @span(k0, 32) fn gd_owner_send_in(k0: u64) -> PcStatus {
    let tok = bufaddr(gd_rcb) + 44;
    if np_is_tip20(tok) == 0 {
        return np_uns(152);             // unreachable: as in gd_paused_in
    }
    let r = tlg_tip403_registry_do_token_policy_id(tok);
    if r != PcStatus.Ok {
        return r;
    }
    r = tlg_tip403_registry_do_is_authorized_as(tlg_tip403_registry_rd_view_out, gd_owner(), NpRole.Sender);
    if r != PcStatus.Ok {
        return r;
    }
    np_flag = tlg_tip403_registry_rd_auth_out != 0;
    return PcStatus.Ok;
}

// escrowed -= amount in burnBlockedReceipt (node hook): escrowed reads as
// the all-ones word there, so v is its complement, the amount. burn_blocked
// from the guard: the escrow's move to zero, the supply's fall and
// BurnBlocked(owner, amount); the amount stays at gd_bw(3) for the log.
@total @span(v, 32) fn gd_burn_hook(v: u64) -> PcStatus {
    @ignore("only its side effect: the amount at gd_bw(3) for the log") gd_claim_amt(v);
    let tok = bufaddr(gd_rcb) + 44;
    if np_is_tip20(tok) == 0 {
        return np_uns(152);             // unreachable: as in gd_paused_in
    }
    return np_t20_bblk_burn(tok, np_agd_at(), gd_owner(), gd_amt());
}

// ReceiptBurned, after a burnBlockedReceipt call (node emit), sender at a.
@total @span(a, 32) fn gd_burn_log(a: u64) -> PcStatus {
    let p = gd_bw(10);
    w_to_be(p, 0, a);
    return gd_rlog(bufaddr(gd_tbub), p + 12, p + 12, 0);
}

// The guard's selectors the generated call (tlg_receive_policy_guard_abi,
// node abi_group PA_GUARD else np_guard_rest) does not declare: it has
// charged the input, checked the ABI shape (np_abi_ok) and read sel.
@total fn np_guard_rest(caller20: u64, inp: u64, n: u64, sel: u64) -> PcStatus {
    gd_init();
    return np_unknown_sel(sel);
}


// claim(to, receipt), generated (tlg_receive_policy_guard_abi, node abi
// claim): its receipt argument decodes here without a charge or a revert,
// and the node's checks run where the op reads them, as metered host
// inputs: receipt_invalid gd_short_in, receiver_invalid gd_recv_in,
// is_recovery_authority gd_auth_in (which charges the receipt's hash),
// then release_blocked_funds' token_paused gd_paused_in,
// virtual_destination_invalid gd_vdst_in, destination_invalid gd_dst_in,
// release_forbidden gd_forbid_in and spending_limit_exceeded gd_limit_in.
// The escrowed hook gd_claim_amt keeps the amount; gd_claim_log, after the
// op, moves it to the destination and logs ReceiptClaimed.
var gd_short: u64;      // 1: claim's receipt is shorter than a ClaimReceiptV1
var gd_res: u64;        // 1: the receipt's recipient is resolved (gd_recv, gd_mode)

// The key of a claim call's receipt, into d (node abi claim ... arg key
// bytes gd_claim_key): its hash, uncharged (gd_auth_in charges it where the
// node's claim hashed), or zero for a short receipt (gd_short).
@total @span(d, 32) fn gd_claim_key(d: u64) -> PcStatus {
    gd_init();
    gd_short = 0;
    gd_res = 0;
    let h = gd_bw(15);
    hd_zero(h, 32);
    if np_dn < 320 {
        gd_short = 1;
    } else {
        let r = gd_receipt();
        if r != PcStatus.Ok {
            return r;
        }
        keccak256(bufaddr(gd_rcb), 320, h);
    }
    w_from_be(d, h, 0, 32);
    return PcStatus.Ok;
}

// receipt_invalid: claim's receipt is short (the other ops' keys revert).
@total fn gd_short_in(k0: u64) -> PcStatus {
    np_flag = gd_short;
    return PcStatus.Ok;
}

// receiver_invalid: resolve_recipient of claim's receipt, which reverts
// InvalidClaimAddress itself (also at the registry read's out of gas); 0
// once resolved (burnBlockedReceipt's key resolved it).
@total @span(k0, 32) fn gd_recv_in(k0: u64) -> PcStatus {
    np_flag = 0;
    if gd_res {
        return PcStatus.Ok;
    }
    return gd_resolve_recv();
}

// is_recovery_authority[sender]: RecoveryMode::authority(receipt) ==
// sender; when it is, the receipt's hash is charged (the node's balance read
// hashes it next).
@total fn gd_auth_in(k0: u64) -> PcStatus {
    let p = gd_bw(12);
    w_to_be(p, 0, k0);
    np_flag = hd_eq(gd_authority(), p + 12, 20);
    if np_flag {
        return np_use(30 + 6 * 10);
    }
    return PcStatus.Ok;
}

// virtual_destination_invalid[to]: Recipient::resolve(to), which reverts
// VirtualAddressUnregistered itself; to stays at gd_to for the later steps.
@total @span(k0, 32) fn gd_vdst_in(k0: u64) -> PcStatus {
    np_flag = 0;
    let to = bufaddr(gd_tob);
    w_to_be(to, 0, k0);
    return np_t20_recipient(to + 12);
}

// destination_invalid[to]: the resolved destination's validation, which
// reverts InvalidRecipient itself.
@total @span(k0, 32) fn gd_dst_in(k0: u64) -> PcStatus {
    np_flag = 0;
    let dst = np_t20_rto(bufaddr(gd_tob) + 12);
    return np_t20_valid_to(dst);
}

// Whether claim pays its receipt's recipient back by its own policy (a
// recovery to the receiver itself) rather than as a transfer.
@total fn gd_reroute() -> u64 {
    return gd_mode != 0 && hd_eq(bufaddr(gd_tob) + 12, bufaddr(gd_recvb) + 12, 20);
}

// release_forbidden[to]: a transfer from the policy subject (the
// originator, or the receiver) must pass TIP-403 (ch_xfer_auth reverts
// PolicyForbids itself) and the destination's receive policy; a reroute
// needs the destination authorized as a recipient.
@total @span(k0, 32) fn gd_forbid_in(k0: u64) -> PcStatus {
    np_flag = 0;
    let tok = bufaddr(gd_rcb) + 44;
    if np_is_tip20(tok) == 0 {
        return np_uns(152);             // unreachable: as in gd_paused_in
    }
    let dst = np_t20_rto(bufaddr(gd_tob) + 12);
    if gd_reroute() == 0 {
        let subj = gd_owner();
        let r = ch_xfer_auth(tok, subj, dst);
        if r != PcStatus.Ok {
            return r;
        }
        r = tlg_tip403_registry_do_check_receive_policy(tok, subj, dst);
        if r != PcStatus.Ok {
            return r;
        }
        np_flag = tlg_tip403_registry_rd_view_out != 0;
        return PcStatus.Ok;
    }
    let r = tlg_tip403_registry_do_token_policy_id(tok);
    if r != PcStatus.Ok {
        return r;
    }
    r = tlg_tip403_registry_do_is_authorized_as(tlg_tip403_registry_rd_view_out, dst, NpRole.Recipient);
    if r != PcStatus.Ok {
        return r;
    }
    np_flag = tlg_tip403_registry_rd_auth_out == 0;
    return PcStatus.Ok;
}

// spending_limit_exceeded: a transfer's authority, unless a third party,
// spends its AccountKeychain limit (np_kc_authorize reverts itself).
@total @span(k0, 32) fn gd_limit_in(k0: u64) -> PcStatus {
    np_flag = 0;
    if gd_reroute() || gd_mode == 2 {
        return PcStatus.Ok;
    }
    let tok = bufaddr(gd_rcb) + 44;
    if np_is_tip20(tok) == 0 {
        return np_uns(152);             // unreachable: as in gd_paused_in
    }
    return np_kc_authorize(gd_authority(), tok, gd_amt());
}

// escrowed -= amount in claim (node hook): v is the amount's complement;
// the amount stays at gd_bw(3) for gd_limit_in and the log.
@total @span(v, 32) fn gd_claim_amt(v: u64) -> PcStatus {
    let m = gd_bw(11);
    lr_set(m, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff);
    let amount = np_tw(50);
    lr_sub(amount, m, v);
    w_to_be(gd_bw(3), 0, amount);
    return PcStatus.Ok;
}

// The amount gd_claim_amt kept at gd_bw(3), as a word.
@total @span(return, 32) fn gd_amt() -> u64 {
    let amount = np_tw(50);
    w_from_be(amount, gd_bw(3), 0, 32);
    return amount;
}

// The receipt's recovery authority (its originator in originator mode).
@total @span(return, 20) fn gd_authority() -> u64 {
    if gd_mode == 0 {
        return bufaddr(gd_rcb) + 108;
    }
    return bufaddr(gd_rcb) + 76;
}

// After a claim (node emit), sender at a: the escrow's move to the resolved
// destination, a virtual one's forwarding Transfer, then ReceiptClaimed.
@total @span(a, 32) fn gd_claim_log(a: u64) -> PcStatus {
    let tok = bufaddr(gd_rcb) + 44;
    if np_is_tip20(tok) == 0 {
        return np_uns(152);             // unreachable: as in gd_paused_in
    }
    let amount = gd_amt();
    let to = bufaddr(gd_tob) + 12;
    let dst = np_t20_rto(to);
    if np_nz20(dst) == 0 {
        return np_uns(165);             // unreachable: gd_dst_in refused it
    }
    let r = np_t20_move(tok, np_agd_at(), dst, amount);
    if r != PcStatus.Ok {
        return r;
    }
    r = np_t20_hop(tok, amount);
    if r != PcStatus.Ok {
        return r;
    }
    let p = gd_bw(12);
    w_to_be(p, 0, a);
    return gd_rlog(bufaddr(gd_tclb), p + 12, to, 1);
}
