// node np_tip20.tl: the TIP-20 token precompile (0x20c0 prefix) for the
// node (lane node2, child "pc"; storage context in node/pc.tl). Semantics
// follow examples/tip20.tl (the checked TIP-20 ledger: each op's checks in
// the reference's order) and tempoxyz/tempo 123d4f7
// crates/precompiles/src/tip20/{dispatch,mod,roles}.rs for what the ledger
// leaves out: storage reads that cost gas, events, keychain spending limits,
// the TIP-403 and TIP-1028 reads. Both balance paths: pre-T8 _transfer
// (with handle_rewards_on_transfer) and T8+.
// Layout (#[contract], tip20/mod.rs:77): roles 0, role_admins 1, name 2,
// symbol 3, currency 4, logo_uri 5, quote_token 6, next_quote_token 7
// (| transfer_policy_id u64 at offset 20), total_supply 8, balances 9,
// allowances 10, permit_nonces 11, paused 12, supply_cap 13.

@deterministic;

const T20_ROLES = 0;
const T20_TOTAL = 8;
const T20_BAL = 9;
const T20_ALLOW = 10;
const T20_NONCES = 11;
const T20_PAUSED = 12;
const T20_CAP = 13;

// Error selectors (tempo-contracts precompiles/tip20.rs).
const E_INSUFFICIENT_BALANCE = 0x832f98b5;
const E_INSUFFICIENT_ALLOWANCE = 0x13be252b;
const E_SUPPLY_CAP = 0xf58f733a;
const E_POLICY_FORBIDS = 0x54cfe659;
const E_INVALID_RECIPIENT = 0x9c8d2cd2;
const E_PAUSED = 0xab35696f;
const E_UNAUTHORIZED = 0x82b42900;
const E_UNINITIALIZED = 0x1c72fad4;
const E_ADDRESS_RESERVED = 0x98387502;

var np_t20_ops: [u64; 64];   // executed op counts by np_t20_opi

// Word k of np_b_buf's upper half (np_pb, pc_sys.tl, has the lower).
@total @span(return, 32) @pre(k <= 31) fn np_tb(k: u64) -> u64 {
    return bufaddr(np_b_buf) + 2048 + 32 * k;
}

// Slot of a plain field (u64 index) into k32.
@total @span(k32, 32) fn np_slot(k32: u64, s: u64) -> u64 {
    return np_u64_32(k32, s);
}

// TIP-1022 virtual address: bytes 4..14 are 0xfd.
@total @span(a20, 14) fn np_is_virtual(a20: u64) -> u64 {
    let i = 4;
    while i < 14 fuel 14 {
        if load8(a20 + i) != 0xfd {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// balances[holder] slot into k32.
@total @span(k32, 32, holder20, 20) fn np_bal_slot(k32: u64, holder20: u64) -> u64 {
    return hd_map(k32, holder20, 20, T20_BAL);
}

// allowances[owner][spender] slot into k32.
@total @span(k32, 32, owner20, 20, spender20, 20) fn np_allow_slot(k32: u64, owner20: u64, spender20: u64) -> u64 {
    let k1 = np_tb(31);
    hd_map(k1, owner20, 20, T20_ALLOW);
    return hd_map2(k32, spender20, 20, k1);
}

// np_flag = paused (check_not_paused reads it): a bool is its stored word
// != 0, as the reference reads it, so a stored 0x100 is paused.
@total @span(tok, 20) fn np_t20_paused(tok: Tip20Addr) -> PcStatus {
    let k = np_tb(0);
    let v = np_tb(1);
    np_slot(k, T20_PAUSED);
    let r = np_sload(tok, k, v);
    if r != PcStatus.Ok {
        return r;
    }
    np_flag = hd_iszero(v, 32) == 0;
    return PcStatus.Ok;
}

// check_role(account, role32): the role word != 0, as for paused.
@total @span(tok, 20, acct20, 20, role32, 32) fn np_t20_role(tok: Tip20Addr, acct20: u64, role32: u64) -> PcStatus {
    let k1 = np_tb(2);
    hd_map(k1, acct20, 20, T20_ROLES);
    let k2 = np_tb(3);
    hd_map2(k2, role32, 32, k1);
    let v = np_tb(4);
    let r = np_sload(tok, k2, v);
    if r != PcStatus.Ok {
        return r;
    }
    if hd_iszero(v, 32) != 0 {
        return np_rev(E_UNAUTHORIZED);
    }
    return PcStatus.Ok;
}

// validate_inbound_or_block (T6+): a block leaves gd_pend set (pc_guard.tl);
// the transfer or mint then moves the funds to the guard and calls gd_store_m.
@total @span(tok, 20, orig20, 20, to20, 20) fn np_t20_inbound(tok: Tip20Addr, orig20: u64, to20: u64) -> PcStatus {
    gd_pend = 0;
    if tempo_before(Fork.T6) {
        return PcStatus.Ok;
    }
    if hd_eq(to20, np_a_guard, 20) {
        return np_rev(E_ADDRESS_RESERVED);
    }
    let r = tlg_tip403_registry_do_check_receive_policy(tok, orig20, to20);
    if r != PcStatus.Ok {
        return r;
    }
    if tlg_tip403_registry_rd_view_out != 0 {
        return gd_block(orig20, to20);
    }
    return PcStatus.Ok;
}

// Recipient::resolve (TIP-1022, T3+): a virtual recipient resolves to its
// registered master through AddressRegistry.data[masterId] (a metered SLOAD
// of 0xfdc0..), VirtualAddressUnregistered() when there is none. np_rv = 1
// then, with the master in np_rv_m (the Recipient's target: balances,
// policies, receive policy) and the virtual address in np_rv_v (events:
// Transfer(from, virtual), then the hop Transfer(virtual, master)).
// np_t20_rto(to20) is the target to use after the call.
var np_rv: u64;
var np_rv_m: u64;        // bufaddr(np_rvmb)
var np_rv_v: u64;        // bufaddr(np_rvvb)
var np_rvmb: [u8; 32];
var np_rvvb: [u8; 32];

// np_rv_m and the buffers made with it, on first use.
var np_rv_inited: u64;

@total @once fn np_rv_m_once() -> u64 {
    if np_rv_inited == 1 {
        return 0;
    }
    np_rv_inited = 1;
    np_rv_m = bufaddr(np_rvmb);
    np_rv_v = bufaddr(np_rvvb);
    return 0;
}

@total @span(to20, 20) fn np_t20_recipient(to20: u64) -> PcStatus {
    np_rv = 0;
    if tempo_at(Fork.T3) && np_is_virtual(to20) {
        np_rv_m_once();
        let v = bufaddr(np_rvvb);
        let m = bufaddr(np_rvmb);
        hd_copy(v, to20, 20);
        let r = tlg_address_registry_read_master(np_be(v, 4), m);
        if r != PcStatus.Ok {
            return r;
        }
        if hd_iszero(m, 20) {
            return np_rev(RG_E_UNREG);
        }
        np_rv = 1;
    }
    return PcStatus.Ok;
}

// The Recipient's target after np_t20_recipient(to20) (np_rv_m is
// bufaddr(np_rvmb) once np_rv is set).
@total @span(to20, 20, return, 20) fn np_t20_rto(to20: u64) -> u64 {
    if np_rv {
        return bufaddr(np_rvmb);
    }
    return to20;
}

// The Transfer event's recipient for a credit to to20: the virtual address
// when to20 is the resolved master buffer.
@total @span(to20, 20, return, 20) fn np_t20_evto(to20: u64) -> u64 {
    if np_rv && to20 == np_rv_m {
        return bufaddr(np_rvvb);
    }
    return to20;
}

// The zero word: no memo, no second rewards account.
var np_z32b: [u8; 32];
@total @span(return, 32) fn np_t20_z32() -> u64 {
    return bufaddr(np_z32b);
}

// The forwarding Transfer(virtual, master, amount) of a virtual recipient.
@total @span(tok, 20) fn np_t20_hop(tok: Tip20Addr, amount: u64) -> PcStatus {
    if np_rv == 0 {
        return PcStatus.Ok;
    }
    return np_t20_ev(tok, NP_T_TRANSFER, bufaddr(np_rvvb), bufaddr(np_rvmb), 2, amount);
}

// A _transfer's recipient: nonzero (tl0c/units.tl "sealed NAME = p(x);"),
// so every _transfer np_t20_move runs credits it through the module; the
// one _transfer to zero, a burn's, is np_lg_burn. np_nz20: the 20 bytes at
// a20 are not all zero (also a DEX book's base, pc_dex.tl).
sealed T20Dest = np_nz20(a20);
@total @span(a20, 20) fn np_nz20(a20: u64) -> u64 {
    return hd_iszero(a20, 20) == 0;
}

// Recipient::validate's check: a nonzero target without the TIP-20 prefix.
@total @span(to20, 20) fn np_t20_valid_to(to20: u64) -> PcStatus {
    if np_nz20(to20) == 0 || np_is_tip20(to20) {
        return np_rev(E_INVALID_RECIPIENT);
    }
    return PcStatus.Ok;
}

// system_transfer_from(to, from, amount) to a fixed recipient (the channel
// reserve, the fee manager): validate_transfer, then _transfer.
@total @span(tok, 20, from20, 20, to20, 20, amount, 32) fn np_t20_sys_move(tok: Tip20Addr, from20: u64, to20: u64, amount: u64) -> PcStatus {
    let r = np_t20_validate_k(tok, from20, to20, amount);
    if r != PcStatus.Ok {
        return r;
    }
    if np_nz20(to20) == 0 {
        return np_uns(165);             // unreachable: np_t20_validate_k refused it
    }
    return np_t20_move(tok, from20, to20, amount);
}

// validate_transfer without a spender: the access key's spending limit.
@total @span(tok, 20, from20, 20, to0, 20) fn np_t20_validate_k(tok: Tip20Addr, from20: u64, to0: u64, amount: u64) -> PcStatus {
    let r = np_t20_vpol(tok, from20, to0);
    if r != PcStatus.Ok {
        return r;
    }
    r = np_kc_authorize(from20, tok, amount);
    if r != PcStatus.Ok {
        return r;
    }
    return np_t20_vin(tok, from20, to0);
}

// validate_transfer with a spender: its allowance.
@total @span(tok, 20, spender20, 20, from20, 20, to0, 20) fn np_t20_validate_s(tok: Tip20Addr, spender20: u64, from20: u64, to0: u64, amount: u64) -> PcStatus {
    let r = np_t20_vpol(tok, from20, to0);
    if r != PcStatus.Ok {
        return r;
    }
    r = np_t20_consume(tok, from20, spender20, amount);
    if r != PcStatus.Ok {
        return r;
    }
    return np_t20_vin(tok, from20, to0);
}

// validate_transfer's checks before the spend: Recipient::resolve, paused,
// Recipient::validate, the sender's and the recipient's policies.
@total @span(tok, 20, from20, 20, to0, 20) fn np_t20_vpol(tok: Tip20Addr, from20: u64, to0: u64) -> PcStatus {
    let r = np_t20_recipient(to0);
    if r != PcStatus.Ok {
        return r;
    }
    let to20 = np_t20_rto(to0);
    r = np_t20_paused(tok);
    if r != PcStatus.Ok {
        return r;
    }
    if np_flag {
        return np_rev(E_PAUSED);
    }
    r = np_t20_valid_to(to20);
    if r != PcStatus.Ok {
        return r;
    }
    r = tlg_tip403_registry_do_token_policy_id(tok);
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

// validate_transfer's last step after the spend: the inbound check of the
// Recipient's target.
@total @span(tok, 20, from20, 20, to0, 20) fn np_t20_vin(tok: Tip20Addr, from20: u64, to0: u64) -> PcStatus {
    let to20 = np_t20_rto(to0);
    return np_t20_inbound(tok, from20, to20);
}

// consume_allowance(owner, spender, amount).
@total @span(tok, 20, owner20, 20, spender20, 20) fn np_t20_consume(tok: Tip20Addr, owner20: u64, spender20: u64, amount: u64) -> PcStatus {
    let k = np_tb(5);
    np_allow_slot(k, owner20, spender20);
    let v = np_tb(6);
    let r = np_sload(tok, k, v);
    if r != PcStatus.Ok {
        return r;
    }
    let aw = np_tw(0);
    w_from_be(aw, v, 0, 32);
    if w_gt(amount, aw) {
        return np_rev(E_INSUFFICIENT_ALLOWANCE);
    }
    if hd_is_max32(v) {
        return PcStatus.Ok;
    }
    w_sub(aw, aw, amount);
    w_to_be(v, 0, aw);
    return np_sstore(tok, k, v);
}

// Event with indexed addresses a and b (b = 0 for one topic) and an amount.
@total @span(tok, 20, a20, 20, b20, 20) @pre(k <= NP_T_BAT && nadr <= 2) fn np_t20_ev(tok: Tip20Addr, k: u64, a20: u64, b20: u64, nadr: u64, amount: u64) -> PcStatus {
    let tp = bufaddr(np_evb);
    hd_copy(tp, bufaddr(np_topb) + 32 * k, 32);
    hd_zero(tp + 32, 64);
    hd_copy(tp + 44, a20, 20);
    if nadr == 2 {
        hd_copy(tp + 76, b20, 20);
    }
    w_to_be(bufaddr(np_evdb), 0, amount);
    return np_emit(tok, 1 + nadr, tp, bufaddr(np_evdb), 32);
}

// TransferWithMemo(from indexed, to indexed, amount, memo indexed).
@total @span(tok, 20, from20, 20, to20, 20, memo32, 32) fn np_t20_ev_memo(tok: Tip20Addr, from20: u64, to20: u64, amount: u64, memo32: u64) -> PcStatus {
    let tp = bufaddr(np_evb);
    hd_copy(tp, bufaddr(np_topb) + 32 * NP_T_MEMO, 32);
    hd_zero(tp + 32, 64);
    hd_copy(tp + 44, from20, 20);
    hd_copy(tp + 76, to20, 20);
    hd_copy(tp + 96, memo32, 32);
    w_to_be(bufaddr(np_evdb), 0, amount);
    return np_emit(tok, 4, tp, bufaddr(np_evdb), 32);
}

// _transfer(from, to, amount): the module's transfer (np_lg_init: before T8
// its rewards step, handle_rewards_on_transfer, at the first store), then
// Transfer(from, to).
@ensures(tlg_tip20_core_m == 0 && np_lg_mw == old(np_lg_mw))
@total @span(tok, 20, from20, 20, to20, 20, amount, 32) fn np_t20_move(tok: Tip20Addr, from20: u64, to20: T20Dest, amount: u64) -> PcStatus {
    px_fee_amt(amount);
    let r = tlg_tip20_core_do_transfer(from20, to20, np_lg_init(tok, amount, 2, from20, to20));
    if r != PcStatus.Ok {
        return np_lg_fail(tok, from20, r);
    }
    let e = np_t20_evto(to20);
    return np_t20_ev(tok, NP_T_TRANSFER, from20, e, 2, amount);
}

// ---- the checked ledger (examples/tip20_core.tl, node/pc_lg_tip20_core.tl)
// _transfer, mint and the burns run gen0's module
// of tip20_core.tl after the metered checks above: its entries load and
// store balances, total_supply and supply_cap metered, balances (and
// total_supply in burn) through np_lg_bld and np_lg_bst, delta windows
// naming each value read or written (exec/tempo.tl px_dval), a word read
// kept until written (the reference reads the balance once). A failed check
// leaves its slot to the exact comparison (px_dfail).
var np_lg_ta: u64;       // the module's account (node account): np_lg_tokat()
var np_lg_tokb: [u8; 32];    // the token's address, copied by np_lg_init
var np_lg_bb: [u8; 288];     // words: a failed check's slot, amount, seed, scratch, the cap read, the kept slot and word, the amount, zero
var np_lg_kn: u64;       // 1: a word is kept
var np_lg_rw: u64;       // before T8: the rewards step owed, mint's (1) or a transfer's (2)
var np_lg_rwab: [u8; 32];    // its accounts, copied by np_lg_init
var np_lg_rwbb: [u8; 32];

@total @span(return, 32) fn np_lg_tokat() -> u64 {
    return bufaddr(np_lg_tokb);
}

@total @span(return, 288) fn np_lg_bw() -> u64 {
    return bufaddr(np_lg_bb);
}

// rw: before T8 the rewards step (handle_rewards_on_mint of a20, or
// _on_transfer from a20 to b20, a burn's the zero word) falls between the
// module's checks and its first write, as the reference orders them: the
// first store host runs it (np_lg_rwstep). The token and the accounts are
// copied (np_lg_tokat, np_lg_rwab, np_lg_rwbb). It stores only the glue
// state below and its scratch words, never np_lg_mw, mint's window flag.
@ensures(np_lg_kn == 0 && np_lg_rw <= 2)
@pre(rw <= 2)
@modifies(np_lg_tokb, np_lg_ta, np_lg_kn, np_lg_rw, np_lg_rwab, np_lg_rwbb, np_lg_bb)
@total @span(tok, 20, a20, 20, b20, 20) fn np_lg_init(tok: Tip20Addr, amount: u64, rw: u64, a20: u64, b20: u64) -> u64 {
    let b = np_lg_bw();
    hd_copy(np_lg_tokat(), tok, 20);
    np_lg_ta = np_lg_tokat();
    np_lg_kn = 0;
    np_lg_rw = 0;
    if tempo_before(Fork.T8) {
        np_lg_rw = rw;
        hd_copy(bufaddr(np_lg_rwab), a20, 20);
        hd_copy(bufaddr(np_lg_rwbb), b20, 20);
        w_copy(b + 224, amount);
    }
    w_to_be(b + 32, 0, amount);
    return b + 32;
}

@total fn np_lg_rwstep() -> PcStatus {
    let k = np_lg_rw;
    np_lg_rw = 0;
    if k == 0 {
        return PcStatus.Ok;
    }
    let t = np_lg_tokat();
    if np_is_tip20(t) == 0 {
        return np_uns(182);             // unreachable: np_lg_init copied a Tip20Addr
    }
    let b = np_lg_bw();
    if k == 1 {
        return np_t20_rewards_mint(t, bufaddr(np_lg_rwab), b + 224);
    }
    if k == 2 {
        return np_t20_rewards_xfer(t, bufaddr(np_lg_rwab), bufaddr(np_lg_rwbb), b + 224);
    }
    return PcStatus.Ok;
}

// px_dval of the slot k32 of a20 at the big-endian word v32.
@total fn np_lg_dv(a20: u64, k32: u64, v32: u64) -> u64 {
    let b = np_lg_bw();
    w_from_be(b + 96, v32, 0, 32);
    return px_dval(a20, k32, b + 96);
}

// The module's loads and stores of a balance (and total_supply's load in
// burn): in a delta window, the value named; the word read kept until a
// store.
@total @span(a20, 20, k32, 32, v32, 32) fn np_lg_bld(a20: u64, k32: u64, v32: u64) -> PcStatus {
    let b = np_lg_bw();
    let kb = b + 160;
    if np_lg_kn != 0 && hd_eq(kb, k32, 32) == 1 {
        hd_copy(v32, b + 192, 32);
        return PcStatus.Ok;
    }
    let pf = px_fee;
    px_fee = 2;
    let r = np_sload(a20, k32, v32);
    px_fee = pf;
    if r == PcStatus.Ok {
        np_lg_dv(a20, k32, v32);
        hd_copy(kb, k32, 32);
        hd_copy(b + 192, v32, 32);
        np_lg_kn = 1;
    }
    return r;
}

@unspecced("a TIP-20 balance is a storage slot written through np_sstore: no term names a storage slot") @cell(balance) @total @span(a20, 20, k32, 32, v32, 32) fn np_lg_bst(a20: u64, k32: u64, v32: u64) -> PcStatus {
    let r = np_lg_rwstep();
    if r != PcStatus.Ok {
        return r;
    }
    np_lg_kn = 0;
    np_lg_dv(a20, k32, v32);
    let pf = px_fee;
    px_fee = 2;
    r = np_sstore(a20, k32, v32);
    px_fee = pf;
    return r;
}

// total_supply's store: burn's in its delta window, mint's (np_lg_mw) in a
// capped window, checked after the module (px_ucheck).
@unspecced("total_supply (and the balance a burn debits) are storage slots written through np_sstore: no term names a storage slot") @cell(supply) @total @span(a20, 20, k32, 32, v32, 32) fn np_lg_tsst(a20: u64, k32: u64, v32: u64) -> PcStatus {
    if np_lg_mw == 0 {
        return np_lg_bst(a20, k32, v32);
    }
    let r = np_lg_rwstep();
    if r != PcStatus.Ok {
        return r;
    }
    np_lg_kn = 0;
    let pf = px_fee;
    px_fee = 2;
    r = np_sstore(a20, k32, v32);
    px_fee = pf;
    return r;
}

// supply_cap's load, the cap kept for mint's px_ucheck.
@total @span(a20, 20, k32, 32, v32, 32) fn np_lg_capld(a20: u64, k32: u64, v32: u64) -> PcStatus {
    let r = np_sload(a20, k32, v32);
    let b = np_lg_bw();
    w_from_be(b + 128, v32, 0, 32);
    return r;
}

// invalid_recipient: false; transfer's recipient is a T20Dest, mint's
// passed its validate_mint.
@total fn np_lg_ir(k0: u64) -> u64 {
    return 0;
}

// A module call's InsufficientBalance: a20's balance leaves its window.
@total @span(tok, 20, a20, 20) fn np_lg_fail(tok: Tip20Addr, a20: u64, r: PcStatus) -> PcStatus {
    if r == PcStatus.Rev && np_be(np_o(), 4) == E_INSUFFICIENT_BALANCE {
        let b = np_lg_bw();
        np_bal_slot(b, a20);
        px_dfail(tok, b);
    }
    return r;
}

// _mint's checks and writes after validate_mint: the module takes
// total_supply as validate_mint loaded it (ts), checks the overflow, loads
// supply_cap, writes total_supply and credits to. total_supply is a capped
// delta window (exec/tempo.tl px_ucheck): only added to here, its checks
// against the supply cap the module read.
var np_lg_mw: u64;       // 1: in np_lg_mint (total_supply written in its window)

@ensures(np_lg_mw == 0 && np_lg_rw == 0 && tlg_tip20_core_m == 0 && tlg_tip20_core_sd == 0)
@total @span(tok, 20, to20, 20, amount, 32) fn np_lg_mint(tok: Tip20Addr, to20: u64, amount: u64, ts: AmountW) -> PcStatus {
    px_fee_amt(amount);
    let am = np_lg_init(tok, amount, 1, to20, np_t20_z32());
    let b = np_lg_bw();
    w_to_be(b + 64, 0, ts);
    np_lg_mw = 1;
    let r = tlg_tip20_core_do_mint(to20, am, b + 64);
    np_lg_mw = 0;
    np_lg_rw = 0;
    np_slot(b, T20_TOTAL);
    if r == PcStatus.Ok {
        px_ucheck(tok, b, ts, amount, b + 128);
    } else {
        px_ufail(tok, b);
    }
    return r;
}

// burn, burnBlocked and burnAt after their checks: the module's burn
// (debit, then total_supply -= amount), then Transfer(sender, 0).
// total_supply is a delta window here (exec/tempo.tl px_dval): checked
// against the amount and written back less it, nothing else; out of gas
// leaves it to the exact comparison.
@ensures(np_lg_rw == 0 && tlg_tip20_core_m == 0)
@total @span(tok, 20, sender20, 20, amount, 32) fn np_lg_burn(tok: Tip20Addr, sender20: u64, amount: u64) -> PcStatus {
    px_fee_amt(amount);
    let r = tlg_tip20_core_do_burn(sender20, np_lg_init(tok, amount, 2, sender20, np_t20_z32()));
    np_lg_rw = 0;
    if r != PcStatus.Ok && r != PcStatus.Rev {
        let b = np_lg_bw();
        np_slot(b, T20_TOTAL);
        px_dfail(tok, b);
    }
    if r != PcStatus.Ok {
        return np_lg_fail(tok, sender20, r);
    }
    let z = np_tb(16);
    hd_zero(z, 32);
    return np_t20_ev(tok, NP_T_TRANSFER, sender20, z, 2, amount);
}

// ---- ops ---------------------------------------------------------------------

// transfer, transferFrom (hs: spender20) and transferWithMemo (hm:
// memo32); without one, its word is not read (np_t20_z32()):
// validate_transfer, then np_t20_xfer_tail. np_t20_xfer is the one with
// neither.
@total @span(tok, 20, from20, 20, spender20, 20, to20, 20, amount, 32, memo32, 32) @pre(hs <= 1 && hm <= 1) fn np_t20_transfer(tok: Tip20Addr, from20: u64, spender20: u64, hs: u64, to20: u64, amount: u64, memo32: u64, hm: u64) -> PcStatus {
    let r = PcStatus.Ok;
    if hs {
        r = np_t20_validate_s(tok, spender20, from20, to20, amount);
    } else {
        r = np_t20_validate_k(tok, from20, to20, amount);
    }
    if r != PcStatus.Ok {
        return r;
    }
    return np_t20_xfer_tail(tok, from20, to20, amount, hm, memo32);
}

// np_t20_transfer without a spender or a memo: a transfer with no
// spender and no memo (the system's transfers: fee manager, DEX, channels).
@total @span(tok, 20, from20, 20, to20, 20, amount, 32) fn np_t20_xfer(tok: Tip20Addr, from20: u64, to20: u64, amount: u64) -> PcStatus {
    let r = np_t20_validate_k(tok, from20, to20, amount);
    if r != PcStatus.Ok {
        return r;
    }
    return np_t20_xfer_tail(tok, from20, to20, amount, 0, np_t20_z32());
}

// The credit's account after validate_transfer: the guard for a blocked
// inbound, else the Recipient's target.
@total @span(to20, 20, return, 20) fn np_t20_dst(to20: u64) -> u64 {
    if gd_pend {
        return np_agd_at();
    }
    return np_t20_rto(to20);
}

// A validated transfer's _transfer and events (hm: TransferWithMemo with
// memo32), or for a blocked inbound its store_blocked.
@total @span(tok, 20, from20, 20, to20, 20, memo32, 32, amount, 32) @pre(hm <= 1) fn np_t20_xfer_tail(tok: Tip20Addr, from20: u64, to20: u64, amount: u64, hm: u64, memo32: u64) -> PcStatus {
    let dst = np_t20_dst(to20);
    if np_nz20(dst) == 0 {
        return np_uns(165);             // unreachable: validate_transfer refused it; the guard is no TIP-20
    }
    let r = np_t20_move(tok, from20, dst, amount);
    if r != PcStatus.Ok {
        return r;
    }
    if gd_pend {
        r = gd_store_m(tok, amount, 0, memo32);
        if r != PcStatus.Ok {
            return r;
        }
        np_out_len = 0;
        return PcStatus.Ok;
    }
    if hm {
        r = np_t20_ev_memo(tok, from20, to20, amount, memo32);
        if r != PcStatus.Ok {
            return r;
        }
    }
    r = np_t20_hop(tok, amount);
    if r != PcStatus.Ok {
        return r;
    }
    np_out_len = 0;
    return PcStatus.Ok;
}

// a20, or the ReceivePolicyGuard's address when g (a blocked inbound).
@total @span(a20, 20, return, 20) fn np_t20_or_guard(a20: u64, g: u64) -> u64 {
    if g {
        return np_agd_at();
    }
    return a20;
}

// a when c, else b (two 32-byte words).
@total @span(a, 32, b, 32, return, 32) fn np_t20_pick32(c: u64, a: u64, b: u64) -> u64 {
    if c {
        return a;
    }
    return b;
}

// transferFrom's spender (the caller, np_t20_c) when hs, else the zero word.
@total @span(return, 20) fn np_t20_spender(hs: u64) -> u64 {
    if hs && np_t20_c != 0 {
        return np_t20_c;
    }
    return np_t20_z32();
}

@span(tok, 20, sender20, 20, to0, 20, amount, 32, memo32, 32) @pre(hm <= 1) fn np_t20_mint(tok: Tip20Addr, sender20: u64, to0: u64, amount: u64, memo32: u64, hm: u64) -> PcStatus {
    // validate_mint
    let r = np_t20_recipient(to0);
    if r != PcStatus.Ok {
        return r;
    }
    let to20 = np_t20_rto(to0);
    r = np_t20_role(tok, sender20, np_t20_r_issuer());
    if r != PcStatus.Ok {
        return r;
    }
    let k = np_tb(13);
    let v = np_tb(14);
    np_slot(k, T20_TOTAL);
    let pf = px_fee;
    px_fee = 2;                  // a capped delta window (np_lg_mint, below before T8)
    r = np_sload(tok, k, v);
    px_fee = pf;
    if r != PcStatus.Ok {
        return r;
    }
    let ts = np_tw(5);
    w_from_be(ts, v, 0, 32);
    if tempo_at(Fork.T3) {
        r = np_t20_paused(tok);
        if r != PcStatus.Ok {
            return r;
        }
        if np_flag {
            return np_rev(E_PAUSED);
        }
        r = np_t20_valid_to(to20);
        if r != PcStatus.Ok {
            return r;
        }
    }
    r = tlg_tip403_registry_do_token_policy_id(tok);
    if r != PcStatus.Ok {
        return r;
    }
    r = tlg_tip403_registry_do_is_authorized_as(tlg_tip403_registry_rd_view_out, to20, NpRole.Mint);
    if r != PcStatus.Ok {
        return r;
    }
    if tlg_tip403_registry_rd_auth_out == 0 {
        return np_rev(E_POLICY_FORBIDS);
    }
    r = np_t20_inbound(tok, sender20, to20);
    if r != PcStatus.Ok {
        return r;
    }
    // a blocked mint goes to the guard: Transfer(0, guard), Mint(guard), TransferBlocked
    let blk = gd_pend;
    let mto = np_t20_or_guard(to20, blk);
    let mmemo = hm;
    if blk {
        mmemo = 0;
    }
    // _mint
    r = np_lg_mint(tok, mto, amount, ts);
    if r != PcStatus.Ok {
        return r;
    }
    let z = np_tb(16);
    hd_zero(z, 32);
    r = np_t20_ev(tok, NP_T_TRANSFER, z, np_t20_evto(mto), 2, amount);
    if r != PcStatus.Ok {
        return r;
    }
    if mmemo != 0 {
        r = np_t20_ev_memo(tok, z, to0, amount, memo32);
        if r != PcStatus.Ok {
            return r;
        }
    }
    let mev = np_t20_or_guard(to0, blk);
    r = np_t20_ev(tok, NP_T_MINT, mev, mev, 1, amount);
    if r != PcStatus.Ok {
        return r;
    }
    if blk == 0 {
        r = np_t20_hop(tok, amount);
        if r != PcStatus.Ok {
            return r;
        }
    }
    if blk {
        r = gd_store_m(tok, amount, 1, memo32);
        if r != PcStatus.Ok {
            return r;
        }
    }
    np_out_len = 0;
    return PcStatus.Ok;
}

// burn's TransferWithMemo (with a memo) and Burn events.
@span(tok, 20, sender20, 20, memo32, 32) @pre(hm <= 1) fn np_t20_burn_evs(tok: Tip20Addr, sender20: u64, amount: u64, memo32: u64, hm: u64) -> PcStatus {
    let z = np_tb(16);
    hd_zero(z, 32);
    if hm != 0 {
        let r = np_t20_ev_memo(tok, sender20, z, amount, memo32);
        if r != PcStatus.Ok {
            return r;
        }
    }
    let r2 = np_t20_ev(tok, NP_T_BURN, sender20, sender20, 1, amount);
    if r2 != PcStatus.Ok {
        return r2;
    }
    np_out_len = 0;
    return PcStatus.Ok;
}

// ---- string fields (storage/types/bytes_like.rs load_bytes_like) ----------

const NP_STR_MAX = 16777088;             // NP_OUTCAP - 128: longest string read
const NP_STR_MAXW = 524284;              // its data words
var np_sl: u64;                           // length of the last np_t20_load_str
var np_lsb: [u8; 160];                    // its scratch: key, value, 2 words, 1 chunk
var np_sbufb: [u8; NP_OUTCAP];            // NP_OUTCAP bytes for a whole string (bss)

// np_sbufb's address.
@total @span(return, NP_OUTCAP) fn np_t20_sbuf() -> u64 {
    return bufaddr(np_sbufb);
}

// load_bytes_like of the string at slot s of tok: the base SLOAD, then for a
// long string ceil(len / 32) chunk SLOADs at keccak(slot) + i (each metered,
// whatever the caller keeps). The first cap bytes (cap a multiple of 32)
// land at dst; the length goes to np_sl. A long length past
// u32::MAX reverts Panic(0x11) (calc_string_length); one past NP_STR_MAX
// (storing it takes 500k SSTOREs) is metered without being kept, which
// runs out of gas first. Not reachable on a valid chain, so PcStatus.Uns: a
// short length past 31 (tampered state, Rust's Fatal) and more than
// NP_STR_MAXW chunk reads (52M gas at 100 each).
@total @span(tok, 20, dst, cap) fn np_t20_load_str(tok: Tip20Addr, s: u64, dst: u64, cap: u64) -> PcStatus {
    let b = np_t20_ls();
    let k = b;
    let v = b + 32;
    np_slot(k, s);
    let r = np_sload(tok, k, v);
    if r != PcStatus.Ok {
        return r;
    }
    let last = load8(v + 31);
    if (last & 1) == 0 {
        let sn = last / 2;
        if sn > 31 {
            return np_uns(13);           // unreachable: tampered state only (Rust: Fatal)
        }
        np_sl = sn;
        if sn <= cap {
            hd_copy(dst, v, sn);
        } else {
            hd_copy(dst, v, cap);
        }
        return PcStatus.Ok;
    }
    let lw = b + 64;
    w_from_be(lw, v, 0, 32);
    let n = wsub(w_low64(lw), 1) / 2;
    if w_fits64(lw) == 0 || n > 0xffffffff {
        return np_t20_ovf();
    }
    let keep = 1;
    if n > NP_STR_MAX {
        keep = 0;                            // metered until out of gas, kept nowhere
    }
    let bw = b + 96;
    keccak256(k, 32, v);
    w_from_be(bw, v, 0, 32);
    let one = b + 64;
    w_set64(one, 1);
    let words = (n + 31) / 32;
    let i = 0;
    while i < words && i < NP_STR_MAXW fuel NP_STR_MAXW {
        w_to_be(k, 0, bw);
        let o = 32 * i;
        if keep == 1 && o < cap && cap - o >= 32 {
            r = np_sload(tok, k, dst + o);
        } else {
            r = np_sload(tok, k, v);
        }
        if r != PcStatus.Ok {
            return r;
        }
        w_add(bw, bw, one);
        i = i + 1;
    }
    if words > NP_STR_MAXW {
        return np_uns(14);                   // unreachable: more than 52M gas of SLOADs
    }
    np_sl = n;
    return PcStatus.Ok;
}

// np_t20_load_str's scratch: key, value, 2 words, 1 chunk.
@total @span(return, 160) fn np_t20_ls() -> u64 {
    return bufaddr(np_lsb);
}

// Calldata shorter than the call's static arguments, or a call whose
// decode failed (np_abi_ok, pc_abi.tl): alloy's decode fails -> empty revert.
@total fn np_need(n: u64, nargs: u64) -> u64 {
    return np_abi_bad == 0 && n >= 4 && (n - 4) / 32 >= nargs;
}

@total fn np_t20_opi(sel: u64) -> u64 {
    if sel == 0xa9059cbb { return 0; }
    if sel == 0x23b872dd { return 1; }
    if sel == 0x95777d59 { return 2; }
    if sel == 0x929c2539 { return 3; }
    if sel == 0x095ea7b3 { return 4; }
    if sel == 0x40c10f19 { return 5; }
    if sel == 0xe44f0b12 { return 6; }
    if sel == 0x42966c68 { return 7; }
    if sel == 0x38f23b0b { return 8; }
    if sel == 0x70a08231 { return 9; }
    if sel == 0xdd62ed3e { return 10; }
    if sel == 0x18160ddd { return 11; }
    if sel == 0x8f770ad0 { return 12; }
    if sel == 0x5c975abb { return 13; }
    if sel == 0x9c4bad29 { return 14; }
    if sel == 0x313ce567 { return 15; }
    if sel == 0x06fdde03 { return 16; }
    if sel == 0x95d89b41 { return 17; }
    if sel == 0xe5a6b10f { return 18; }
    if sel == 0x217a4b70 { return 19; }
    if sel == 0x7d0819b7 { return 20; }
    if sel == 0x7ecebe00 { return 21; }
    if sel == 0xac4ab3fb { return 22; }
    if sel == 0x248a9ca3 { return 23; }
    if sel == 0x2f2ff15d { return 24; }
    if sel == 0xd547741f { return 25; }
    if sel == 0x8bb9c5bf { return 26; }
    if sel == 0x1e4e0091 { return 27; }
    if sel == 0xfd5e9420 { return 28; }
    if sel == 0xb6a3f59a { return 29; }
    if sel == 0x8456cb59 { return 30; }
    if sel == 0x3f4ba83a { return 31; }
    if sel == 0xec0cf3dc { return 32; }
    if sel == 0x389ed267 { return 33; }
    if sel == 0x309756fb { return 34; }
    if sel == 0x82aefa24 { return 35; }
    if sel == 0x32ad9be8 { return 36; }
    if sel == 0xc6990381 { return 37; }
    if sel == 0x9803f216 { return 38; }
    if sel == 0x6bb38b28 { return 39; }
    if sel == 0xc30ff6df { return 40; }
    if sel == 0x4593223f { return 41; }
    if sel == 0x638bc4a3 { return 42; }
    if sel == 0xd505accf { return 43; }
    if sel == 0x3644e515 { return 44; }
    if sel == 0x940a4e45 { return 45; }
    if sel == 0xe521136f { return 46; }
    if sel == 0x372500ab { return 47; }
    if sel == 0x8ef39dce { return 48; }
    if sel == 0x726ce324 { return 49; }
    if sel == 0x360b8ed9 { return 50; }
    if sel == 0xf6ed2017 { return 51; }
    return 63;
}

// The fork an op's selector is dispatched from (dispatch.rs #[schedule(since
// = ..)]); before it the selector is unknown. 0: every fork.
@total fn np_t20_since(op: u64) -> Fork {
    if op == 21 || op == 43 || op == 44 { return Fork.T2; }
    if op == 39 || op == 40 { return Fork.T5; }
    if op == 37 || op == 38 { return Fork.T12; }
    return Fork.None;
}

// The token np_dispatch runs (a pointer to its 20 bytes): the account of
// gen0's module of examples/precompiles/tip20_node.tl
// (node/pc_lg_tip20_node.tl), whose prelude and else below read it.
var np_t20_a: u64;
// The call's caller (np_t20_pre keeps it), approve's owner.
var np_t20_c: u64;

// approve's keychain step (the module's hooks): the old allowance kept at
// kc_old's write, then at kc_new's np_kc_approve(owner, token, old, new).
@total @span(v, 32) fn np_t20_kc_old(v: u64) -> PcStatus {
    lr_copy(np_tw(4), v);
    return PcStatus.Ok;
}

@span(v, 32) fn np_t20_kc_new(v: u64) -> PcStatus {
    let a = tlg_tip20_node_acct();
    if np_t20_c == 0 {
        rt_fatal(98);                       // unreachable: np_t20_pre set the caller
        return PcStatus.Rev;
    }
    return np_kc_approve(np_t20_c, a, np_tw(4), v);
}

// np_t20_a and np_t20_c are span globals (tl0c/region.tl rg_gspans): every
// assignment is a call of this, a 20-byte address.
@total @span(a20, 20, return, 20) fn np_t20_acct(a20: u64) -> u64 {
    return a20;
}

// The module's transfer, mint and burn (its emit hosts, after the op):
// the op's argument words at a, as BE words at np_t20_xb (an address at
// + 12), the amount at np_tw(11), the form (kind) the last word.
var np_t20_xbb: [u8; 128];

@total @span(a, n * 32, return, 128) @pre(n <= 4) fn np_t20_xw(a: u64, n: u64) -> u64 {
    let b = bufaddr(np_t20_xbb);
    let i = 0;
    while i < n && i < 4 fuel 4 {
        w_to_be(b + 32 * i, 0, a + 32 * i);
        i = i + 1;
    }
    return b;
}

// transfer(from, to, amount, memo, kind): bit 0 of kind the memo forms,
// bit 1 transferFrom's, whose spender is the caller.
@span(a, 160) fn np_t20_xfer_em(a: u64) -> PcStatus {
    let k = load64(a + 128);
    let b = np_t20_xw(a, 4);
    w_copy(np_tw(11), a + 64);
    let hs = 0;
    if k >= 2 && np_t20_c != 0 {
        hs = 1;
    }
    let sp = np_t20_spender(hs);
    let hm = 0;
    if (k & 1) != 0 {
        hm = 1;
    }
    let memo = np_t20_pick32(hm, b + 96, np_t20_z32());
    let tok = tlg_tip20_node_acct();
    if np_is_tip20(tok) {
        return np_t20_transfer(tok, b + 12, sp, hs, b + 44, np_tw(11), memo, hm);
    }
    return np_uns(163);                      // unreachable: np_dispatch sets np_t20_a to a TIP-20
}

// mint(sender, to, amount, memo, kind): kind 1 mintWithMemo.
@span(a, 160) fn np_t20_mint_em(a: u64) -> PcStatus {
    let k = load64(a + 128);
    let b = np_t20_xw(a, 4);
    w_copy(np_tw(11), a + 64);
    let hm = 0;
    if k != 0 {
        hm = 1;
    }
    let memo = np_t20_pick32(hm, b + 96, np_t20_z32());
    let tok = tlg_tip20_node_acct();
    if np_is_tip20(tok) {
        return np_t20_mint(tok, b + 12, b + 44, np_tw(11), memo, hm);
    }
    return np_uns(163);                      // unreachable: np_dispatch sets np_t20_a to a TIP-20
}

// burn(sender, amount, memo, kind): kind 1 burnWithMemo. The op
// (tip20_node.tl burn) checked the paused state (T3+) and ISSUER_ROLE;
// here _burn's _transfer to zero and total supply, then the events.
@span(a, 128) fn np_t20_burn_em(a: u64) -> PcStatus {
    let k = load64(a + 96);
    let b = np_t20_xw(a, 3);
    w_copy(np_tw(11), a + 32);
    let hm = 0;
    if k != 0 {
        hm = 1;
    }
    let memo = np_t20_pick32(hm, b + 64, np_t20_z32());
    let tok = tlg_tip20_node_acct();
    if np_is_tip20(tok) {
        let r = np_lg_burn(tok, b + 12, np_tw(11));
        if r != PcStatus.Ok {
            return r;
        }
        return np_t20_burn_evs(tok, b + 12, np_tw(11), memo, hm);
    }
    return np_uns(163);                      // unreachable: np_dispatch sets np_t20_a to a TIP-20
}

// burn_from(sender, from, amount, kind): kind 0 burnBlocked, 1 burnAt,
// after the op checked the paused state and the role.
@span(a, 128) fn np_t20_bfrom_em(a: u64) -> PcStatus {
    let k = load64(a + 96);
    let b = np_t20_xw(a, 2);
    w_copy(np_tw(11), a + 64);
    let tok = tlg_tip20_node_acct();
    if np_is_tip20(tok) {
        if k != 0 {
            return np_t20_burn_at(tok, b + 12, b + 44, np_tw(11));
        }
        return np_t20_burn_blocked(tok, b + 44, np_tw(11));
    }
    return np_uns(163);                      // unreachable: np_dispatch sets np_t20_a to a TIP-20
}

// transferPolicyId's input: TIP403Registry token_policy_id (metered).
@total fn np_t20_pid_in(a: u64) -> PcStatus {
    let r = tlg_tip403_registry_do_token_policy_id(np_t20_a);
    if r != PcStatus.Ok {
        return r;
    }
    tlg_tip20_node_in_policy_id = tlg_tip403_registry_rd_view_out;
    return PcStatus.Ok;
}

// The module's prelude (its abi_group's host), after the input's gas: the
// token's initialized check (tip20/dispatch.rs), then, for a selector,
// UnknownFunctionSelector for one dispatch.rs does not schedule at this
// fork. PcStatus.Ok: the module goes on to np_abi_ok and the selector.
@total @span(c20, 20, inp, n) fn np_t20_pre(c20: u64, inp: u64, n: u64) -> PcStatus {
    np_t20_c = np_t20_acct(c20);
    let r = np_acct_code(np_t20_a);
    if r != PcStatus.Ok {
        // tip20/dispatch.rs: before T4 a failed is_initialized (too little
        // gas for the account read) counts as an uninitialized token: a
        // revert that keeps the rest of the gas, not a halt
        if r == PcStatus.Oog && tempo_before(Fork.T4) {
            return np_rev(E_UNINITIALIZED);
        }
        return r;
    }
    if np_flag == 0 {
        return np_rev(E_UNINITIALIZED);
    }
    if n < 4 {
        return np_nosel();
    }
    let sel = np_be(inp, 4);
    let op = np_t20_opi(sel);
    if op > 63 {
        return np_uns(97);                      // unreachable: np_t20_opi answers 0..63
    }
    np_t20_ops[op] = wadd(np_t20_ops[op], 1);
    if op == 63 || tempo_before(np_t20_since(op)) {
        return np_unknown_sel(sel);
    }
    return PcStatus.Ok;
}

// The module's else: the selectors it does not run, past its prelude and
// np_abi_ok.
@span(c20, 20, inp, n) fn np_tip20_rest(c20: u64, inp: u64, n: u64, sel: u64) -> PcStatus {
    let tok = tlg_tip20_node_acct();
    if np_is_tip20(tok) {
        return np_tip20(tok, c20, inp, n, np_t20_opi(sel));
    }
    return np_uns(163);                      // unreachable: np_dispatch sets np_t20_a to a TIP-20
}

@span(tok, 20, caller20, 20, inp, n) fn np_tip20(tok: Tip20Addr, caller20: u64, inp: u64, n: u64, op: u64) -> PcStatus {
    let r = PcStatus.Ok;
    let am = np_tw(11);
    let k = np_tb(20);
    let v = np_tb(21);
    if op == 40 {
        // setLogoURI(string)
        tf_init();
        let sc = 0;
        if np_need(n, 1) == 1 {
            sc = tf_str(inp, n, 0);
        }
        if sc == 0 {
            return np_rev_empty();           // decode error
        }
        if sc == 2 {
            return np_uns(19);               // unreachable: pc_abi.tl rejects these first, or past TF_MAXL (tf_str)
        }
        let ms = np_mut();
        if ms != PcStatus.Ok {
            return ms;
        }
        return np_t20_set_logo(tok, caller20, inp, n);
    }
    if op == 42 || op == 47 {
        // completeQuoteTokenUpdate() / claimRewards()
        let ms = np_mut();
        if ms != PcStatus.Ok {
            return ms;
        }
        if op == 42 {
            return np_t20_complete_quote(tok, caller20);
        }
        return np_t20_claim(tok, caller20);
    }
    if op == 43 {
        // permit(owner, spender, value, deadline, uint8 v, r, s): before T11
        // v is the word's low byte
        if np_need(n, 7) == 0 {
            return np_rev_empty();
        }
        let ms = np_mut();
        if ms != PcStatus.Ok {
            return ms;
        }
        return np_t20_permit(tok, inp);
    }
    if op == 44 {
        r = np_t20_domain(tok, v);
        if r != PcStatus.Ok {
            return r;
        }
        return np_ret32(v);
    }
    if op == 45 {
        // distributeReward(uint256)
        if np_need(n, 1) == 0 {
            return np_rev_empty();
        }
        w_from_be(am, np_arg(inp, 0), 0, 32);
        let ms = np_mut();
        if ms != PcStatus.Ok {
            return ms;
        }
        return np_t20_distribute(tok, caller20, am);
    }
    if op == 46 {
        // setRewardRecipient(address)
        if np_need(n, 1) == 0 {
            return np_rev_empty();
        }
        let ms = np_mut();
        if ms != PcStatus.Ok {
            return ms;
        }
        return np_t20_set_rr(tok, caller20, np_arg_addr(inp, 0));
    }
    return np_uns(2);                        // unreachable: every ITIP20 selector has a branch above
}


// ---- pre-T8 rewards (rewards.rs update_rewards / handle_rewards_on_*) ------
// user_reward_info 17: { reward_recipient (+0), reward_per_token (+1),
// reward_balance (+2) }, global_reward_per_token 15, opted_in_supply 16.

const T20_GRPT = 15;
const T20_OPTED = 16;
const T20_URI = 17;


// k32 = base32 + i.
@total fn np_slot_add(k32: u64, base32: u64, i: u64) -> u64 {
    let w = np_tw(12);
    w_from_be(w, base32, 0, 32);
    let a = np_tw(13);
    w_set64(a, i);
    w_add(w, w, a);
    w_to_be(k32, 0, w);
    return 0;
}

// update_rewards(holder): delegate (20 bytes) into out20.
@total @span(tok, 20, holder20, 20, out20, 20) fn np_t20_update(tok: Tip20Addr, holder20: u64, out20: u64) -> PcStatus {
    let base: Packed = np_tb(23);
    hd_map(base, holder20, 20, T20_URI);
    let k = np_tb(24);
    let rr = np_tb(25);
    let rpt = np_tb(26);
    let rb = np_tb(27);
    let r = np_sload(tok, base, rr);
    if r != PcStatus.Ok { return r; }
    np_slot_add(k, base, 1);
    r = np_sload(tok, k, rpt);
    if r != PcStatus.Ok { return r; }
    np_slot_add(k, base, 2);
    r = np_sload(tok, k, rb);
    if r != PcStatus.Ok { return r; }
    hd_copy(out20, rr + 12, 20);
    let g = np_tb(28);
    np_slot(k, T20_GRPT);
    r = np_sload(tok, k, g);
    if r != PcStatus.Ok { return r; }
    let gw = np_tw(14);
    w_from_be(gw, g, 0, 32);
    let uw = np_tw(15);
    w_from_be(uw, rpt, 0, 32);
    if w_lt(gw, uw) {
        return np_t20_ovf();
    }
    let dw = np_tw(16);
    w_sub(dw, gw, uw);
    if w_is_zero(dw) {
        return PcStatus.Ok;
    }
    if hd_iszero(out20, 20) == 0 {
        let bk = np_tb(29);
        np_bal_slot(bk, holder20);
        let bv = np_tb(30);
        r = np_sload(tok, bk, bv);
        if r != PcStatus.Ok { return r; }
        let bw = np_tw(17);
        w_from_be(bw, bv, 0, 32);
        // reward = balance * delta / 1e18, checked
        if w_is_zero(bw) == 0 && w_is_zero(dw) == 0 {
            let q = np_tw(18);
            w_mul(q, bw, dw);
            let back = np_tw(19);
            w_div(back, q, dw);
            if w_eq(back, bw) == 0 {
                return np_t20_ovf();
            }
            w_copy(bw, q);
        } else {
            w_zero(bw);
        }
        let pw = np_tw(20);
        w_set64(pw, 1000000000000000000);
        w_div(bw, bw, pw);
        if hd_eq(out20, holder20, 20) {
            let rw = np_tw(21);
            w_from_be(rw, rb, 0, 32);
            let s2 = np_tw(22);
            w_add(s2, rw, bw);
            if w_lt(s2, rw) {
                return np_t20_ovf();
            }
            w_to_be(rb, 0, s2);
        } else {
            let db: Packed = np_tb(31);
            hd_map(db, out20, 20, T20_URI);
            let dv = np_tb(29);
            let dk = np_tb(30);
            // read the delegate's struct (3 slots), write it back
            let d0 = np_pb(16);
            let d1 = np_pb(17);
            let d2 = np_pb(18);
            r = np_sload(tok, db, d0);
            if r != PcStatus.Ok { return r; }
            np_slot_add(dk, db, 1);
            r = np_sload(tok, dk, d1);
            if r != PcStatus.Ok { return r; }
            np_slot_add(dk, db, 2);
            r = np_sload(tok, dk, d2);
            if r != PcStatus.Ok { return r; }
            let rw2 = np_tw(21);
            w_from_be(rw2, d2, 0, 32);
            let s3 = np_tw(22);
            w_add(s3, rw2, bw);
            if w_lt(s3, rw2) {
                return np_t20_ovf();
            }
            w_to_be(d2, 0, s3);
            r = np_group_store(tok, db, d0);
            if r != PcStatus.Ok { return r; }
            np_slot_add(dk, db, 1);
            r = np_sstore(tok, dk, d1);
            if r != PcStatus.Ok { return r; }
            np_slot_add(dk, db, 2);
            r = np_sstore(tok, dk, d2);
            if r != PcStatus.Ok { return r; }
            hd_copy(dv, dv, 0);
        }
    }
    hd_copy(rpt, g, 32);
    r = np_group_store(tok, base, rr);
    if r != PcStatus.Ok { return r; }
    np_slot_add(k, base, 1);
    r = np_sstore(tok, k, rpt);
    if r != PcStatus.Ok { return r; }
    np_slot_add(k, base, 2);
    return np_sstore(tok, k, rb);
}

// opted_in_supply += amount (add = 1) or -= amount, u128 checked.
@total @span(tok, 20) fn np_t20_opted(tok: Tip20Addr, amount: u64, add: u64) -> PcStatus {
    let k = np_tb(24);
    let v = np_tb(25);
    np_slot(k, T20_OPTED);
    let r = np_sload(tok, k, v);
    if r != PcStatus.Ok { return r; }
    let w = np_tw(23);
    w_zero(w);
    w_from_be(w, v, 16, 16);
    let n = np_tw(24);
    if add == 1 {
        w_add(n, w, amount);
        if w_lt(n, w) { return np_t20_ovf(); }
    } else {
        if w_lt(w, amount) { return np_t20_ovf(); }
        w_sub(n, w, amount);
    }
    let t = np_tb(26);
    w_to_be(t, 0, n);
    if hd_iszero(t, 16) == 0 {
        return np_t20_ovf();
    }
    return np_sstore(tok, k, t);
}

// handle_rewards_on_transfer(from, to, amount), pre-T8.
@total @span(tok, 20, from20, 20, to20, 20) fn np_t20_rewards_xfer(tok: Tip20Addr, from20: u64, to20: u64, amount: u64) -> PcStatus {
    let fd = np_pb(19);
    let td = np_pb(20);
    let r = np_t20_update(tok, from20, fd);
    if r != PcStatus.Ok { return r; }
    r = np_t20_update(tok, to20, td);
    if r != PcStatus.Ok { return r; }
    if hd_iszero(fd, 20) == 0 {
        if hd_iszero(td, 20) {
            return np_t20_opted(tok, amount, 0);
        }
        return PcStatus.Ok;
    }
    if hd_iszero(td, 20) == 0 {
        return np_t20_opted(tok, amount, 1);
    }
    return PcStatus.Ok;
}

// handle_rewards_on_mint(to, amount), pre-T8.
@total @span(tok, 20, to20, 20) fn np_t20_rewards_mint(tok: Tip20Addr, to20: u64, amount: u64) -> PcStatus {
    let td = np_pb(20);
    let r = np_t20_update(tok, to20, td);
    if r != PcStatus.Ok { return r; }
    if hd_iszero(td, 20) == 0 {
        return np_t20_opted(tok, amount, 1);
    }
    return PcStatus.Ok;
}

// changeTransferPolicyId's hosts (examples/precompiles/tip20_node.tl
// change_policy): policy_known[pid] for an id from 2, whether it is below
// TIP-403's policy_id_counter (a metered read), into np_flag; from T9 the
// write of the registry's token_transfer_policies[token] = { pid, is_set }.
@span(k0, 32) fn np_t20_pol_in(k0: u64) -> PcStatus {
    let pid = load64(k0);
    let r = tlg_tip403_registry_do_get_policy_id_counter();
    if r != PcStatus.Ok {
        return r;
    }
    np_flag = pid < tlg_tip403_registry_rd_view_out;
    return PcStatus.Ok;
}

@span(v, 32) fn np_t20_reg_pid(v: u64) -> PcStatus {
    let k = np_tb(6);
    let w = np_tb(7);
    hd_map(k, tlg_tip20_node_acct(), 20, 4);
    np_u64_32(w, load64(v));
    store8(w + 23, 1);
    return np_sstore(np_t20_a403(), k, w);
}

// TIP403Registry's address np_a_403 (np_init's np_c20, a span global).
@span(return, 20) fn np_t20_a403() -> u64 {
    if np_a_403 != 0 {
        return np_a_403;
    }
    rt_fatal(98);                            // unreachable: np_init sets it before any call
    return np_t20_z32();
}

// The ISSUER_ROLE word (mint; pc.tl's np_r_issuer word).
var np_r_isw: [u8; 32];

@total @span(return, 32) fn np_t20_r_issuer() -> u64 {
    let p = bufaddr(np_r_isw);
    np_put32(p, 0x114e74f6ea3bd819, 0x998f78687bfcb11b, 0x140da08e9b7d222f, 0xa9c1f1ba1f2aa122);
    return p;
}


// ---- burnBlocked / burnAt (tip20/mod.rs burn_blocked, burn_at,
// check_burn_address) ------------------------------------------------------------
// burnBlocked: T3+ not paused; BURN_BLOCKED_ROLE (both gen0's, the op
// burn_from of examples/precompiles/tip20_node.tl); from not protected;
// from NOT authorized as a sender under the token's policy (else
// PolicyForbids); _transfer(from, 0, amount); total_supply -= amount
// (InsufficientBalance); BurnBlocked(from indexed, amount). Mainnet block
// 3348675 is the first.

const E_PROTECTED = 0xe1320079;          // ProtectedAddress()

// check_burn_address: PROTECTED (fee manager, DEX; T5 the channel reserve;
// T6 the receive-policy guard), T5 the token itself, T12 a zone portal.
@total @span(from20, 20) fn np_t20_burn_addr(tok: Tip20Addr, from20: u64) -> PcStatus {
    let hi = np_be(from20, 4);
    let low0 = hd_iszero(from20 + 4, 16);
    let prot = 0;
    if low0 && (hi == 0xfeec0000 || hi == 0xdec00000) { prot = 1; }
    if tempo_at(Fork.T5) && low0 && hi == 0x4d505000 { prot = 1; }
    if tempo_at(Fork.T6) && hd_eq(from20, np_a_guard, 20) { prot = 1; }
    if tempo_at(Fork.T5) && hd_eq(from20, tok, 20) { prot = 1; }
    if tempo_at(Fork.T12) && hi == 0x5ad00000 && hd_iszero(from20 + 4, 8) { prot = 1; }
    if prot {
        return np_rev(E_PROTECTED);
    }
    return PcStatus.Ok;
}

// burnBlocked(from, amount) after its op (tip20_node.tl burn_from, kind
// 0: the paused state from T3, BURN_BLOCKED_ROLE): burn_blocked with
// check_protected, the protected-address and policy checks and the burn.
@span(tok, 20, from20, 20, amount, 32) fn np_t20_burn_blocked(tok: Tip20Addr, from20: u64, amount: u64) -> PcStatus {
    let r = np_t20_burn_addr(tok, from20);
    if r != PcStatus.Ok {
        return r;
    }
    r = tlg_tip403_registry_do_token_policy_id(tok);
    if r != PcStatus.Ok {
        return r;
    }
    r = tlg_tip403_registry_do_is_authorized_as(tlg_tip403_registry_rd_view_out, from20, NpRole.Sender);
    if r != PcStatus.Ok {
        return r;
    }
    if tlg_tip403_registry_rd_auth_out {
        return np_rev(E_POLICY_FORBIDS);
    }
    return np_t20_bblk_burn(tok, from20, from20, amount);
}

// burn_blocked's burn: amount from bf's balance to zero, the supply's fall
// and BurnBlocked(from20, amount).
@total @span(tok, 20, bf, 20, from20, 20, amount, 32) fn np_t20_bblk_burn(tok: Tip20Addr, bf: u64, from20: u64, amount: u64) -> PcStatus {
    let r = np_lg_burn(tok, bf, amount);
    if r != PcStatus.Ok {
        return r;
    }
    np_out_len = 0;
    return np_t20_ev(tok, NP_T_BBLK, from20, from20, 1, amount);
}

// ---- rewards (tip20/rewards.rs distribute_reward, set_reward_recipient,
// claim_rewards and the views) ----------------------------------------------------
// distributeReward and setRewardRecipient are no-ops from T7; update_rewards
// is one from T8 (zero delegate, no reads). Mainnet: claimRewards 10129394,
// setRewardRecipient 10130301, distributeReward 10301482.

const E_INVALID_AMOUNT = 0x2c5211c6;     // InvalidAmount()
const E_NO_OPTED = 0xe845980e;           // NoOptedInSupply()
var np_rwb: [u8; 1024];

// Scratch words of these ops, k < 32: word k. The URI record (3 words) and
// the EIP-712 domain (5 words) have their own buffers.
var np_t20_urb: [u8; 96];
var np_t20_dmb: [u8; 160];

@total @span(return, 32) @pre(k <= 31) fn np_rx(k: u64) -> u64 {
    return bufaddr(np_rwb) + 32 * k;
}

// update_rewards with its T8 gate: the delegate into out20.
@total @span(tok, 20, holder20, 20, out20, 20) fn np_t20_upd(tok: Tip20Addr, holder20: u64, out20: u64) -> PcStatus {
    if tempo_at(Fork.T8) {
        hd_zero(out20, 20);
        return PcStatus.Ok;
    }
    return np_t20_update(tok, holder20, out20);
}

// user_reward_info[a] (3 slots) into b, b + 32, b + 64; its base key into kb.
@total @span(tok, 20, a20, 20, kb, 32, b, 96) fn np_t20_uri_rd(tok: Tip20Addr, a20: u64, kb: u64, b: u64) -> PcStatus {
    hd_map(kb, a20, 20, T20_URI);
    let k = np_rx(1);
    let r = np_sload(tok, kb, b);
    if r != PcStatus.Ok { return r; }
    np_slot_add(k, kb, 1);
    r = np_sload(tok, k, b + 32);
    if r != PcStatus.Ok { return r; }
    np_slot_add(k, kb, 2);
    return np_sload(tok, k, b + 64);
}

// user_reward_info write of b, b + 32, b + 64 at base key kb.
@total @span(tok, 20, kb, 32, b, 96) fn np_t20_uri_wr(tok: Tip20Addr, kb: Packed, b: u64) -> PcStatus {
    let k = np_rx(1);
    let r = np_group_store(tok, kb, b);
    if r != PcStatus.Ok { return r; }
    np_slot_add(k, kb, 1);
    r = np_sstore(tok, k, b + 32);
    if r != PcStatus.Ok { return r; }
    np_slot_add(k, kb, 2);
    return np_sstore(tok, k, b + 64);
}

@total @span(tok, 20, a20, 20, out32, 32) fn np_t20_bal_rd(tok: Tip20Addr, a20: u64, out32: u64) -> PcStatus {
    let k = np_rx(2);
    np_bal_slot(k, a20);
    return np_sload(tok, k, out32);
}

@total @span(tok, 20, a20, 20, v32, 32) fn np_t20_bal_wr(tok: Tip20Addr, a20: u64, v32: u64) -> PcStatus {
    let k = np_rx(2);
    np_bal_slot(k, a20);
    return np_sstore(tok, k, v32);
}

@total @span(tok, 20) fn np_t20_not_paused(tok: Tip20Addr) -> PcStatus {
    let r = np_t20_paused(tok);
    if r != PcStatus.Ok {
        return r;
    }
    if np_flag {
        return np_rev(E_PAUSED);
    }
    return PcStatus.Ok;
}

// claimRewards() -> uint256.
fn np_t20_claim(tok: Tip20Addr, sender20: u64) -> PcStatus {
    let r = np_t20_not_paused(tok);
    if r != PcStatus.Ok { return r; }
    r = ch_xfer_auth(tok, tok, sender20);
    if r != PcStatus.Ok { return r; }
    let rr = np_rx(0);
    r = np_t20_upd(tok, sender20, rr);
    if r != PcStatus.Ok { return r; }
    let kb = np_rx(3);
    let b = bufaddr(np_t20_urb);
    r = np_t20_uri_rd(tok, sender20, kb, b);
    if r != PcStatus.Ok { return r; }
    let aw = np_rx(7);
    w_from_be(aw, b + 64, 0, 32);
    let cb = np_rx(8);
    r = np_t20_bal_rd(tok, tok, cb);
    if r != PcStatus.Ok { return r; }
    let cw = np_rx(9);
    w_from_be(cw, cb, 0, 32);
    let mx = np_rx(10);
    if w_lt(aw, cw) {
        w_copy(mx, aw);
    } else {
        w_copy(mx, cw);
    }
    let nw = np_rx(11);
    w_sub(nw, aw, mx);
    w_to_be(b + 64, 0, nw);
    r = np_t20_uri_wr(tok, kb, b);
    if r != PcStatus.Ok { return r; }
    if w_is_zero(mx) == 0 {
        w_sub(nw, cw, mx);
        let v = np_rx(12);
        w_to_be(v, 0, nw);
        r = np_t20_bal_wr(tok, tok, v);
        if r != PcStatus.Ok { return r; }
        r = np_t20_bal_rd(tok, sender20, v);
        if r != PcStatus.Ok { return r; }
        let sw = np_rx(13);
        w_from_be(sw, v, 0, 32);
        w_add(nw, sw, mx);
        if w_lt(nw, sw) {
            return np_t20_ovf();
        }
        w_to_be(v, 0, nw);
        r = np_t20_bal_wr(tok, sender20, v);
        if r != PcStatus.Ok { return r; }
        if hd_iszero(rr, 20) == 0 {
            r = np_t20_opted(tok, mx, 1);
            if r != PcStatus.Ok { return r; }
        }
        r = np_t20_ev(tok, NP_T_TRANSFER, tok, sender20, 2, mx);
        if r != PcStatus.Ok { return r; }
    }
    w_to_be(np_o(), 0, mx);
    np_out_len = 32;
    return PcStatus.Ok;
}

// setRewardRecipient(recipient).
fn np_t20_set_rr(tok: Tip20Addr, sender20: u64, rcpt20: u64) -> PcStatus {
    np_out_len = 0;
    if tempo_at(Fork.T7) {
        return PcStatus.Ok;
    }
    let r = np_t20_not_paused(tok);
    if r != PcStatus.Ok { return r; }
    if tempo_at(Fork.T3) && np_is_virtual(rcpt20) {
        return np_rev(E_INVALID_RECIPIENT);
    }
    let rz = hd_iszero(rcpt20, 20);
    if rz == 0 {
        r = ch_xfer_auth(tok, sender20, rcpt20);
        if r != PcStatus.Ok { return r; }
    }
    let fd = np_rx(0);
    r = np_t20_upd(tok, sender20, fd);
    if r != PcStatus.Ok { return r; }
    let hb = np_rx(8);
    r = np_t20_bal_rd(tok, sender20, hb);
    if r != PcStatus.Ok { return r; }
    let hw = np_rx(9);
    w_from_be(hw, hb, 0, 32);
    if hd_iszero(fd, 20) == 0 {
        if rz {
            r = np_t20_opted(tok, hw, 0);
            if r != PcStatus.Ok { return r; }
        }
    } else if rz == 0 {
        r = np_t20_opted(tok, hw, 1);
        if r != PcStatus.Ok { return r; }
    }
    let kb = np_rx(3);
    let b = bufaddr(np_t20_urb);
    r = np_t20_uri_rd(tok, sender20, kb, b);
    if r != PcStatus.Ok { return r; }
    hd_zero(b, 12);
    hd_copy(b + 12, rcpt20, 20);
    r = np_t20_uri_wr(tok, kb, b);
    if r != PcStatus.Ok { return r; }
    return np_t20_ev_aa(tok, NP_T_RRSET, sender20, rcpt20);
}

// distributeReward(amount).
fn np_t20_distribute(tok: Tip20Addr, sender20: u64, amount: u64) -> PcStatus {
    np_out_len = 0;
    if tempo_at(Fork.T7) {
        return PcStatus.Ok;
    }
    let r = np_t20_not_paused(tok);
    if r != PcStatus.Ok { return r; }
    if w_is_zero(amount) {
        return np_rev(E_INVALID_AMOUNT);
    }
    r = ch_xfer_auth(tok, sender20, tok);
    if r != PcStatus.Ok { return r; }
    r = np_kc_authorize(sender20, tok, amount);
    if r != PcStatus.Ok { return r; }
    let dst = tok + 0;                  // the token as the recipient (plain)
    if np_nz20(dst) == 0 {
        return np_uns(165);             // unreachable: a TIP-20's address is not zero
    }
    r = np_t20_move(tok, sender20, dst, amount);
    if r != PcStatus.Ok { return r; }
    let k = np_rx(1);
    let v = np_rx(8);
    np_slot(k, T20_OPTED);
    r = np_sload(tok, k, v);
    if r != PcStatus.Ok { return r; }
    let ow = np_rx(9);
    w_zero(ow);
    w_from_be(ow, v, 16, 16);
    if w_is_zero(ow) {
        return np_rev(E_NO_OPTED);
    }
    // delta = amount * 1e18 / opted, checked
    let pw = np_rx(10);
    w_set64(pw, 1000000000000000000);
    let q = np_rx(11);
    w_mul(q, amount, pw);
    let back = np_rx(12);
    w_div(back, q, pw);
    if w_eq(back, amount) == 0 {
        return np_t20_ovf();
    }
    w_div(q, q, ow);
    np_slot(k, T20_GRPT);
    r = np_sload(tok, k, v);
    if r != PcStatus.Ok { return r; }
    let gw = np_rx(13);
    w_from_be(gw, v, 0, 32);
    let nw = np_rx(14);
    w_add(nw, gw, q);
    if w_lt(nw, gw) {
        return np_t20_ovf();
    }
    w_to_be(v, 0, nw);
    r = np_sstore(tok, k, v);
    if r != PcStatus.Ok { return r; }
    np_out_len = 0;
    return np_t20_ev(tok, NP_T_RDIST, sender20, sender20, 1, amount);
}

// ---- quote token (tip20/mod.rs set_next_quote_token,
// complete_quote_token_update) -----------------------------------------------------
// Mainnet: both first revert Unauthorized at 10277232 / 10277731; first
// succeed at 41850367 / 41964524.

const E_INVALID_QUOTE = 0xd15b4fe2;      // InvalidQuoteToken()
const E_INVALID_TOKEN = 0xc1ab6dc1;      // InvalidToken()

// currency() == "USD" of tok into np_flag: the whole string read (every
// chunk of a long one metered), then compared. Also the fee manager's and
// the DEX's validate_usd_currency.
@total @span(tok, 20) fn np_t20_is_usd(tok: Tip20Addr) -> PcStatus {
    let b = np_t20_ls();
    let c = b + 128;
    let r = np_t20_load_str(tok, 4, c, 32);
    if r != PcStatus.Ok { return r; }
    np_flag = np_sl == 3 && load8(c) == 0x55 && load8(c + 1) == 0x53 && load8(c + 2) == 0x44;
    return PcStatus.Ok;
}

// An address event with two indexed addresses and no data.
@total @span(tok, 20, a20, 20, b20, 20) @pre(k <= NP_T_BAT) fn np_t20_ev_aa(tok: Tip20Addr, k: u64, a20: u64, b20: u64) -> PcStatus {
    let tp = bufaddr(np_evb);
    hd_copy(tp, bufaddr(np_topb) + 32 * k, 32);
    hd_zero(tp + 32, 64);
    hd_copy(tp + 44, a20, 20);
    hd_copy(tp + 76, b20, 20);
    np_out_len = 0;
    return np_emit(tok, 3, tp, bufaddr(np_evdb), 0);
}

// setNextQuoteToken's hosts (tip20_node.tl's set_next_quote): quote_ok[q],
// whether this token is not pathUSD and q is a deployed TIP-20 (prefix,
// then the metered account read); self_usd, whether this token's currency
// is USD; and the hook's write of q into slot 7's bytes 12..31.
@span(k0, 32) fn np_t20_nq_in(k0: u64) -> PcStatus {
    np_flag = 0;
    let ta = tlg_tip20_node_acct();
    if np_be(ta, 4) == 0x20c00000 && hd_iszero(ta + 4, 16) {
        return PcStatus.Ok;                         // pathUSD
    }
    let p = np_tb(8);
    w_to_be(p, 0, k0);
    return fe_is_tip20(p + 12);
}

@span(k0, 32) fn np_t20_self_usd(k0: u64) -> PcStatus {
    let tok = tlg_tip20_node_acct();
    np_flag = 0;
    if np_is_tip20(tok) {
        return np_t20_is_usd(tok);
    }
    return PcStatus.Ok;
}

@span(v, 32) fn np_t20_nq_wr(v: u64) -> PcStatus {
    let k = np_tb(6);
    let w = np_tb(7);
    let a = np_tb(8);
    let ta = tlg_tip20_node_acct();
    np_slot(k, 7);
    let r = np_sload(ta, k, w);
    if r != PcStatus.Ok {
        return r;
    }
    w_to_be(a, 0, v);
    hd_copy(w + 12, a + 12, 20);
    return np_sstore(ta, k, w);
}

fn np_t20_complete_quote(tok: Tip20Addr, caller20: u64) -> PcStatus {
    let z = np_rx(5);
    hd_zero(z, 32);
    let r = np_t20_role(tok, caller20, z);
    if r != PcStatus.Ok { return r; }
    let k = np_rx(1);
    let v = np_rx(8);
    np_slot(k, 7);
    r = np_sload(tok, k, v);
    if r != PcStatus.Ok { return r; }
    let nx = np_rx(9);
    hd_zero(nx, 32);
    hd_copy(nx, v + 12, 20);
    let cur = np_rx(10);
    hd_zero(cur, 32);
    hd_copy(cur, nx, 20);
    let i = 0;
    while i < 4096 && (np_be(cur, 4) == 0x20c00000 && hd_iszero(cur + 4, 16)) == 0 fuel 4096 {
        if hd_eq(cur, tok, 20) {
            return np_rev(E_INVALID_QUOTE);
        }
        if np_is_tip20(cur) == 0 {
            return np_rev(E_INVALID_TOKEN);
        }
        np_slot(k, 6);
        r = np_sload(cur, k, v);
        if r != PcStatus.Ok { return r; }
        hd_copy(cur, v + 12, 20);
        i = i + 1;
    }
    if i == 4096 && (np_be(cur, 4) == 0x20c00000 && hd_iszero(cur + 4, 16)) == 0 {
        return np_uns(184);                  // unreachable: a quote chain past 4096 tokens (the old fuel trap)
    }
    np_slot(k, 6);
    hd_zero(v, 12);
    hd_copy(v + 12, nx, 20);
    r = np_sstore(tok, k, v);
    if r != PcStatus.Ok { return r; }
    return np_t20_ev_aa(tok, NP_T_QTU, caller20, nx);
}

// ---- EIP-2612 (tip20/mod.rs domain_separator, permit; T2+) -------------------
// Mainnet: permit first at 12295027 (pathUSD).

const E_PERMIT_EXPIRED = 0x1a15a3cc;     // PermitExpired()
const E_INVALID_SIG = 0x8baa579f;        // InvalidSignature()
const E_ROOT_RETIRED = 0x5eb7b977;       // RootKeyRetired(address)

// storage.keccak256: 30 + 6 per word, then the hash.
@total @pre(n <= 140737488355328) fn np_t20_keccak(p: u64, n: u64, out32: u64) -> PcStatus {
    let r = np_use(30 + 6 * ((n + 31) / 32));
    if r != PcStatus.Ok {
        return r;
    }
    keccak256(p, n, out32);
    return PcStatus.Ok;
}

// domain_separator() into out32: name() (the whole string) hashed, then
// the 5-word EIP-712 domain.
@span(tok, 20, out32, 32) fn np_t20_domain(tok: Tip20Addr, out32: u64) -> PcStatus {
    let sb = np_t20_sbuf();
    let r = np_t20_load_str(tok, 2, sb, NP_OUTCAP);
    if r != PcStatus.Ok { return r; }
    let b = bufaddr(np_t20_dmb);
    let sl = np_sl;
    if sl > 0xffffffff {
        return np_uns(185);                  // unreachable: np_t20_load_str answers longer lengths with Panic(0x11)
    }
    r = np_t20_keccak(sb, sl, b + 32);
    if r != PcStatus.Ok { return r; }
    hd_put64be(b, 0x8b73c3c69bb8fe3d);
    hd_put64be(b + 8, 0x512ecc4cf759cc79);
    hd_put64be(b + 16, 0x239f7b179b0ffaca);
    hd_put64be(b + 24, 0xa9a75d522b39400f);
    hd_put64be(b + 64, 0xc89efdaa54c0f20c);
    hd_put64be(b + 72, 0x7adf612882df0950);
    hd_put64be(b + 80, 0xf5a951637e0307cd);
    hd_put64be(b + 88, 0xcb4c672f298b8bc6);
    np_u64_32(b + 96, np_chain);
    hd_zero(b + 128, 12);
    hd_copy(b + 140, tok, 20);
    return np_t20_keccak(b, 160, out32);
}

var np_t20_pmb: [u8; 192];               // permit's struct hash input
var np_t20_pmd: [u8; 96];                // its digest input (66 bytes)

// permit(owner, spender, value, deadline, v, r, s).
@span(tok, 20) fn np_t20_permit(tok: Tip20Addr, inp: u64) -> PcStatus {
    let owner = np_arg_addr(inp, 0);
    let spender = np_arg_addr(inp, 1);
    let dl = np_rx(25);
    w_from_be(dl, np_arg(inp, 3), 0, 32);
    let now = np_rx(26);
    w_set64(now, np_now);
    if w_gt(now, dl) {
        return np_rev(E_PERMIT_EXPIRED);
    }
    let nk = np_rx(27);
    hd_map(nk, owner, 20, T20_NONCES);
    let nv = np_rx(28);
    let r = np_sload(tok, nk, nv);
    if r != PcStatus.Ok { return r; }
    let b = bufaddr(np_t20_pmb);             // 192 bytes
    hd_put64be(b, 0x6e71edae12b1b97f);
    hd_put64be(b + 8, 0x4d1f60370fef1010);
    hd_put64be(b + 16, 0x5fa2faae0126114a);
    hd_put64be(b + 24, 0x169c64845d6126c9);
    hd_zero(b + 32, 12);
    hd_copy(b + 44, owner, 20);
    hd_zero(b + 64, 12);
    hd_copy(b + 76, spender, 20);
    hd_copy(b + 96, np_arg(inp, 2), 32);
    hd_copy(b + 128, nv, 32);
    hd_copy(b + 160, np_arg(inp, 3), 32);
    let sh = np_rx(29);
    r = np_t20_keccak(b, 192, sh);
    if r != PcStatus.Ok { return r; }
    let d = bufaddr(np_t20_pmd);             // 66 bytes
    store8(d, 0x19);
    store8(d + 1, 0x01);
    r = np_t20_domain(tok, d + 2);
    if r != PcStatus.Ok { return r; }
    hd_copy(d + 34, sh, 32);
    let dg = np_rx(30);
    r = np_t20_keccak(d, 66, dg);
    if r != PcStatus.Ok { return r; }
    r = np_use(3000);
    if r != PcStatus.Ok { return r; }
    let vv = load8(np_arg(inp, 4) + 31);
    if vv < 27 || vv > 28 {
        return np_rev(E_INVALID_SIG);
    }
    let sp = np_arg(inp, 6);
    // low s: s <= n/2
    let sw = np_rx(25);
    w_from_be(sw, sp, 0, 32);
    let hn = np_rx(26);
    let hb = np_rx(31);
    hd_put64be(hb, 0x7fffffffffffffff);
    hd_put64be(hb + 8, 0xffffffffffffffff);
    hd_put64be(hb + 16, 0x5d576e7357a4501d);
    hd_put64be(hb + 24, 0xdfe92f46681b20a0);
    w_from_be(hn, hb, 0, 32);
    if w_gt(sw, hn) {
        return np_rev(E_INVALID_SIG);
    }
    let rec = np_rx(31);
    hd_zero(rec, 32);
    if secp256k1_recover(dg, vv - 27, np_arg(inp, 5), sp, rec) != 0 {
        return np_rev(E_INVALID_SIG);
    }
    if hd_iszero(rec, 20) || hd_eq(rec, owner, 20) == 0 {
        return np_rev(E_INVALID_SIG);
    }
    // the signature proves the owner's root key: from T14 it must not be retired
    r = np_retired_root(owner);
    if r != PcStatus.Ok { return r; }
    if np_flag {
        return np_rev_addr(E_ROOT_RETIRED, owner);
    }
    let w = np_rx(25);
    w_from_be(w, nv, 0, 32);
    let one = np_rx(26);
    w_set64(one, 1);
    let w2 = np_rx(29);
    w_add(w2, w, one);
    if w_lt(w2, w) {
        return np_t20_ovf();
    }
    w_to_be(nv, 0, w2);
    r = np_sstore(tok, nk, nv);
    if r != PcStatus.Ok { return r; }
    let ak = np_rx(27);
    np_allow_slot(ak, owner, spender);
    r = np_sstore(tok, ak, np_arg(inp, 2));
    if r != PcStatus.Ok { return r; }
    let am = np_rx(28);
    w_from_be(am, np_arg(inp, 2), 0, 32);
    r = np_t20_ev(tok, NP_T_APPROVAL, owner, spender, 2, am);
    if r != PcStatus.Ok { return r; }
    np_out_len = 0;
    return PcStatus.Ok;
}

// ---- TIP-1026 logo URI (tip20/mod.rs set_logo_uri; T5+) ----------------------
// Mainnet: setLogoURI first at 24543827.

const E_LOGO_LONG = 0x8d2727af;          // LogoURITooLong()
const E_LOGO_BAD = 0xbc2579ba;           // InvalidLogoURI()

@total fn np_lc(c: u64) -> u64 {
    if c >= 0x41 && c <= 0x5a {
        return c + 32;
    }
    return c;
}

// is_allowed_logo_uri(p, l): scheme before the first ':' is ALPHA *(ALNUM /
// + - .) and one of https, http, ipfs, data (ASCII case-insensitive).
@total @span(p, l) @pre(l <= 256) fn np_logo_ok(p: u64, l: u64) -> u64 {
    if l == 0 {
        return 0;                               // as the colon scan below: i == l
    }
    let i = 0;
    while i < l && load8(p + i) != 0x3a fuel 16384 {
        i = i + 1;
    }
    if i == l || i == 0 {
        return 0;
    }
    let c0 = np_lc(load8(p));
    if c0 < 0x61 || c0 > 0x7a {
        return 0;
    }
    let j = 1;
    while j < i && j < l fuel 16384 {           // j < l: i < l restated
        let c = np_lc(load8(p + j));
        let ok = (c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39) || c == 0x2b || c == 0x2d || c == 0x2e;
        if ok == 0 {
            return 0;
        }
        j = j + 1;
    }
    // https 68 74 74 70 73, http, ipfs 69 70 66 73, data 64 61 74 61 (l > i
    // restates i < l, the colon inside, for the byte reads)
    if i == 5 && l > 5 && np_lc(load8(p)) == 0x68 && np_lc(load8(p + 1)) == 0x74 && np_lc(load8(p + 2)) == 0x74 && np_lc(load8(p + 3)) == 0x70 && np_lc(load8(p + 4)) == 0x73 {
        return 1;
    }
    if i == 4 && l > 4 && np_lc(load8(p)) == 0x68 && np_lc(load8(p + 1)) == 0x74 && np_lc(load8(p + 2)) == 0x74 && np_lc(load8(p + 3)) == 0x70 {
        return 1;
    }
    if i == 4 && l > 4 && np_lc(load8(p)) == 0x69 && np_lc(load8(p + 1)) == 0x70 && np_lc(load8(p + 2)) == 0x66 && np_lc(load8(p + 3)) == 0x73 {
        return 1;
    }
    if i == 4 && l > 4 && np_lc(load8(p)) == 0x64 && np_lc(load8(p + 1)) == 0x61 && np_lc(load8(p + 2)) == 0x74 && np_lc(load8(p + 3)) == 0x61 {
        return 1;
    }
    return 0;
}

// setLogoURI(string): tf_sp / tf_sl hold the decoded argument.
// The string is tf_str's argument 0 (tf_arg_logo_ok, tf_arg_logo_w).
@span(tok, 20, caller20, 20, inp, n) fn np_t20_set_logo(tok: Tip20Addr, caller20: u64, inp: u64, n: u64) -> PcStatus {
    let z = np_rx(5);
    hd_zero(z, 32);
    let r = np_t20_role(tok, caller20, z);
    if r != PcStatus.Ok { return r; }
    let l = tf_sla[0];
    if l > 256 {
        return np_rev(E_LOGO_LONG);
    }
    if l > 0 && tf_arg_logo_ok(inp, n, 0) == 0 {
        return np_rev(E_LOGO_BAD);
    }
    return tf_arg_logo_w(tok, caller20, inp, n, 0);
}

// write_logo_uri after validate_logo_uri: store the string, emit
// LogoURIUpdated(updater, newLogoURI).
@total @span(tok, 20, caller20, 20, p, l) @pre(l <= 256) fn np_t20_write_logo(tok: Tip20Addr, caller20: u64, p: u64, l: u64) -> PcStatus {
    let r = tf_store_str(tok, 5, p, l);
    if r != PcStatus.Ok { return r; }
    let tp = bufaddr(np_evb);
    hd_copy(tp, bufaddr(np_topb) + 32 * NP_T_LOGO, 32);
    hd_zero(tp + 32, 12);
    hd_copy(tp + 44, caller20, 20);
    // data: offset 32, length, bytes padded
    let dd = tf_db();
    np_u64_32(dd, 32);
    np_u64_32(dd + 32, l);
    let pad = (32 - l % 32) % 32;
    hd_copy(dd + 64, p, l);
    hd_zero(dd + 64 + l, pad);
    np_out_len = 0;
    return np_emit(tok, 2, tp, dd, 64 + l + pad);
}

// burnAt(from, amount) (T12+): not paused, BURN_AT_ROLE, from not protected,
// the keychain spending limit of from, _transfer to 0, total supply, BurnAt.

@span(tok, 20, sender20, 20, from20, 20, amount, 32) fn np_t20_burn_at(tok: Tip20Addr, sender20: u64, from20: u64, amount: u64) -> PcStatus {
    let r = np_t20_burn_addr(tok, from20);
    if r != PcStatus.Ok { return r; }
    r = np_kc_authorize(from20, tok, amount);
    if r != PcStatus.Ok { return r; }
    r = np_lg_burn(tok, from20, amount);
    if r != PcStatus.Ok { return r; }
    let tp = bufaddr(np_evb);
    hd_copy(tp, bufaddr(np_topb) + 32 * NP_T_BAT, 32);
    hd_zero(tp + 32, 64);
    hd_copy(tp + 44, sender20, 20);
    hd_copy(tp + 76, from20, 20);
    w_to_be(tp + 96, 0, amount);
    np_out_len = 0;
    return np_emit(tok, 4, tp, bufaddr(np_evdb), 0);
}

// TempoPrecompileError::under_overflow(): Panic(0x11).
@total fn np_t20_ovf() -> PcStatus {
    np_rev(0x4e487b71);
    let o = np_o();
    hd_zero(o + 4, 32);
    store8(o + 35, 0x11);
    np_out_len = 36;
    return PcStatus.Rev;
}
