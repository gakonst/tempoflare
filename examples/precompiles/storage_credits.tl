// Storage credits (TIP-1060) as a tl-ledger program: the state-changing
// surface of Tempo's reference node, crates/precompiles/src/storage_credits/
// {mod,accounting,dispatch}.rs in tempoxyz/tempo at 18679029 (latest fork,
// T7+: credits are live).
//
// Ops and their reference functions:
//   set_mode        -> mod.rs:StorageCredits::set_mode (ABI setMode)
//   set_budget      -> mod.rs:StorageCredits::set_budget (ABI setBudget; also
//                      the first half of with_budget)
//   end_budget      -> mod.rs:StorageCredits::with_budget, its reset to
//                      Preserve after the closure (budget 0, refunds kept)
//   sstore_clear    -> accounting.rs:sstore_storage_credits, a nonzero-to-zero
//                      SSTORE by owner (mints one credit, saturating)
//   sstore_create   -> accounting.rs:sstore_storage_credits, a zero-to-nonzero
//                      SSTORE by owner (spends a credit in Direct mode, counts
//                      a pending refund in Refund mode)
//
// Conventions (as in examples/tip20.tl): sender is msg.sender; checks in the
// reference's order with its error names; events are not state.
//
// Modelling:
//   - the persistent balance (a u64 at slot uint256(account)) is credits;
//     the transient TransientState word at the same slot is three maps:
//     credit_mode (0 Refund, 1 Preserve, 2 Direct), budget and
//     pending_refunds (u64s). Saturating u64 adds are 'if x < U64_MAX'.
//   - Mode decoding (TryFrom<Mode>) is 'require mode <= 2 else InvalidMode'.
//   - NonCreditableSlots and the minting switch are externs.
//   - gas (warm/cold read costs, STORAGE_CREDIT_VALUE, the clean-update
//     charge) is not state: an out-of-gas halt is not modelled.
//   - sstore_create in Direct mode: 'credit > 0 && budget > 0' falls through
//     to the Preserve path (gas only) when either is zero.
//
// Left out: track_minted_credits and the balance_of/mode_of/budget_of views
// (read-only); the u64::from_word fatal error on a corrupt balance (a bound
// on every map entry, which tl's scalar invariants cannot state);
// StorageCreditDeltas::flush, which writes the stablecoin DEX's own
// dex_storage_credits (DEX state, its own program); end-of-transaction
// refund settlement of pending_refunds, which lives in the EVM handler
// (crates/evm), not this precompile.

ledger storage_credits;

const U64_MAX: u256 = 18446744073709551615;
const REFUND: u256 = 0;
const PRESERVE: u256 = 1;
const DIRECT: u256 = 2;
const STORAGE_CREDITS_ADDRESS: address = 0x1060000000000000000000000000000000000000;

state credits: map[address] u256;
state credit_mode: map[address] u256;
state budget: map[address] u256;
state pending_refunds: map[address] u256;

// NonCreditableSlots::is_non_creditable_slot(owner, slot): the fee payer's
// fee-token balance or the keychain fee key's spending limit.
extern non_creditable: map[address][bytes32] bool;
// tip1060_storage_credit_minting_enabled().
extern minting_enabled: bool;

// (A guard 'owner != STORAGE_CREDITS_ADDRESS before credits' is not provable
// yet: the checker does not carry address != facts into guards.)
// A pending refund is only ever counted in Refund mode.
guard refund_mode: credit_mode[owner] == 0 before pending_refunds;

// Every field is a u64 (the persistent balance and TransientState's budget
// and pending_refunds) and the mode a CreditMode (0..=2): set_mode decodes
// it, the counters saturate (saturating_add) or stop at zero (credit > 0,
// budget > 0) in the reference.
invariant credits_fit[a: address]: credits[a] <= U64_MAX;
invariant budget_fit[a: address]: budget[a] <= U64_MAX;
invariant pending_fit[a: address]: pending_refunds[a] <= U64_MAX;
invariant mode_fit[a: address]: credit_mode[a] <= DIRECT;
// Step invariant: no op of the precompile lowers a pending refund count
// (set_mode, set_budget and with_budget's reset keep it; only the EVM
// handler's end-of-transaction settlement, outside this program, clears it).
invariant pending_mono[a: address]: old(pending_refunds[a]) <= pending_refunds[a];

// set_mode -> write_mode_with_budget(sender, mode, MAX if Direct else 0):
// only the sender's mode and budget change; its pending refunds and every
// balance are kept.
op set_mode(sender: address, mode: u256)
    modifies credit_mode[sender], budget[sender]
    ensures credit_mode[sender] == mode && mode <= DIRECT
    ensures budget[sender] == U64_MAX when mode == DIRECT
    ensures budget[sender] == 0 when mode <= PRESERVE
{
    require mode <= DIRECT else InvalidMode;
    credit_mode[sender] = mode;
    if mode == DIRECT {
        budget[sender] = U64_MAX;
    } else {
        budget[sender] = 0;
    }
}

// set_budget -> write_mode_with_budget(sender, Direct, credit_budget).
op set_budget(sender: address, credit_budget: u64)
    modifies credit_mode[sender], budget[sender]
    ensures credit_mode[sender] == DIRECT && budget[sender] == credit_budget
{
    credit_mode[sender] = DIRECT;
    budget[sender] = credit_budget;
}

// with_budget's reset: Preserve, budget 0, pending_refunds kept.
op end_budget(owner: address)
    modifies credit_mode[owner], budget[owner]
    ensures credit_mode[owner] == PRESERVE && budget[owner] == 0
{
    credit_mode[owner] = PRESERVE;
    budget[owner] = 0;
}

// x->0: the owner's balance gains one credit (saturating) unless the owner
// is the precompile, the slot is non-creditable or minting is off; nothing
// else changes (no transient state is touched).
op sstore_clear(owner: address, slot: bytes32)
    modifies credits[owner]
    ensures credits[owner] == old(credits[owner]) + 1 when owner != STORAGE_CREDITS_ADDRESS && !non_creditable[owner][slot] && minting_enabled && credits[owner] < U64_MAX
    ensures credits[owner] == old(credits[owner]) when owner == STORAGE_CREDITS_ADDRESS
    ensures credits[owner] == old(credits[owner]) when non_creditable[owner][slot]
    ensures credits[owner] == old(credits[owner]) when !minting_enabled
    ensures credits[owner] == U64_MAX when credits[owner] == U64_MAX
{
    if owner != STORAGE_CREDITS_ADDRESS && !non_creditable[owner][slot] && minting_enabled {
        if credits[owner] < U64_MAX {
            credits[owner] += 1;
        }
    }
}

// 0->x, by mode (accounting.rs's match on transient_state.mode):
//   Direct with credit > 0 and budget > 0: spend one credit, and one unit of
//     a finite budget (an unlimited budget, u64::MAX, is never decremented);
//   Direct without either, or Preserve: gas only, no state;
//   Refund: count a pending refund (saturating), credits untouched;
// and the precompile's own slots skip accounting altogether.
op sstore_create(owner: address)
    modifies credits[owner], budget[owner], pending_refunds[owner]
    ensures credits[owner] == old(credits[owner]) && budget[owner] == old(budget[owner]) && pending_refunds[owner] == old(pending_refunds[owner]) when owner == STORAGE_CREDITS_ADDRESS
    ensures credits[owner] == old(credits[owner]) - 1 && pending_refunds[owner] == old(pending_refunds[owner]) when owner != STORAGE_CREDITS_ADDRESS && credit_mode[owner] == DIRECT && credits[owner] >= 1 && budget[owner] >= 1
    ensures budget[owner] == old(budget[owner]) - 1 when owner != STORAGE_CREDITS_ADDRESS && credit_mode[owner] == DIRECT && credits[owner] >= 1 && budget[owner] >= 1 && budget[owner] < U64_MAX
    ensures budget[owner] == U64_MAX when budget[owner] == U64_MAX
    ensures credits[owner] == old(credits[owner]) && budget[owner] == old(budget[owner]) && pending_refunds[owner] == old(pending_refunds[owner]) when credit_mode[owner] == DIRECT && credits[owner] == 0
    ensures credits[owner] == old(credits[owner]) && budget[owner] == old(budget[owner]) && pending_refunds[owner] == old(pending_refunds[owner]) when credit_mode[owner] == DIRECT && budget[owner] == 0
    ensures credits[owner] == old(credits[owner]) && budget[owner] == old(budget[owner]) && pending_refunds[owner] == old(pending_refunds[owner]) when credit_mode[owner] == PRESERVE
    ensures credits[owner] == old(credits[owner]) && budget[owner] == old(budget[owner]) when credit_mode[owner] == REFUND
    ensures pending_refunds[owner] == old(pending_refunds[owner]) + 1 when owner != STORAGE_CREDITS_ADDRESS && credit_mode[owner] == REFUND && pending_refunds[owner] < U64_MAX
    ensures pending_refunds[owner] == U64_MAX when pending_refunds[owner] == U64_MAX
{
    if owner != STORAGE_CREDITS_ADDRESS {
        if credit_mode[owner] == DIRECT && credits[owner] > 0 && budget[owner] > 0 {
            credits[owner] -= 1;
            if budget[owner] != U64_MAX {
                budget[owner] -= 1;
            }
        } else {
            if credit_mode[owner] == REFUND && pending_refunds[owner] < U64_MAX {
                pending_refunds[owner] += 1;
            }
        }
    }
}

// Node bindings (gen0; docs/ARCHITECTURE.md "Node declarations"): the
// balance is the low 8 bytes of the persistent word at the account's
// left-padded address; the TransientState word at the same key packs mode
// (limb 0), budget (limb 1) and pending_refunds (limb 3), so set_mode and
// set_budget read it with one TLOAD and write it back with one TSTORE, as
// the reference's credit_state_of and write_credit_state_of. (limb 2 and
// limb 0's high bytes are zero in every word the precompile writes, so the
// fields keep them.)
node checked;
node account np_a_cred;
// The externs are the EVM handler's (its SSTORE accounting), which the node
// runs outside this module: the abi calls never read them.
node input non_creditable;
node input minting_enabled;
node slot credits = direct field 24 8;
node slot credit_mode = direct field 24 8 transient;
node slot budget = direct field 16 8 transient;
node slot pending_refunds = direct field 0 8 transient;
node abi_group PA_CREDITS;
node abi set_mode = 0x21175b4a caller sender mut arg mode enum 3;
node abi set_budget = 0xffe295c3 caller sender mut;
node view credits = 0x70a08231;
node view credit_mode = 0x13668995;
node view budget = 0x7865e71f;
node revert InvalidMode = 0xa0042b17;

// The other precompiles' with_budget (channel reserve, DEX): set_budget
// and end_budget as metered entries, and the credit balance as a metered
// read.
node entry set_budget;
node entry end_budget;
node read credits;
