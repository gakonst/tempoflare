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
// Per-account facts are keyed invariants: every balance, budget and pending
// refund stays a u64 (so the reference's u64::from_word fatal error on a
// corrupt balance never fires) and every mode is one of the three.
//
// Left out: track_minted_credits and the balance_of/mode_of/budget_of views
// (read-only);
// StorageCreditDeltas::flush, which writes the stablecoin DEX's own
// dex_storage_credits (DEX state, its own program); end-of-transaction
// refund settlement of pending_refunds, which lives in the EVM handler
// (crates/evm), not this precompile.

// lang2 version (docs/ARCHITECTURE.md: keyed invariants, opaque address facts in
// guards): checked by the tl0 tlc built from lane/lang2 once its check.tl
// lands. examples/precompiles/storage_credits.tl is the version the frozen
// Rust tlc checks (same ops and parameters).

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

invariant credits_u64[a: address]: credits[a] <= U64_MAX;
invariant budget_u64[a: address]: budget[a] <= U64_MAX;
invariant refunds_u64[a: address]: pending_refunds[a] <= U64_MAX;
invariant mode_known[a: address]: credit_mode[a] <= DIRECT;

// The precompile's own address never mints or spends credits.
guard not_self: owner != STORAGE_CREDITS_ADDRESS before credits;
// A pending refund is only ever counted in Refund mode.
guard refund_mode: credit_mode[owner] == 0 before pending_refunds;

op set_mode(sender: address, mode: u256) {
    require mode <= DIRECT else InvalidMode;
    credit_mode[sender] = mode;
    if mode == DIRECT {
        budget[sender] = U64_MAX;
    } else {
        budget[sender] = 0;
    }
}

op set_budget(sender: address, credit_budget: u64) {
    credit_mode[sender] = DIRECT;
    budget[sender] = credit_budget;
}

op end_budget(owner: address) {
    credit_mode[owner] = PRESERVE;
    budget[owner] = 0;
}

op sstore_clear(owner: address, slot: bytes32) {
    if owner != STORAGE_CREDITS_ADDRESS && !non_creditable[owner][slot] && minting_enabled {
        if credits[owner] < U64_MAX {
            credits[owner] += 1;
        }
    }
}

op sstore_create(owner: address) {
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
