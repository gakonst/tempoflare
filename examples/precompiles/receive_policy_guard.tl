// TIP-1028 ReceivePolicyGuard as a tl-ledger program: the state-changing
// surface of crates/precompiles/src/receive_policy_guard/{mod,dispatch}.rs in
// tempoxyz/tempo at 18679029 (T6+), for the receipts of one token.
//
// Ops -> reference (mod.rs):
//   store_blocked          ReceivePolicyGuard::store_blocked (+ next_receipt_nonce,
//                          receipt_key; pub(crate): TIP-20 calls it when a
//                          receive policy blocks an inbound transfer or mint)
//   claim                  claim (+ resolve_receipt, TIP20Token::release_blocked_funds)
//   burn_blocked_receipt   burn_blocked_receipt (+ TIP20Token::burn_blocked)
//
// Layout: nonce and balances[receipt key] are the reference's storage. A
// receipt is its key, keccak256(receipt.abi_encode()), a content hash over
// every field (token, recovery authority, originator, recipient, blocked_at,
// blocked_nonce, reason, kind, memo). escrowed is the guard's own balance of
// the token (balance[RECEIVE_POLICY_GUARD_ADDRESS] in tip20.tl): the token
// credits it in the same call that stores a receipt and debits it when a
// receipt is claimed or burned, so sum(balances) == escrowed is the guard's
// solvency, proved for every op.
//
// Conventions (as tip20.tl): sender is msg.sender; checks in the reference's
// order; events are not state; extern state is read-only input the guard
// does not own, as it stands when the op runs: this call's receipt decoding
// and recipient resolution, and the token's verdicts in release_blocked_funds
// and burn_blocked (pause, roles, TIP-403 and receive policies, access-key
// spending limits).
//
// WITNESS: the receipt's key is a hash of the receipt built with nonce
// max(nonce, 1); store_blocked takes it as key and checks it against the
// extern receipt_key[nonce] with WitnessMismatch, a variant the reference
// never returns. The key is fresh because the nonce is in it: the second
// witness check, balances[key] == 0, states that.
//
// Left out: the token's own ledger effects (tip20.tl's balance and
// total_supply moves); the escrow credit's overflow check stands for the
// token's (its supply is at most u128::MAX, so it never fires).

ledger receive_policy_guard;

const FIRST_NONCE: u64 = 1;
const RECEIVE_POLICY_GUARD_ADDRESS: address = 0xB10C000000000000000000000000000000000000;
const U64_MAX: u256 = 18446744073709551615;
// ITIP403Registry.BlockedReason: NONE 0, TOKEN_FILTER 1, RECEIVE_POLICY 2;
// IReceivePolicyGuard.InboundKind: TRANSFER 0, MINT 1.
const REASON_MIN: u256 = 1;
const REASON_MAX: u256 = 2;
const KIND_MAX: u256 = 1;

state nonce: u256;
state balances: map[bytes32] u256;
state escrowed: u256;

// keccak256 of the receipt this store_blocked call builds with blocked_nonce n.
extern receipt_key: map[u64] bytes32;
// resolve_receipt: ClaimReceiptV1::abi_decode fails; the receipt's recipient
// is a virtual address with no registered master (resolve_recipient fails).
extern receipt_invalid: bool;
extern receiver_invalid: bool;
// RecoveryMode::authority(receipt) == sender.
extern is_recovery_authority: map[address] bool;
// The token, as release_blocked_funds and burn_blocked find it.
extern token_paused: bool;
extern virtual_destination_invalid: map[address] bool; // Recipient::resolve(to): unregistered
extern destination_invalid: map[address] bool;       // Recipient::validate
extern release_forbidden: map[address] bool;         // TIP-403 or receive policy, by to
extern spending_limit_exceeded: bool;                // AccountKeychain limit (reroutes)
extern may_burn_blocked: map[address] bool;          // BURN_BLOCKED_ROLE
extern owner_may_send: bool;                         // policy subject is authorized to send

invariant nonce_bound: nonce <= 18446744073709551615;
invariant solvent: sum(balances) == escrowed;
// Step invariants (docs/PROPERTIES.md): hold across every op.
invariant nonce_mono: old(nonce) <= nonce;
// A stored receipt's amount never grows: no op tops up or re-stores a live
// receipt (store_blocked writes only a fresh key; claim and burn zero it).
invariant receipt_no_grow[k: bytes32]: balances[k] <= old(balances[k]) when old(balances[k]) >= 1;

// store_blocked: a valid reason (TOKEN_FILTER or RECEIVE_POLICY) and kind;
// next_receipt_nonce takes max(nonce, 1) and stores it plus one
// (checked_add); the receipt's fresh key holds the amount, and the guard's
// token balance grows by it. Nothing else changes.
op store_blocked(key: bytes32, amount: u256, reason: u256, kind: u256)
    modifies nonce, balances[key], escrowed
    ensures reason >= REASON_MIN && reason <= REASON_MAX && kind <= KIND_MAX
    ensures nonce == 2 when nonce == 0
    ensures nonce == old(nonce) + 1 && old(nonce) < U64_MAX when nonce >= FIRST_NONCE
    ensures old(balances[key]) == 0 && balances[key] == amount
    ensures escrowed == old(escrowed) + amount
    // Liveness (mod.rs store_blocked, next_receipt_nonce): a valid reason
    // (TOKEN_FILTER or RECEIVE_POLICY) and kind, and a nonce max(nonce, 1)
    // below u64::MAX (checked_add) store the receipt. The key is the receipt
    // built with that nonce, fresh (WITNESS). The amount is funds the token
    // already moved to the guard, so the guard's balance plus it fits
    // (amount <= max_u256 - escrowed; the u128 supply cap bounds both, but
    // stating that as two comparisons puts the clause over the checker's 8).
    completes when nonce == 0 && key == receipt_key[FIRST_NONCE] && balances[key] == 0 && reason >= REASON_MIN && reason <= REASON_MAX && kind <= KIND_MAX && amount <= max_u256 - escrowed
    completes when nonce >= FIRST_NONCE && nonce < U64_MAX && key == receipt_key[nonce] && balances[key] == 0 && reason >= REASON_MIN && reason <= REASON_MAX && kind <= KIND_MAX && amount <= max_u256 - escrowed
    // BlockedReason NONE or out of range, InboundKind __Invalid: InvalidReceipt.
    reverts when reason < REASON_MIN
    reverts when reason > REASON_MAX
    reverts when kind > KIND_MAX
    // nonce is a u64: checked_add(1) of u64::MAX fails (UnderOverflow).
    reverts when nonce >= U64_MAX
{
    require reason >= REASON_MIN && reason <= REASON_MAX && kind <= KIND_MAX else InvalidReceipt;
    if nonce < FIRST_NONCE {
        require key == receipt_key[FIRST_NONCE] else WitnessMismatch; // WITNESS
    } else {
        require nonce < U64_MAX else UnderOverflow;
        require key == receipt_key[nonce] else WitnessMismatch; // WITNESS
    }
    require balances[key] == 0 else WitnessMismatch; // WITNESS: fresh key
    require amount <= max_u256 - escrowed else UnderOverflow;
    if nonce < FIRST_NONCE {
        nonce = 2;
    } else {
        nonce += 1;
    }
    balances[key] = amount;
    escrowed += amount;
}

// claim: only the recovery authority, never to the guard itself, a live
// receipt (amount > 0), and only once release_blocked_funds' checks pass;
// the receipt is zeroed and its whole amount leaves the guard.
op claim(sender: address, to: address, key: bytes32) rollback
    modifies balances[key], escrowed
    ensures to != RECEIVE_POLICY_GUARD_ADDRESS
    ensures is_recovery_authority[sender] && !receipt_invalid && !receiver_invalid
    ensures !token_paused && !virtual_destination_invalid[to] && !destination_invalid[to] && !release_forbidden[to] && !spending_limit_exceeded
    ensures old(balances[key]) >= 1 && balances[key] == 0
    ensures escrowed + old(balances[key]) == old(escrowed)
    // Liveness (mod.rs claim, resolve_receipt, release_blocked_funds): a
    // destination other than the guard, a decodable receipt with a resolvable
    // recipient, the recovery authority calling, a live receipt, and the
    // token's release checks passing.
    completes when to != RECEIVE_POLICY_GUARD_ADDRESS && !receipt_invalid && !receiver_invalid && is_recovery_authority[sender] && balances[key] >= 1 && !token_paused && !virtual_destination_invalid[to] && !destination_invalid[to] && !release_forbidden[to] && !spending_limit_exceeded
    reverts when to == RECEIVE_POLICY_GUARD_ADDRESS
    reverts when receipt_invalid
    reverts when receiver_invalid
    reverts when !is_recovery_authority[sender]
    // amount.is_zero(): an unknown or already claimed receipt.
    reverts when balances[key] == 0
    reverts when token_paused
    reverts when virtual_destination_invalid[to]
    reverts when destination_invalid[to]
    reverts when release_forbidden[to]
    reverts when spending_limit_exceeded
{
    require to != RECEIVE_POLICY_GUARD_ADDRESS else InvalidClaimAddress;
    require !receipt_invalid else InvalidReceipt;
    require !receiver_invalid else InvalidClaimAddress;
    require is_recovery_authority[sender] else UnauthorizedClaimer;
    let amount = balances[key];
    require amount > 0 else InvalidReceipt;
    // the receipt's zeroing comes before release_blocked_funds' checks, as
    // the reference orders them; the escrow leaves once they pass
    escrowed -= amount;
    balances[key] = 0;
    require !token_paused else ContractPaused;
    require !virtual_destination_invalid[to] else VirtualAddressUnregistered;
    require !destination_invalid[to] else InvalidRecipient;
    require !release_forbidden[to] else PolicyForbids;
    require !spending_limit_exceeded else SpendingLimitExceeded;
}

// burn_blocked_receipt: a live receipt, an unpaused token, a
// BURN_BLOCKED_ROLE caller and a policy subject that may not send
// (burn_blocked's checks); the receipt is zeroed and its amount burned
// from the guard.
op burn_blocked_receipt(sender: address, key: bytes32)
    modifies balances[key], escrowed
    ensures !receipt_invalid && !receiver_invalid && !token_paused
    ensures may_burn_blocked[sender] && !owner_may_send
    ensures old(balances[key]) >= 1 && balances[key] == 0
    ensures escrowed + old(balances[key]) == old(escrowed)
    // Liveness (mod.rs burn_blocked_receipt, TIP20Token::burn_blocked with
    // check_protected false): a decodable receipt with a resolvable
    // recipient, a live receipt, an unpaused token, a BURN_BLOCKED_ROLE
    // caller and a policy subject that may not send.
    completes when !receipt_invalid && !receiver_invalid && balances[key] >= 1 && !token_paused && may_burn_blocked[sender] && !owner_may_send
    reverts when receipt_invalid
    reverts when receiver_invalid
    reverts when balances[key] == 0
    reverts when token_paused
    reverts when !may_burn_blocked[sender]
    reverts when owner_may_send
{
    require !receipt_invalid else InvalidReceipt;
    require !receiver_invalid else InvalidClaimAddress;
    let amount = balances[key];
    require amount > 0 else InvalidReceipt;
    require !token_paused else ContractPaused;
    require may_burn_blocked[sender] else Unauthorized;
    require !owner_may_send else PolicyForbids;
    // burn_blocked's TIP-20 burn of the escrow, then the receipt's zeroing
    escrowed -= amount;
    balances[key] = 0;
}

// balanceOf(receipt): the escrowed amount of the receipt's key (a view;
// balance_out is what it returned).
state balance_out: u256;

// balanceOf: a view; it returns the receipt's amount and writes nothing.
op balance_of(key: bytes32)
    modifies balance_out
    ensures balance_out == balances[key] && read(balances[key])
    // ClaimReceiptV1::try_from is its only check.
    completes when !receipt_invalid
    reverts when receipt_invalid
{
    require !receipt_invalid else InvalidReceipt;
    balance_out = balances[key];
}

// How the node runs this program (gen0's node bindings): the guard's nonce
// and balances at mod.rs's slots, and the balanceOf view (dispatch.rs). Its
// receipt argument is ABI bytes: gd_abi_key (src-tl/node/pc_guard.tl)
// decodes it into the key, reverting InvalidReceipt on a short receipt, so
// the generated call reaches the op only with a valid receipt and
// receipt_invalid reads 0. The other selectors (claim, burnBlockedReceipt)
// and the TIP-20 inbound entry stay in pc_guard.tl's np_guard_rest, so the
// cells only they use are models: escrowed is the token's balance of the
// guard, not guard storage, and the externs are their pre-checks. gen0
// rejects a model cell that any bound op or other declaration names.
node checked;
node account np_a_guard;
node slot nonce = 0 field 24 8;
node slot balances = 1;
node ghost balance_out;
node input receipt_invalid host gd_short_in metered;
node ghost escrowed;
node input receipt_key host gd_key_at metered;
node input receiver_invalid host gd_recv_in metered;
node input is_recovery_authority host gd_auth_in metered;
node input token_paused host gd_paused_in metered;
node input virtual_destination_invalid host gd_vdst_in metered;
node input destination_invalid host gd_dst_in metered;
node input release_forbidden host gd_forbid_in metered;
node input spending_limit_exceeded host gd_limit_in metered;
node input may_burn_blocked host gd_may_burn_in metered;
node input owner_may_send host gd_owner_send_in metered;
node entry store_blocked metered seed nonce arg amount word;
node abi_group PA_GUARD else np_guard_rest;
node abi balance_of = 0x78415365 arg key bytes gd_abi_key returns balances(key);
node abi burn_blocked_receipt = 0x96c1264c caller sender mut arg key bytes gd_burn_key;
node hook burn_blocked_receipt escrowed host gd_burn_hook;
node emit burn_blocked_receipt host gd_burn_log;
node abi claim = 0xbb1757cf caller sender mut arg key bytes gd_claim_key;
node hook claim escrowed host gd_claim_amt;
node emit claim host gd_claim_log;
node revert InvalidReceipt = 0xc0098aac;
node revert UnderOverflow = panic 0x11;
node revert ContractPaused = 0xab35696f;
node revert PolicyForbids = 0x54cfe659;
node revert Unauthorized = 0x82b42900;
node revert InvalidClaimAddress = 0x1f842a90;
node revert UnauthorizedClaimer = 0x5c4aa7dc;
node revert VirtualAddressUnregistered = 0xda56842c;
node revert InvalidRecipient = 0x9c8d2cd2;
node revert SpendingLimitExceeded = 0x8a9bd9b4;
