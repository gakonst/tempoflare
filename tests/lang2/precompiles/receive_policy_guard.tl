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
// The receipt's key is a hash of the receipt built with nonce max(nonce, 1):
// the extern receipt_key[n], used directly as the balance's key
// (balances[receipt_key[nonce]]: a lang2 KEY_NODE over KEY_SCALAR), so
// store_blocked takes no key parameter. The key is fresh because the nonce is
// in it; the hash's freshness, which the ledger cannot compute, stays one
// assumption: 'balances[key] == 0 else ReceiptKeyCollision' (a keccak
// collision; a variant the reference never returns), which makes the
// reference's overwrite (balances[key] = amount) an add.
//
// lang2 version (docs/ARCHITECTURE.md): checked by the tl0 tlc built from lane/lang2
// once its check.tl lands. examples/precompiles/receive_policy_guard.tl is the
// version the frozen Rust tlc checks (key as a WITNESS parameter).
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

// The balance is written while nonce still holds its pre-state value (the key
// reads it); the nonce moves last.
op store_blocked(amount: u256, reason: u256, kind: u256) {
    require reason >= REASON_MIN && reason <= REASON_MAX && kind <= KIND_MAX else InvalidReceipt;
    if nonce < FIRST_NONCE {
        require balances[receipt_key[FIRST_NONCE]] == 0 else ReceiptKeyCollision;
        require amount <= max_u256 - escrowed else UnderOverflow;
        balances[receipt_key[FIRST_NONCE]] += amount;
        escrowed += amount;
        nonce = 2;
    } else {
        require nonce < U64_MAX else UnderOverflow;
        require balances[receipt_key[nonce]] == 0 else ReceiptKeyCollision;
        require amount <= max_u256 - escrowed else UnderOverflow;
        balances[receipt_key[nonce]] += amount;
        escrowed += amount;
        nonce += 1;
    }
}

op claim(sender: address, to: address, key: bytes32) {
    require to != RECEIVE_POLICY_GUARD_ADDRESS else InvalidClaimAddress;
    require !receipt_invalid else InvalidReceipt;
    require !receiver_invalid else InvalidClaimAddress;
    require is_recovery_authority[sender] else UnauthorizedClaimer;
    require balances[key] > 0 else InvalidReceipt;
    require !token_paused else ContractPaused;
    require !virtual_destination_invalid[to] else VirtualAddressUnregistered;
    require !destination_invalid[to] else InvalidRecipient;
    require !release_forbidden[to] else PolicyForbids;
    require !spending_limit_exceeded else SpendingLimitExceeded;
    let amount = balances[key];
    balances[key] -= amount;
    escrowed -= amount;
}

op burn_blocked_receipt(sender: address, key: bytes32) {
    require !receipt_invalid else InvalidReceipt;
    require !receiver_invalid else InvalidClaimAddress;
    require balances[key] > 0 else InvalidReceipt;
    require !token_paused else ContractPaused;
    require may_burn_blocked[sender] else Unauthorized;
    require !owner_may_send else PolicyForbids;
    let amount = balances[key];
    balances[key] -= amount;
    escrowed -= amount;
}
