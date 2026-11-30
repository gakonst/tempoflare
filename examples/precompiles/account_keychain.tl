// Account keychain (access keys, spending limits, call scopes) as a
// tl-ledger program: the state-changing surface of Tempo's reference node,
// crates/precompiles/src/account_keychain/{mod,dispatch}.rs in
// tempoxyz/tempo at 18679029 (latest fork: T14+, so TIP-1137 applies: no
// new admin keys, stored admin keys load as plain access keys; T7's
// periodic zero sentinel and T3's periodic limits apply).
//
// Ops and their reference functions:
//   authorize_key               -> mod.rs:authorize_key_internal via
//                                  authorize_key (ABI authorizeKey_1, T3+)
//   authorize_key_with_witness  -> the same with Some(witness) (authorizeKey_2, T5+)
//   apply_limit                 -> mod.rs:apply_key_authorization_restrictions,
//                                  one TokenLimit of the authorizing call (T3 row)
//   burn_key_authorization_witness -> mod.rs:burn_key_authorization_witness
//   revoke_key                  -> mod.rs:revoke_key
//   update_spending_limit       -> mod.rs:update_spending_limit (T3 row)
//   set_allowed_calls           -> mod.rs:set_allowed_calls, one CallScope
//   remove_allowed_calls        -> mod.rs:remove_allowed_calls / remove_target_scope
//   authorize_transfer          -> mod.rs:authorize_transfer +
//                                  verify_and_update_spending (the TIP-20
//                                  transfer path's spending-limit consume)
//   authorize_approve           -> mod.rs:authorize_approve +
//                                  verify_and_update_spending (amount: the
//                                  approval's increase, skipped when none)
//   refund_spending_limit       -> mod.rs:refund_spending_limit
//   set_transaction_key, set_tx_origin -> mod.rs (handler-seeded transient words)
//
// Conventions (as in examples/tip20.tl): sender is msg.sender; checks in the
// reference's order with its error names; events are not state.
//
// Modelling:
//   - AuthorizedKey is one map per field: key_sig_type, key_expiry,
//     key_enforce, key_revoked, key_admin (keys[account][key_id]).
//   - SpendingLimitState is one map per field keyed like the reference,
//     spending_limits[limit_key][token] with limit_key =
//     keccak256(account ++ key_id). tl has no hashing, so ops take limit_key
//     as a WITNESS parameter that the caller computes; nothing in tl checks
//     it (a needed feature: hash-derived or three-key map keys).
//   - KeyScope: is_scoped[limit_key] and the target set as
//     scope_target[limit_key][target]; the nested selector and recipient
//     sets (Set<FixedBytes<4>>, Set<Address>) and their rule validation are
//     not state here: validate_call_scopes is the extern verdict
//     scope_invalid[target].
//   - Arrays in calls (limits, allowedCalls, scopes) have no tl type: their
//     whole-array checks (duplicate tokens, allow-any with scopes) are extern
//     verdicts, and their per-element writes are one op per element
//     (apply_limit, set_allowed_calls), so the reference's all-or-nothing
//     over the array is not modelled.
//   - The transient transaction_key and tx_origin are address cells, set by
//     set_transaction_key and set_tx_origin. ensure_admin_caller at T14 is:
//     a nonzero transaction_key must be the caller's own (unretired) root
//     key, since is_admin_key loads stored admin keys as plain keys
//     (TIP-1137); then tx_origin must be nonzero and equal the caller.
//   - The reference's update_spending_limit writes enforce_limits before
//     t3_spending_limit_cap can fail (it relies on the revert); here the cap
//     check comes first. Same result.
//   - expiry and next_end are u64s in the ABI; u256 parameters here, so
//     random tests can draw them near the block timestamp.
//   - compute_next_period_end divides and multiplies, which tl cannot: the
//     rollover's new period_end is a WITNESS next_end, required to be the
//     first boundary after now, (now, now + period] (WitnessMismatch);
//     alignment to period_end + k * period is not checked.
//
// set_transaction_key and set_tx_origin are the handler's writes of the
// transient words (mod.rs:set_transaction_key, set_tx_origin).
//
// Left out: authorizeKey_0 (T3+: always LegacyAuthorizeKeySelectorChanged)
// and authorizeAdminKey (unscheduled at T14; InvalidKeyId): revert-only at
// this fork; clearing nested selector/recipient rows (loops over sets); views; gas.
//
// Views the node runs from here (node abi): getTransactionKey, isAdminKey,
// isKeyAuthorizationWitnessBurned, getKey (mod.rs get_key: the key's word
// read once; a missing key, expiry 0, or a revoked one reads blank but its
// isRevoked) and getRemainingLimit (before T3) / getRemainingLimitWithPeriod
// (T3+), one op (mod.rs effective_limit_state): see get_remaining_limit.

ledger account_keychain;

const U64_MAX: u256 = 18446744073709551615;
const NO_KEY: address = 0;
// StoredSignatureType::ConfigurableAccount.
const CONFIGURABLE_ACCOUNT: u256 = 3;

// keys[account][transaction_key]: AuthorizedKey.
// What the last view returned (ghost: no storage).
state out_addr: address;
state out_bool: bool;
state out_sig: u256;
state out_exp: u256;
state out_rev: bool;
state key_sig_type: map[address][address] u256;
state key_expiry: map[address][address] u256;
state key_enforce: map[address][address] bool;
state key_revoked: map[address][address] bool;
state key_admin: map[address][address] bool;
// spending_limits[limit_key][token]: SpendingLimitState.
state limit_remaining: map[bytes32][address] u256;
state limit_max: map[bytes32][address] u256;
state limit_period: map[bytes32][address] u256;
state limit_period_end: map[bytes32][address] u256;
// key_scopes[limit_key]: is_scoped and the targets set.
state is_scoped: map[bytes32] bool;
state scope_target: map[bytes32][address] bool;
// key_authorization_witnesses[account][witness].
state witnesses: map[address][bytes32] bool;
// Transient: the transaction's access key (0 for the root key) and tx.origin.
state transaction_key: address;
state tx_origin: address;

// T14: the caller has a nonzero commitment but code that does not match it.
extern invalid_parent: map[address] bool;
// A ConfigurableAccount delegate: valid_account with matching code.
extern valid_delegate: map[address] bool;
// storage.is_retired_root(key_id) (TIP-1111).
extern retired_root: map[address] bool;
// Whole-array verdicts on the authorizing call's KeyRestrictions.
extern invalid_duplicate_tokens: bool;
extern invalid_allow_any_with_scopes: bool;
// validate_call_scope for a scope on this target.
extern scope_invalid: map[address] bool;
extern block_timestamp: u256;
// spending_limit_key(sender, key_id): keccak256(sender || key_id), the
// spending_limits and key_scopes row (the host's, from the call's
// arguments; the abi's witness for limit_key).
extern limit_key_of: bytes32;
// getRemainingLimitWithPeriod's next period end past now (host-computed)
extern next_end_of: u256;
// The forks ensure_admin_caller reads: before T2 tx_origin is not checked,
// before T6 a nonzero transaction_key is never an admin, and before T14 an
// active access key with is_admin set is one (load_active_key clears
// is_admin from T14, after reading the key).
extern pre_t2: bool;
// Before T3 updateSpendingLimit writes the remaining amount alone.
extern pre_t3: bool;
extern pre_t6: bool;
extern pre_t7: bool;
extern pre_t14: bool;

// Only the root key (or the transaction's admin key) manages keys.
guard admin_caller: tx_origin == sender unless pre_t2 before key_sig_type, key_expiry, key_revoked, key_admin, witnesses, is_scoped, scope_target;

// Step invariants (docs/PROPERTIES.md) over every account and key: a burned
// authorization witness stays burned (no replay), a revoked key stays
// revoked and never gets an expiry again (no resurrection).
invariant witness_burned[a: address][w: bytes32]: witnesses[a][w] when old(witnesses[a][w]);
invariant revoked_once[a: address][k: address]: key_revoked[a][k] when old(key_revoked[a][k]);
invariant revoked_dead[a: address][k: address]: key_expiry[a][k] == 0 when old(key_revoked[a][k]) && old(key_expiry[a][k]) == 0;
// A limit's max is a u128 (SpendingLimitState.max: u128; apply_limit and
// update_spending_limit check InvalidSpendingLimit before writing it).
invariant max_u128_row[k: bytes32][t: address]: limit_max[k][t] <= max_u128 when old(limit_max[k][t]) <= max_u128;

op authorize_key(sender: address, key_id: address, sig_type: u256, expiry: u256, enforce: u256)
    modifies key_sig_type[sender][key_id], key_expiry[sender][key_id], key_enforce[sender][key_id], key_revoked[sender][key_id], key_admin[sender][key_id]
    ensures key_sig_type[sender][key_id] == sig_type && key_expiry[sender][key_id] == expiry
    ensures key_expiry[sender][key_id] > block_timestamp
    ensures !key_revoked[sender][key_id] && !key_admin[sender][key_id]
    ensures key_enforce[sender][key_id] when enforce != 0
    ensures !key_enforce[sender][key_id] when enforce == 0
    ensures old(key_expiry[sender][key_id]) == 0 && !old(key_revoked[sender][key_id])
    ensures !invalid_parent[sender] && !invalid_duplicate_tokens && !invalid_allow_any_with_scopes
    ensures sig_type <= CONFIGURABLE_ACCOUNT
    ensures valid_delegate[key_id] when sig_type == CONFIGURABLE_ACCOUNT
    ensures !retired_root[key_id] when sig_type != CONFIGURABLE_ACCOUNT
    ensures tx_origin == sender when !pre_t2
{
    if transaction_key != 0 {
        require !pre_t6 else UnauthorizedCaller;
        // is_admin_key: the caller's own unretired root, else an active
        // admin access key before T14 (read whole, then is_admin cleared
        // from T14: the key is read at every fork).
        if transaction_key != sender {
            require !key_revoked[sender][transaction_key] && key_expiry[sender][transaction_key] != 0 && block_timestamp < key_expiry[sender][transaction_key] && pre_t14 && key_admin[sender][transaction_key] else UnauthorizedCaller;
        } else if retired_root[sender] {
            require !key_revoked[sender][transaction_key] && key_expiry[sender][transaction_key] != 0 && block_timestamp < key_expiry[sender][transaction_key] && pre_t14 && key_admin[sender][transaction_key] else UnauthorizedCaller;
        }
    }
    if pre_t2 {
    } else {
        require tx_origin != 0 && tx_origin == sender else UnauthorizedCaller;
    }
    require !invalid_parent[sender] else InvalidKeyId;
    require key_id != 0 else ZeroPublicKey;
    // A T14 delegate grant (ConfigurableAccount) skips the retired-root check.
    if sig_type == CONFIGURABLE_ACCOUNT {
        require key_id != sender else InvalidKeyId;
        require valid_delegate[key_id] else InvalidKeyId;
        require expiry > block_timestamp else ExpiryInPast;
        require key_expiry[sender][key_id] == 0 else KeyAlreadyExists;
        require !key_revoked[sender][key_id] else KeyAlreadyRevoked;
    } else {
        require expiry > block_timestamp else ExpiryInPast;
        require key_expiry[sender][key_id] == 0 else KeyAlreadyExists;
        require !key_revoked[sender][key_id] else KeyAlreadyRevoked;
        require !retired_root[key_id] else InvalidSignatureType;
        require sig_type <= CONFIGURABLE_ACCOUNT else InvalidSignatureType;
    }
    require !invalid_duplicate_tokens else InvalidSpendingLimit;
    require !invalid_allow_any_with_scopes else InvalidCallScope;
    key_sig_type[sender][key_id] = sig_type;
    key_expiry[sender][key_id] = expiry;
    if enforce != 0 {
        key_enforce[sender][key_id] = true;
    } else {
        key_enforce[sender][key_id] = false;
    }
    key_revoked[sender][key_id] = false;
    key_admin[sender][key_id] = false;
}

op authorize_key_with_witness(sender: address, key_id: address, sig_type: u256, expiry: u256, enforce: u256, witness: bytes32)
    modifies key_sig_type[sender][key_id], key_expiry[sender][key_id], key_enforce[sender][key_id], key_revoked[sender][key_id], key_admin[sender][key_id]
    ensures key_sig_type[sender][key_id] == sig_type && key_expiry[sender][key_id] == expiry
    ensures key_expiry[sender][key_id] > block_timestamp
    ensures !key_revoked[sender][key_id] && !key_admin[sender][key_id]
    ensures key_enforce[sender][key_id] when enforce != 0
    ensures !key_enforce[sender][key_id] when enforce == 0
    ensures old(key_expiry[sender][key_id]) == 0 && !old(key_revoked[sender][key_id])
    ensures !invalid_parent[sender] && !invalid_duplicate_tokens && !invalid_allow_any_with_scopes
    ensures sig_type <= CONFIGURABLE_ACCOUNT
    ensures valid_delegate[key_id] when sig_type == CONFIGURABLE_ACCOUNT
    ensures !retired_root[key_id] when sig_type != CONFIGURABLE_ACCOUNT
    ensures tx_origin == sender when !pre_t2
    // The witness was not burned, and authorizing does not burn it
    // (mod.rs: ensure_key_authorization_witness_not_burned, then only an event).
    ensures !witnesses[sender][witness]
{
    if transaction_key != 0 {
        require !pre_t6 else UnauthorizedCaller;
        // is_admin_key: the caller's own unretired root, else an active
        // admin access key before T14 (read whole, then is_admin cleared
        // from T14: the key is read at every fork).
        if transaction_key != sender {
            require !key_revoked[sender][transaction_key] && key_expiry[sender][transaction_key] != 0 && block_timestamp < key_expiry[sender][transaction_key] && pre_t14 && key_admin[sender][transaction_key] else UnauthorizedCaller;
        } else if retired_root[sender] {
            require !key_revoked[sender][transaction_key] && key_expiry[sender][transaction_key] != 0 && block_timestamp < key_expiry[sender][transaction_key] && pre_t14 && key_admin[sender][transaction_key] else UnauthorizedCaller;
        }
    }
    if pre_t2 {
    } else {
        require tx_origin != 0 && tx_origin == sender else UnauthorizedCaller;
    }
    require !invalid_parent[sender] else InvalidKeyId;
    require key_id != 0 else ZeroPublicKey;
    // A T14 delegate grant (ConfigurableAccount) skips the retired-root check.
    if sig_type == CONFIGURABLE_ACCOUNT {
        require key_id != sender else InvalidKeyId;
        require valid_delegate[key_id] else InvalidKeyId;
        require expiry > block_timestamp else ExpiryInPast;
        require key_expiry[sender][key_id] == 0 else KeyAlreadyExists;
        require !key_revoked[sender][key_id] else KeyAlreadyRevoked;
    } else {
        require expiry > block_timestamp else ExpiryInPast;
        require key_expiry[sender][key_id] == 0 else KeyAlreadyExists;
        require !key_revoked[sender][key_id] else KeyAlreadyRevoked;
        require !retired_root[key_id] else InvalidSignatureType;
        require sig_type <= CONFIGURABLE_ACCOUNT else InvalidSignatureType;
    }
    require !invalid_duplicate_tokens else InvalidSpendingLimit;
    require !invalid_allow_any_with_scopes else InvalidCallScope;
    require !witnesses[sender][witness] else KeyAuthorizationWitnessAlreadyBurned;
    key_sig_type[sender][key_id] = sig_type;
    key_expiry[sender][key_id] = expiry;
    if enforce != 0 {
        key_enforce[sender][key_id] = true;
    } else {
        key_enforce[sender][key_id] = false;
    }
    key_revoked[sender][key_id] = false;
    key_admin[sender][key_id] = false;
}

// Views: what the call returns goes to the ghost cells out_addr and
// out_bool (getTransactionKey's transient key, isAdminKey, a witness's
// burned flag).
op get_transaction_key()
    modifies out_addr
{
    out_addr = transaction_key;
}

// isAdminKey: the account's own unretired root, else an active key
// (load_active_key: not revoked, not expired) with is_admin set before
// T14 (cleared from T14).
op is_admin_key(account: address, key_id: address)
    modifies out_bool
{
    out_bool = false;
    if key_id == account && !retired_root[account] {
        out_bool = true;
    } else {
        let expiry = key_expiry[account][key_id];
        if !key_revoked[account][key_id] && expiry != 0 && block_timestamp < expiry && pre_t14 && key_admin[account][key_id] {
            out_bool = true;
        }
    }
}

op is_key_authorization_witness_burned(account: address, witness: bytes32)
    modifies out_bool
{
    if witnesses[account][witness] {
        out_bool = true;
    } else {
        out_bool = false;
    }
}

op set_transaction_key(key_id: address)
    modifies transaction_key
    ensures transaction_key == key_id
{
    transaction_key = key_id;
}

op set_tx_origin(origin: address)
    modifies tx_origin
    ensures tx_origin == origin
{
    tx_origin = origin;
}

// One TokenLimit of the authorizing call (T3): runs after the key row is
// written, inside the same call.
op apply_limit(limit_key: bytes32, token: address, amount: u256, period: u64)
    // apply_key_authorization_restrictions (T3): the row is written whole:
    // remaining and max are the limit (a u128), the period as given, the
    // period end now + period saturated at u64::MAX, or 0 when one-off.
    modifies limit_remaining[limit_key][token], limit_max[limit_key][token], limit_period[limit_key][token], limit_period_end[limit_key][token]
    ensures limit_remaining[limit_key][token] == amount && limit_max[limit_key][token] == amount && limit_period[limit_key][token] == period
    ensures amount <= max_u128
    ensures limit_period_end[limit_key][token] == 0 when period == 0
    ensures limit_period_end[limit_key][token] - block_timestamp == period when period != 0 && block_timestamp <= U64_MAX - period
    ensures limit_period_end[limit_key][token] == U64_MAX when period != 0 && block_timestamp > U64_MAX - period
{
    require amount <= max_u128 else InvalidSpendingLimit;
    limit_remaining[limit_key][token] = amount;
    limit_max[limit_key][token] = amount;
    limit_period[limit_key][token] = period;
    if period == 0 {
        limit_period_end[limit_key][token] = 0;
    } else {
        if block_timestamp <= U64_MAX - period {
            limit_period_end[limit_key][token] = block_timestamp + period;
        } else {
            limit_period_end[limit_key][token] = U64_MAX;
        }
    }
}

op burn_key_authorization_witness(sender: address, witness: bytes32)
    // Burns the witness once (mod.rs: burn_key_authorization_witness_value).
    modifies witnesses[sender][witness]
    ensures witnesses[sender][witness] && !old(witnesses[sender][witness])
    ensures tx_origin == sender when !pre_t2
{
    if transaction_key != 0 {
        require !pre_t6 else UnauthorizedCaller;
        // is_admin_key: the caller's own unretired root, else an active
        // admin access key before T14 (read whole, then is_admin cleared
        // from T14: the key is read at every fork).
        if transaction_key != sender {
            require !key_revoked[sender][transaction_key] && key_expiry[sender][transaction_key] != 0 && block_timestamp < key_expiry[sender][transaction_key] && pre_t14 && key_admin[sender][transaction_key] else UnauthorizedCaller;
        } else if retired_root[sender] {
            require !key_revoked[sender][transaction_key] && key_expiry[sender][transaction_key] != 0 && block_timestamp < key_expiry[sender][transaction_key] && pre_t14 && key_admin[sender][transaction_key] else UnauthorizedCaller;
        }
    }
    if pre_t2 {
    } else {
        require tx_origin != 0 && tx_origin == sender else UnauthorizedCaller;
    }
    require !witnesses[sender][witness] else KeyAuthorizationWitnessAlreadyBurned;
    witnesses[sender][witness] = true;
}

op revoke_key(sender: address, key_id: address)
    // revoke_key writes a fresh record { is_revoked: true } over an existing
    // key (KeyNotFound when expiry == 0).
    modifies key_sig_type[sender][key_id], key_expiry[sender][key_id], key_enforce[sender][key_id], key_revoked[sender][key_id], key_admin[sender][key_id]
    ensures key_revoked[sender][key_id] && key_expiry[sender][key_id] == 0 && key_sig_type[sender][key_id] == 0
    ensures !key_enforce[sender][key_id] && !key_admin[sender][key_id]
    ensures 0 == 1 when key_expiry[sender][key_id] == 0
    ensures tx_origin == sender when !pre_t2
{
    if transaction_key != 0 {
        require !pre_t6 else UnauthorizedCaller;
        // is_admin_key: the caller's own unretired root, else an active
        // admin access key before T14 (read whole, then is_admin cleared
        // from T14: the key is read at every fork).
        if transaction_key != sender {
            require !key_revoked[sender][transaction_key] && key_expiry[sender][transaction_key] != 0 && block_timestamp < key_expiry[sender][transaction_key] && pre_t14 && key_admin[sender][transaction_key] else UnauthorizedCaller;
        } else if retired_root[sender] {
            require !key_revoked[sender][transaction_key] && key_expiry[sender][transaction_key] != 0 && block_timestamp < key_expiry[sender][transaction_key] && pre_t14 && key_admin[sender][transaction_key] else UnauthorizedCaller;
        }
    }
    if pre_t2 {
    } else {
        require tx_origin != 0 && tx_origin == sender else UnauthorizedCaller;
    }
    let expiry = key_expiry[sender][key_id];
    require expiry != 0 else KeyNotFound;
    key_sig_type[sender][key_id] = 0;
    key_expiry[sender][key_id] = 0;
    key_enforce[sender][key_id] = false;
    key_revoked[sender][key_id] = true;
    key_admin[sender][key_id] = false;
}

op update_spending_limit(sender: address, key_id: address, limit_key: bytes32, token: address, new_limit: u256) rollback
    // update_spending_limit: an active key, now enforcing limits; the row's
    // remaining (and from T3 its max, a u128) set to the new limit.
    modifies key_enforce[sender][key_id], key_admin[sender][key_id], limit_remaining[limit_key][token], limit_max[limit_key][token]
    ensures key_enforce[sender][key_id] when !key_enforce[sender][key_id]
    ensures limit_remaining[limit_key][token] == new_limit
    ensures limit_max[limit_key][token] == new_limit && new_limit <= max_u128 when !pre_t3
    ensures limit_max[limit_key][token] == old(limit_max[limit_key][token]) when pre_t3
    ensures !old(key_revoked[sender][key_id]) && block_timestamp < key_expiry[sender][key_id]
    ensures tx_origin == sender when !pre_t2
{
    if transaction_key != 0 {
        require !pre_t6 else UnauthorizedCaller;
        // is_admin_key: the caller's own unretired root, else an active
        // admin access key before T14 (read whole, then is_admin cleared
        // from T14: the key is read at every fork).
        if transaction_key != sender {
            require !key_revoked[sender][transaction_key] && key_expiry[sender][transaction_key] != 0 && block_timestamp < key_expiry[sender][transaction_key] && pre_t14 && key_admin[sender][transaction_key] else UnauthorizedCaller;
        } else if retired_root[sender] {
            require !key_revoked[sender][transaction_key] && key_expiry[sender][transaction_key] != 0 && block_timestamp < key_expiry[sender][transaction_key] && pre_t14 && key_admin[sender][transaction_key] else UnauthorizedCaller;
        }
    }
    if pre_t2 {
    } else {
        require tx_origin != 0 && tx_origin == sender else UnauthorizedCaller;
    }
    // load_active_key: the key read again (after the admin check), then
    // revoked, not found, expired; is_admin is an InvalidKeyId before T14
    // and cleared from T14, so the record written back drops it then.
    let expiry = key_expiry[sender][key_id];
    require !key_revoked[sender][key_id] else KeyAlreadyRevoked;
    require expiry != 0 else KeyNotFound;
    require block_timestamp < expiry else KeyExpired;
    if pre_t14 {
        require !key_admin[sender][key_id] else InvalidKeyId;
    }
    if !key_enforce[sender][key_id] {
        key_enforce[sender][key_id] = true;
        if pre_t14 {
        } else {
            key_admin[sender][key_id] = false;
        }
    }
    if pre_t3 {
        // the remaining amount alone, as stored, any width
        limit_remaining[limit_key][token] = new_limit;
    } else {
        // the whole SpendingLimitState read, then t3_spending_limit_cap,
        // after the key's write (rollback: a revert undoes it, its gas
        // spent, as the reference's journal does)
        let old_remaining = limit_remaining[limit_key][token];
        let old_max = limit_max[limit_key][token];
        require new_limit <= max_u128 else InvalidSpendingLimit;
        limit_remaining[limit_key][token] = new_limit;
        limit_max[limit_key][token] = new_limit;
    }
}

op set_allowed_calls(sender: address, key_id: address, limit_key: bytes32, target: address)
    // set_allowed_calls: an active key; the scope is valid; the target is
    // allowed and the key is scoped.
    modifies scope_target[limit_key][target], is_scoped[limit_key]
    ensures scope_target[limit_key][target] && is_scoped[limit_key]
    ensures !scope_invalid[target]
    ensures !old(key_revoked[sender][key_id]) && block_timestamp < key_expiry[sender][key_id]
    ensures tx_origin == sender when !pre_t2
{
    if transaction_key != 0 {
        require !pre_t6 else UnauthorizedCaller;
        // is_admin_key: the caller's own unretired root, else an active
        // admin access key before T14 (read whole, then is_admin cleared
        // from T14: the key is read at every fork).
        if transaction_key != sender {
            require !key_revoked[sender][transaction_key] && key_expiry[sender][transaction_key] != 0 && block_timestamp < key_expiry[sender][transaction_key] && pre_t14 && key_admin[sender][transaction_key] else UnauthorizedCaller;
        } else if retired_root[sender] {
            require !key_revoked[sender][transaction_key] && key_expiry[sender][transaction_key] != 0 && block_timestamp < key_expiry[sender][transaction_key] && pre_t14 && key_admin[sender][transaction_key] else UnauthorizedCaller;
        }
    }
    if pre_t2 {
    } else {
        require tx_origin != 0 && tx_origin == sender else UnauthorizedCaller;
    }
    require !key_revoked[sender][key_id] else KeyAlreadyRevoked;
    require key_expiry[sender][key_id] != 0 else KeyNotFound;
    require block_timestamp < key_expiry[sender][key_id] else KeyExpired;
    require !scope_invalid[target] else InvalidCallScope;
    scope_target[limit_key][target] = true;
    is_scoped[limit_key] = true;
}

op remove_allowed_calls(sender: address, key_id: address, limit_key: bytes32, target: address)
    // remove_allowed_calls: an active key; a scoped key loses the target.
    modifies scope_target[limit_key][target]
    ensures !scope_target[limit_key][target] when is_scoped[limit_key]
    ensures !old(key_revoked[sender][key_id]) && block_timestamp < key_expiry[sender][key_id]
    ensures tx_origin == sender when !pre_t2
{
    if transaction_key != 0 {
        require !pre_t6 else UnauthorizedCaller;
        // is_admin_key: the caller's own unretired root, else an active
        // admin access key before T14 (read whole, then is_admin cleared
        // from T14: the key is read at every fork).
        if transaction_key != sender {
            require !key_revoked[sender][transaction_key] && key_expiry[sender][transaction_key] != 0 && block_timestamp < key_expiry[sender][transaction_key] && pre_t14 && key_admin[sender][transaction_key] else UnauthorizedCaller;
        } else if retired_root[sender] {
            require !key_revoked[sender][transaction_key] && key_expiry[sender][transaction_key] != 0 && block_timestamp < key_expiry[sender][transaction_key] && pre_t14 && key_admin[sender][transaction_key] else UnauthorizedCaller;
        }
    }
    if pre_t2 {
    } else {
        require tx_origin != 0 && tx_origin == sender else UnauthorizedCaller;
    }
    require !key_revoked[sender][key_id] else KeyAlreadyRevoked;
    require key_expiry[sender][key_id] != 0 else KeyNotFound;
    require block_timestamp < key_expiry[sender][key_id] else KeyExpired;
    if is_scoped[limit_key] {
        scope_target[limit_key][target] = false;
    }
}

// TIP-20 transfer path: a no-op for the root key or a non-origin account.
op authorize_transfer(account: address, limit_key: bytes32, token: address, amount: u256, next_end: u256)
    // verify_and_update_spending: only this limit row changes; the key was
    // active; a periodic row whose period ended rolls over first, so after a
    // completed spend the period is current (period_end > now); a periodic
    // row at the T7 zero sentinel has nothing left this period; a
    // non-periodic row goes down by exactly the amount.
    modifies limit_remaining[limit_key][token], limit_period_end[limit_key][token]
    ensures !key_revoked[account][transaction_key] && block_timestamp < key_expiry[account][transaction_key] when transaction_key != 0 && account == tx_origin
    ensures limit_period_end[limit_key][token] > block_timestamp when transaction_key != 0 && account == tx_origin && key_enforce[account][transaction_key] && limit_period[limit_key][token] != 0
    ensures amount == 0 when transaction_key != 0 && account == tx_origin && key_enforce[account][transaction_key] && limit_period[limit_key][token] != 0 && block_timestamp < limit_period_end[limit_key][token] && limit_remaining[limit_key][token] == max_u256
    ensures limit_remaining[limit_key][token] == old(limit_remaining[limit_key][token]) - (amount) when transaction_key != 0 && account == tx_origin && key_enforce[account][transaction_key] && limit_period[limit_key][token] == 0
    ensures limit_remaining[limit_key][token] == old(limit_remaining[limit_key][token]) && limit_period_end[limit_key][token] == old(limit_period_end[limit_key][token]) when transaction_key == 0
{
    if transaction_key != 0 && account == tx_origin {
        require !key_revoked[account][transaction_key] else KeyAlreadyRevoked;
        require key_expiry[account][transaction_key] != 0 else KeyNotFound;
        require block_timestamp < key_expiry[account][transaction_key] else KeyExpired;
        if key_enforce[account][transaction_key] {
            if limit_period[limit_key][token] != 0 {
                if block_timestamp >= limit_period_end[limit_key][token] {
                    // WITNESS: next_end is compute_next_period_end(now).
                    require next_end > block_timestamp else WitnessMismatch;
                    require next_end - block_timestamp <= limit_period[limit_key][token] else WitnessMismatch;
                    require amount <= limit_max[limit_key][token] else SpendingLimitExceeded;
                    let rest = limit_max[limit_key][token] - amount;
                    if rest == 0 {
                        limit_remaining[limit_key][token] = max_u256;
                    } else {
                        limit_remaining[limit_key][token] = rest;
                    }
                    limit_period_end[limit_key][token] = next_end;
                } else {
                    if limit_remaining[limit_key][token] == max_u256 {
                        // The T7 sentinel: nothing left this period.
                        require amount == 0 else SpendingLimitExceeded;
                    } else {
                        require amount <= limit_remaining[limit_key][token] else SpendingLimitExceeded;
                        let left = limit_remaining[limit_key][token] - amount;
                        if left == 0 {
                            limit_remaining[limit_key][token] = max_u256;
                        } else {
                            limit_remaining[limit_key][token] = left;
                        }
                    }
                }
            } else {
                require amount <= limit_remaining[limit_key][token] else SpendingLimitExceeded;
                limit_remaining[limit_key][token] -= amount;
            }
        }
    }
}

// TIP-20 approve path: only an approval's increase spends the limit.
op authorize_approve(account: address, limit_key: bytes32, token: address, old_approval: u256, new_approval: u256, next_end: u256)
    // verify_and_update_spending: only this limit row changes; the key was
    // active; a periodic row whose period ended rolls over first, so after a
    // completed spend the period is current (period_end > now); a periodic
    // row at the T7 zero sentinel has nothing left this period; a
    // non-periodic row goes down by exactly the amount.
    modifies limit_remaining[limit_key][token], limit_period_end[limit_key][token]
    ensures !key_revoked[account][transaction_key] && block_timestamp < key_expiry[account][transaction_key] when transaction_key != 0 && account == tx_origin && new_approval > old_approval
    ensures limit_period_end[limit_key][token] > block_timestamp when transaction_key != 0 && account == tx_origin && new_approval > old_approval && key_enforce[account][transaction_key] && limit_period[limit_key][token] != 0
    ensures new_approval <= old_approval when transaction_key != 0 && account == tx_origin && new_approval > old_approval && key_enforce[account][transaction_key] && limit_period[limit_key][token] != 0 && block_timestamp < limit_period_end[limit_key][token] && limit_remaining[limit_key][token] == max_u256
    ensures limit_remaining[limit_key][token] == old(limit_remaining[limit_key][token]) - (new_approval - old_approval) when transaction_key != 0 && account == tx_origin && new_approval > old_approval && key_enforce[account][transaction_key] && limit_period[limit_key][token] == 0
    ensures limit_remaining[limit_key][token] == old(limit_remaining[limit_key][token]) && limit_period_end[limit_key][token] == old(limit_period_end[limit_key][token]) when transaction_key == 0
    ensures limit_remaining[limit_key][token] == old(limit_remaining[limit_key][token]) && limit_period_end[limit_key][token] == old(limit_period_end[limit_key][token]) when new_approval <= old_approval
    // Liveness (mod.rs:verify_and_update_spending): a periodic row whose
    // period ended resets remaining to max, then fails only if amount > max
    // (an increase equal to the cap completes). Key active; next_end is the
    // witness. Paths that spend nothing complete trivially.
    completes when new_approval > old_approval && !key_revoked[account][transaction_key] && block_timestamp < key_expiry[account][transaction_key] && limit_period[limit_key][token] != 0 && block_timestamp >= limit_period_end[limit_key][token] && next_end > block_timestamp && next_end - block_timestamp <= limit_period[limit_key][token] && new_approval - old_approval <= limit_max[limit_key][token]
{
    if transaction_key != 0 && account == tx_origin && new_approval > old_approval {
        let increase = new_approval - old_approval;
        require !key_revoked[account][transaction_key] else KeyAlreadyRevoked;
        require key_expiry[account][transaction_key] != 0 else KeyNotFound;
        require block_timestamp < key_expiry[account][transaction_key] else KeyExpired;
        if key_enforce[account][transaction_key] {
            if limit_period[limit_key][token] != 0 {
                if block_timestamp >= limit_period_end[limit_key][token] {
                    // WITNESS: next_end is compute_next_period_end(now).
                    require next_end > block_timestamp else WitnessMismatch;
                    require next_end - block_timestamp <= limit_period[limit_key][token] else WitnessMismatch;
                    require increase <= limit_max[limit_key][token] else SpendingLimitExceeded;
                    let rest = limit_max[limit_key][token] - increase;
                    if rest == 0 {
                        limit_remaining[limit_key][token] = max_u256;
                    } else {
                        limit_remaining[limit_key][token] = rest;
                    }
                    limit_period_end[limit_key][token] = next_end;
                } else {
                    if limit_remaining[limit_key][token] == max_u256 {
                        // The T7 sentinel: nothing left this period.
                        require increase == 0 else SpendingLimitExceeded;
                    } else {
                        require increase <= limit_remaining[limit_key][token] else SpendingLimitExceeded;
                        let left = limit_remaining[limit_key][token] - increase;
                        if left == 0 {
                            limit_remaining[limit_key][token] = max_u256;
                        } else {
                            limit_remaining[limit_key][token] = left;
                        }
                    }
                }
            } else {
                require increase <= limit_remaining[limit_key][token] else SpendingLimitExceeded;
                limit_remaining[limit_key][token] -= increase;
            }
        }
    }
}

// Restores a fee refund; silently skips an inactive or unlimited key.
op refund_spending_limit(account: address, limit_key: bytes32, token: address, amount: u256)
    // refund_spending_limit (T3+): only this row's remaining changes; with a
    // real max (max != 0) the refunded amount is clamped to it; at the T7
    // periodic zero sentinel the refund restarts from zero (remaining becomes
    // the amount, clamped).
    modifies limit_remaining[limit_key][token]
    ensures limit_remaining[limit_key][token] <= limit_max[limit_key][token] when transaction_key != 0 && account == tx_origin && !key_revoked[account][transaction_key] && block_timestamp < key_expiry[account][transaction_key] && key_enforce[account][transaction_key] && limit_max[limit_key][token] != 0
    ensures limit_remaining[limit_key][token] == amount when transaction_key != 0 && account == tx_origin && !key_revoked[account][transaction_key] && block_timestamp < key_expiry[account][transaction_key] && key_enforce[account][transaction_key] && limit_period[limit_key][token] != 0 && limit_remaining[limit_key][token] == max_u256 && limit_max[limit_key][token] == 0
    ensures limit_remaining[limit_key][token] == old(limit_remaining[limit_key][token]) when transaction_key == 0
{
    if transaction_key != 0 && account == tx_origin {
        if !key_revoked[account][transaction_key] && key_expiry[account][transaction_key] != 0 && block_timestamp < key_expiry[account][transaction_key] && key_enforce[account][transaction_key] {
            if limit_period[limit_key][token] != 0 && limit_remaining[limit_key][token] == max_u256 {
                if limit_max[limit_key][token] == 0 {
                    limit_remaining[limit_key][token] = amount;
                } else {
                    if amount <= limit_max[limit_key][token] {
                        limit_remaining[limit_key][token] = amount;
                    } else {
                        limit_remaining[limit_key][token] = limit_max[limit_key][token];
                    }
                }
            } else {
                if amount <= max_u256 - limit_remaining[limit_key][token] {
                    let refunded = limit_remaining[limit_key][token] + amount;
                    if limit_max[limit_key][token] == 0 {
                        limit_remaining[limit_key][token] = refunded;
                    } else {
                        if refunded <= limit_max[limit_key][token] {
                            limit_remaining[limit_key][token] = refunded;
                        } else {
                            limit_remaining[limit_key][token] = limit_max[limit_key][token];
                        }
                    }
                } else {
                    if limit_max[limit_key][token] == 0 {
                        limit_remaining[limit_key][token] = max_u256;
                    } else {
                        if max_u256 <= limit_max[limit_key][token] {
                            limit_remaining[limit_key][token] = max_u256;
                        } else {
                            limit_remaining[limit_key][token] = limit_max[limit_key][token];
                        }
                    }
                }
            }
        }
    }
}

// ---- node bindings (gen0): the precompile at 0xaaaa..0000 ----
// AccountKeychain's layout (account_keychain/mod.rs): keys slot 0
// (AuthorizedKey: signature_type u8, expiry u64, enforce_limits, is_revoked,
// is_admin, packed from the low byte), spending_limits slot 1
// (SpendingLimitState: remaining, then max u128, period u64, period_end
// u64), key_scopes slot 2, key_authorization_witnesses slot 3, and the
// transient transaction_key 4 and tx_origin 5. revokeKey and
// burnKeyAuthorizationWitness are generated; every other selector goes to
// the node's np_kc_rest.

// get_key(account, key_id): KeyInfo (signatureType, keyId, expiry,
// enforceLimits, isRevoked) of keys[account][key_id], one SLOAD.
op get_key(account: address, key_id: address) {
    let expiry = key_expiry[account][key_id];
    if key_revoked[account][key_id] {
        out_rev = true;
    } else {
        out_rev = false;
    }
    if expiry != 0 && !key_revoked[account][key_id] {
        out_sig = key_sig_type[account][key_id];
        out_addr = key_id;
        out_exp = expiry;
        if key_enforce[account][key_id] {
            out_bool = true;
        } else {
            out_bool = false;
        }
    } else {
        out_sig = 0;
        out_addr = NO_KEY;
        out_exp = 0;
        out_bool = false;
    }
}

// get_remaining_limit(account, key_id, token, limit_key) (mod.rs
// get_remaining_limit[_with_period], effective_limit_state): (remaining,
// periodEnd), limit_key the abi's witness keccak256(account || key_id).
// Before T2 the stored remaining alone. From T2 the key's word (blank for
// a revoked or missing key; from T3 for an expired one, and for key 0
// without a read), then the row's remaining; before T3 that is all. From
// T3 a periodic row (word 1 read: its period, nonzero) with the T7 zero
// sentinel: within its period (word 1 read again: period_end) the
// remaining and period_end; past it (word 1 read a third time: max) max
// and the next boundary, period_end + period * (elapsed / period + 1),
// each step saturating at u64::MAX (compute_next_period_end): next_end_of,
// which np_kc_host_rl computes from the row's word 1 (peeked, unmetered).
op get_remaining_limit(account: address, key_id: address, token: address, limit_key: bytes32) rollback {
    out_sig = 0;
    out_exp = 0;
    if pre_t2 {
        out_sig = limit_remaining[limit_key][token];
    } else if pre_t3 {
        let expiry0 = key_expiry[account][key_id];
        if !key_revoked[account][key_id] && expiry0 != 0 {
            out_sig = limit_remaining[limit_key][token];
        }
    } else if key_id != 0 {
        let expiry = key_expiry[account][key_id];
        if !key_revoked[account][key_id] && expiry != 0 && block_timestamp < expiry {
            let rem = limit_remaining[limit_key][token];
            out_sig = rem;
            if !pre_t3 {
                let period = limit_period[limit_key][token];
                if period != 0 {
                    if !pre_t7 && rem == max_u256 {
                        out_sig = 0;
                    }
                    let pend = limit_period_end[limit_key][token];
                    if block_timestamp < pend {
                        out_exp = pend;
                    } else {
                        // compute_next_period_end's saturating u64 arithmetic,
                        // which tl cannot do: the host's next_end_of
                        out_exp = next_end_of;
                        // max: the reference's third load of word 1 (a fresh let
                        // of the word reloads it; the slot is unchanged)
                        let pend2 = limit_period_end[limit_key][token];
                        require pend2 == pend else Unreachable;
                        let mx = limit_max[limit_key][token];
                        out_sig = mx;
                    }
                }
            }
        }
    }
}

node checked;
node account np_a_kc;
node slot key_sig_type = 0 field 31 1;
node slot key_expiry = 0 field 23 8;
node slot key_enforce = 0 field 22 1;
node slot key_revoked = 0 field 21 1;
node slot key_admin = 0 field 20 1;
node slot limit_remaining = 1;
node slot limit_max = 1 word 1 field 16 16;
node slot limit_period = 1 word 1 field 8 8;
node slot limit_period_end = 1 word 1 field 0 8;
node slot is_scoped = 2;
node slot scope_target = 2 word 2;
node slot witnesses = 3;
node slot transaction_key = 4 transient;
node slot tx_origin = 5 transient;
// AuthorizedKey is written whole (revokeKey writes a fresh record), so the
// bytes above is_admin are zero after every write.
node pad 0 field 0 20 whole;
node input invalid_parent;
node input valid_delegate;
node input retired_root host np_kc_retired_root metered;
node input invalid_duplicate_tokens;
node input invalid_allow_any_with_scopes;
node input scope_invalid;
// block_timestamp is a u256 the host sets from the block header's u64
// timestamp (kc_now, pc_kc.tl), so a u64 var holds all of it.
node input block_timestamp u64;
node input limit_key_of;
node input next_end_of u64;
node fork_before pre_t2 = T2;
node fork_before pre_t3 = T3;
node fork_before pre_t6 = T6;
node fork_before pre_t7 = T7;
node fork_before pre_t14 = T14;
// revokeKey reads the key again after the admin check (load_active_key,
// then its own keys[..].read()).
node fresh revoke_key key_expiry;
// authorizeKey reads the signing key in the admin check (is_admin_key's
// load_active_key), then keys[sender][key_id] through its own read: when
// key_id is that key the word loads again (gen0 error[stale_read], #677).
node fresh authorize_key key_expiry;
node fresh authorize_key_with_witness key_expiry;
node fresh remove_allowed_calls key_revoked;
node fresh set_allowed_calls key_revoked;
node fresh update_spending_limit key_expiry;
node event revoke_key = 0x14ce4f0c8c12936436b733974fb13d10fc13e8c41c06dc8e19d82001c93d7989 (sender, key_id);
node event update_spending_limit = 0x2ed96330c6ac81a9996d367bd5d4a227c02b9b3ca4c2b077cb943abc6342d00d (sender, key_id, token) new_limit;
node event burn_key_authorization_witness = 0x90c05384a0773712c636a71fde10916abfd2af82c26066b33f082119b47786c2 (sender, witness);
node abi_group PA_KC else np_kc_rest;
node ghost out_addr;
node ghost out_bool;
node ghost out_sig;
node ghost out_exp;
node ghost out_rev;
node fresh get_remaining_limit limit_period_end;
node abi get_key = 0xbc298553 returns out_sig out_addr out_exp out_bool out_rev;
node abi get_remaining_limit = 0x63b4290d witness limit_key = limit_key_of host np_kc_host_rl until T3 returns out_sig word;
node abi get_remaining_limit = 0xa7f72cab witness limit_key = limit_key_of host np_kc_host_rl since T3 returns out_sig out_exp;
node abi is_admin_key = 0x9009a18d host np_kc_host since T6 returns out_bool;
node abi get_transaction_key = 0xb07fbc1a returns out_addr;
node abi is_key_authorization_witness_burned = 0x8e6c7e11 since T5 returns out_bool;
node abi revoke_key = 0x5ae7ab32 caller sender mut host np_kc_host;
node abi burn_key_authorization_witness = 0xcff31c46 caller sender mut host np_kc_host since T5;
node abi update_spending_limit = 0xcbbb4480 caller sender witness limit_key = limit_key_of mut host np_kc_host_limit;
node revert UnauthorizedCaller = 0x5c427cd9;
node revert KeyNotFound = 0x5f3f479c;
node revert KeyAlreadyExists = 0xaa1ba2f8;
node revert KeyAlreadyRevoked = 0xcdf0b34f;
node revert KeyExpired = 0x2572e3a9;
node revert InvalidSpendingLimit = 0x1761dd33;
node revert InvalidSignatureType = 0x60cd402d;
node revert ZeroPublicKey = 0xb1eddc82;
node revert ExpiryInPast = 0x79955a10;
node revert InvalidCallScope = 0x457cabe6;
node revert InvalidKeyId = 0xb0aeb53e;
node revert KeyAuthorizationWitnessAlreadyBurned = 0xc96f8deb;
node revert Unreachable = 0xdead0001;
