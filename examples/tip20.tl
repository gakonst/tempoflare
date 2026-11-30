// TIP-20 as a tl-ledger program: the state-changing surface of Tempo's
// reference node, crates/precompiles/src/tip20/{mod,roles}.rs in
// tempoxyz/tempo at 123d4f71 (latest fork: T12+, so pause checks of T3+ and
// the post-T8 balance path apply).
//
// Conventions:
//   - a parameter named sender is msg.sender (the caller);
//   - each op lists its checks in the reference's order, so the first failing
//     check names the same error the reference returns;
//   - events are not state and are left out; memo ops take the memo as a u256
//     argument that only an event would carry;
//   - extern state is read-only input the ledger does not own, as it stands
//     when the op runs: the token's TIP-403 policy verdicts (the registry is
//     another precompile), the protected custody set of check_burn_address,
//     and Recipient::validate's predicate (zero or TIP-20-prefixed address);
//   - RolesAuth is the reference's own layout: roles[account][role] and
//     role_admins[role], with bytes32 role ids (keccak256 of the role's name);
//     an unset role_admins entry reads as 0, DEFAULT_ADMIN_ROLE;
//   - the transfer policy id is the token's effective one: before T9 the
//     token stores it, from T9 the TIP-403 registry does (one write either
//     way, under the same checks).
//
// Left out (see the lane report's table): AccountKeychain spending limits,
// TIP-1028 receive-policy escrow and virtual addresses.
//
// Rewards (rewards.rs) are in, as they run at this fork: distributeReward and
// setRewardRecipient return at once from T7 (no checks, no writes), and from
// T8 update_rewards is a no-op, so no accumulator moves and opted_in_supply
// never changes. claimRewards then pays each holder its frozen pre-T8
// reward_balance, capped at the token's own balance: a transfer from the
// token's address, so sum(balance) == total_supply is proved for it like any
// transfer, and the cap is the underflow proof of the token's debit. The
// pre-T8 accrual (balance * (global - holder's) / ACC_PRECISION, floored, per
// holder) is not modelled: pool solvency there is a statement about a sum of
// floored products over all holders, which no linear invariant over a
// bounded set of touched entries can state.
//
// Non-numeric state is opaque: the logo URI is its keccak256 (bytes32; the
// string itself is only event data and view output here), the quote tokens
// are address cells. Verdicts the ledger cannot compute (ECDSA recovery, the
// URI's length and scheme, the factory's is_tip20, the quote chain's walk
// over other tokens) are extern, as they stand when the op runs.

ledger tip20;

const DEFAULT_ADMIN_ROLE: bytes32 = 0;
const PAUSE_ROLE: bytes32 = 0x139c2898040ef16910dc9f44dc697df79363da767d8bc92f2e310312b816e46d;
const UNPAUSE_ROLE: bytes32 = 0x265b220c5a8891efdd9e1b1b7fa72f257bd5169f8d87e319cf3dad6ff52b94ae;
const ISSUER_ROLE: bytes32 = 0x114e74f6ea3bd819998f78687bfcb11b140da08e9b7d222fa9c1f1ba1f2aa122;
const BURN_BLOCKED_ROLE: bytes32 = 0x7408fdc0d31c7bcb349eab611f5d1168acd4303574993f8cdc98b1cd18c41cae;
const BURN_AT_ROLE: bytes32 = 0x39f6ee57cf2acaf8eab1056c2dcc3068f1f3d6a61e4777cf2bfdad7b1df90a27;
// This token's own address (self.address): the reward pool's balance.
const TOKEN: address = 0x20c0000000000000000000000000000000000001;

state balance: map[address] u256;
state allowance: map[address][address] u256;
state total_supply: u256;
state supply_cap: u256;
state paused: bool;
state transfer_policy_id: u256;

// RolesAuth.
state roles: map[address][bytes32] bool;
state role_admins: map[bytes32] bytes32;

// EIP-2612 permit nonces, TIP-1026 logo URI, quote tokens, frozen rewards.
state permit_nonces: map[address] u256;
state logo_uri: bytes32;
state next_quote_token: address;
state quote_token: address;
state reward_balance: map[address] u256;

// TIP-403 verdicts under the token's current policy (is_authorized_as).
extern may_send: map[address] bool;      // AuthRole::sender
extern may_receive: map[address] bool;   // AuthRole::recipient
extern may_mint_to: map[address] bool;   // AuthRole::mint_recipient
// Recipient::validate: target is zero or carries the TIP-20 prefix.
extern invalid_recipient: map[address] bool;
// validate_inbound_or_block (T6+): the target is RECEIVE_POLICY_GUARD_ADDRESS.
extern reserved_recipient: map[address] bool;
// check_burn_address: PROTECTED custody, the token itself, zone portals.
extern protected: map[address] bool;
// TIP403Registry.policy_exists: built-in policies 0 and 1, or below the counter.
extern policy_exists: map[u64] bool;
// The block's timestamp (permit deadlines).
extern block_timestamp: u256;
// permit: ECDSA recovery of this call's (v, r, s) over the EIP-712 digest of
// (owner, spender, value, permit_nonces[owner], deadline) succeeds and
// yields owner (only v = 27/28 accepted).
extern permit_signature_ok: bool;
// AccountKeychain.is_retired_root (T14+): the owner's root key is retired.
extern root_key_retired: map[address] bool;
// validate_logo_uri, by the URI's hash: longer than 256 bytes; non-empty with
// no parseable or no allowed scheme.
extern logo_uri_too_long: map[bytes32] bool;
extern logo_uri_invalid: map[bytes32] bool;
// set_next_quote_token: this token is not pathUSD, the candidate is a
// deployed TIP-20 (factory is_tip20) and, for a USD token, USD too.
extern valid_quote_token: map[address] bool;
// complete_quote_token_update: walking quote tokens from next_quote_token
// meets this token before pathUSD.
extern quote_update_cycles: bool;

invariant cap_bound: supply_cap <= max_u128;
invariant supply_bound: total_supply <= supply_cap;
invariant conserve: sum(balance) == total_supply;
// TIP-403 policy ids are u64 (the u64 parameter type proves it).
invariant policy_bound: transfer_policy_id <= 18446744073709551615;

// Authorization paths, proved for every write in every op.
guard unpaused: !paused before balance, total_supply;
guard admin_only: roles[sender][DEFAULT_ADMIN_ROLE] before supply_cap, transfer_policy_id, logo_uri, next_quote_token, quote_token;
// A permit's nonce moves only under the owner's valid signature.
guard signed: permit_signature_ok before permit_nonces;
guard known_policy: policy_exists[policy_id] before transfer_policy_id;
// Only a holder of a role's current admin role may change its admin role.
guard role_admin: roles[sender][role_admins[role]] before role_admins;
// Step invariant: a permit nonce only ever counts up (permit's += 1 is
// the only write; the reference rejects the u256 overflow).
invariant nonce_mono[a: address]: old(permit_nonces[a]) <= permit_nonces[a];

// --- transfers (validate_transfer + _transfer) --------------------------------

op transfer(sender: address, to: address, amount: u256)
    // hillclimb facts (docs/HILLCLIMB.md, "Implemented: facts"), checked by
    // tlc check: calldata keys only, balances are deltas (the debit's window
    // its guard), every balance fits 128 bits.
    facts {
        footprint depth 0: balance[sender], balance[to], paused, invalid_recipient[to], may_send[sender], may_receive[to], reserved_recipient[to];
        algebra balance[sender] delta window amount;
        algebra balance[to] delta;
        algebra paused read;
        cost sload 4, sstore 2, keccak 2;
        width balance u128;
    }
    // _transfer: amount moves from sender to to (a self-transfer is a no-op).
    modifies balance[sender], balance[to]
    ensures balance[sender] == old(balance[sender]) - amount && balance[to] == old(balance[to]) + amount when sender != to
    ensures balance[sender] == old(balance[sender]) when sender == to
    ensures !paused && !invalid_recipient[to] && may_send[sender] && may_receive[to] && !reserved_recipient[to]
    // Liveness, from the reference (validate_transfer + _transfer, T8+): it
    // succeeds exactly when unpaused, the recipient is valid and not the
    // reserved guard, TIP-403 lets sender send and 'to' receive, and amount
    // <= the sender's balance (AccountKeychain spending limits are outside
    // this ledger). Each failure is already ruled out on completing paths
    // by the ensures above (the 64-clause budget goes to completes).
    completes when !paused && !invalid_recipient[to] && may_send[sender] && may_receive[to] && !reserved_recipient[to] && amount <= balance[sender]
{
    require !paused else ContractPaused;
    require !invalid_recipient[to] else InvalidRecipient;
    require may_send[sender] && may_receive[to] else PolicyForbids;
    require !reserved_recipient[to] else AddressReserved;
    require amount <= balance[sender] else InsufficientBalance;
    balance[sender] -= amount;
    balance[to] += amount;
}

op transfer_with_memo(sender: address, to: address, amount: u256, memo: u256)
    modifies balance[sender], balance[to]
    ensures balance[sender] == old(balance[sender]) - amount && balance[to] == old(balance[to]) + amount when sender != to
    ensures balance[sender] == old(balance[sender]) when sender == to
    ensures !paused && !invalid_recipient[to] && may_send[sender] && may_receive[to] && !reserved_recipient[to]
    completes when !paused && !invalid_recipient[to] && may_send[sender] && may_receive[to] && !reserved_recipient[to] && amount <= balance[sender]
{
    require !paused else ContractPaused;
    require !invalid_recipient[to] else InvalidRecipient;
    require may_send[sender] && may_receive[to] else PolicyForbids;
    require !reserved_recipient[to] else AddressReserved;
    require amount <= balance[sender] else InsufficientBalance;
    balance[sender] -= amount;
    balance[to] += amount;
}

op transfer_from(sender: address, from: address, to: address, amount: u256)
    facts {
        footprint depth 0: allowance[from][sender], balance[from], balance[to], paused, invalid_recipient[to], may_send[from], may_receive[to], reserved_recipient[to];
        algebra allowance[from][sender] exact;
        algebra balance[from] delta window amount;
        algebra balance[to] delta;
        algebra paused read;
        cost sload 7, sstore 3, keccak 4;
        width balance u128;
    }
    // _spend_allowance: an infinite (u256::MAX) allowance is not spent.
    modifies balance[from], balance[to], allowance[from][sender]
    ensures allowance[from][sender] == old(allowance[from][sender]) - amount when allowance[from][sender] < max_u256
    ensures allowance[from][sender] == max_u256 when allowance[from][sender] == max_u256
    ensures balance[from] == old(balance[from]) - amount && balance[to] == old(balance[to]) + amount when from != to
    ensures balance[from] == old(balance[from]) when from == to
    ensures !paused && !invalid_recipient[to] && may_send[from] && may_receive[to] && !reserved_recipient[to]
    // Reference: validate_transfer with consume_allowance (amount > allowed
    // is InsufficientAllowance), then _transfer's balance check.
    completes when !paused && !invalid_recipient[to] && may_send[from] && may_receive[to] && amount <= allowance[from][sender] && !reserved_recipient[to] && amount <= balance[from]
{
    require !paused else ContractPaused;
    require !invalid_recipient[to] else InvalidRecipient;
    require may_send[from] && may_receive[to] else PolicyForbids;
    require amount <= allowance[from][sender] else InsufficientAllowance;
    require !reserved_recipient[to] else AddressReserved;
    require amount <= balance[from] else InsufficientBalance;
    if allowance[from][sender] != max_u256 {
        allowance[from][sender] -= amount;
    }
    balance[from] -= amount;
    balance[to] += amount;
}

op transfer_from_with_memo(sender: address, from: address, to: address, amount: u256, memo: u256)
    modifies balance[from], balance[to], allowance[from][sender]
    ensures allowance[from][sender] == old(allowance[from][sender]) - amount when allowance[from][sender] < max_u256
    ensures allowance[from][sender] == max_u256 when allowance[from][sender] == max_u256
    ensures balance[from] == old(balance[from]) - amount && balance[to] == old(balance[to]) + amount when from != to
    ensures balance[from] == old(balance[from]) when from == to
    ensures !paused && !invalid_recipient[to] && may_send[from] && may_receive[to] && !reserved_recipient[to]
    completes when !paused && !invalid_recipient[to] && may_send[from] && may_receive[to] && amount <= allowance[from][sender] && !reserved_recipient[to] && amount <= balance[from]
{
    require !paused else ContractPaused;
    require !invalid_recipient[to] else InvalidRecipient;
    require may_send[from] && may_receive[to] else PolicyForbids;
    require amount <= allowance[from][sender] else InsufficientAllowance;
    require !reserved_recipient[to] else AddressReserved;
    require amount <= balance[from] else InsufficientBalance;
    if allowance[from][sender] != max_u256 {
        allowance[from][sender] -= amount;
    }
    balance[from] -= amount;
    balance[to] += amount;
}

op approve(sender: address, spender: address, amount: u256)
    modifies allowance[sender][spender]
    ensures allowance[sender][spender] == amount
{
    allowance[sender][spender] = amount;
}

// EIP-2612 (T2+). Not paused-gated, no policy check: an approval only.
op permit(owner: address, spender: address, value: u256, deadline: u256)
    // Under the owner's valid, unexpired signature from a live root key:
    // the nonce counts up by one and the allowance is set.
    modifies permit_nonces[owner], allowance[owner][spender]
    ensures permit_nonces[owner] == old(permit_nonces[owner]) + 1 && allowance[owner][spender] == value
    ensures permit_signature_ok && !root_key_retired[owner] && block_timestamp <= deadline
    // Reference: timestamp > deadline is PermitExpired; the recovered signer
    // must be owner; T14+ a retired root key; the nonce's checked_add.
    completes when block_timestamp <= deadline && permit_signature_ok && !root_key_retired[owner] && permit_nonces[owner] < max_u256
{
    require block_timestamp <= deadline else PermitExpired;
    require permit_signature_ok else InvalidSignature;
    require !root_key_retired[owner] else RootKeyRetired;
    require permit_nonces[owner] < max_u256 else UnderOverflow;
    permit_nonces[owner] += 1;
    allowance[owner][spender] = value;
}

// --- supply (validate_mint + _mint, _burn, burn_blocked, burn_at) -------------

op mint(sender: address, to: address, amount: u256)
    facts {
        footprint depth 0: balance[to], total_supply, supply_cap, paused, roles[sender][ISSUER_ROLE], invalid_recipient[to], may_mint_to[to], reserved_recipient[to];
        algebra total_supply delta cap max_u256 - amount, cap supply_cap - amount;
        algebra balance[to] delta;
        algebra supply_cap read;
        algebra paused read;
        algebra roles[sender][ISSUER_ROLE] read;
        cost sload 7, sstore 2, keccak 3;
        width balance u128;
        width total_supply u128;
    }
    // validate_mint + _mint: total supply and the recipient grow by amount,
    // within the supply cap.
    modifies total_supply, balance[to]
    ensures total_supply == old(total_supply) + amount && balance[to] == old(balance[to]) + amount && total_supply <= supply_cap
    ensures roles[sender][ISSUER_ROLE] && !paused && !invalid_recipient[to] && may_mint_to[to] && !reserved_recipient[to]
    // Reference (validate_mint + _mint): issuer, unpaused (T3+), valid and
    // mint-authorized recipient, not the reserved guard (T6+), then
    // total_supply + amount must not overflow (checked_add) and must be <=
    // supply_cap (new_supply > supply_cap is SupplyCapExceeded: inclusive).
    completes when roles[sender][ISSUER_ROLE] && !paused && !invalid_recipient[to] && may_mint_to[to] && !reserved_recipient[to] && amount <= supply_cap - total_supply
{
    require roles[sender][ISSUER_ROLE] else Unauthorized;
    require !paused else ContractPaused;
    require !invalid_recipient[to] else InvalidRecipient;
    require may_mint_to[to] else PolicyForbids;
    require !reserved_recipient[to] else AddressReserved;
    require amount <= max_u256 - total_supply else UnderOverflow;
    require amount <= supply_cap - total_supply else SupplyCapExceeded;
    total_supply += amount;
    balance[to] += amount;
}

op mint_with_memo(sender: address, to: address, amount: u256, memo: u256)
    modifies total_supply, balance[to]
    ensures total_supply == old(total_supply) + amount && balance[to] == old(balance[to]) + amount && total_supply <= supply_cap
    ensures roles[sender][ISSUER_ROLE] && !paused && !invalid_recipient[to] && may_mint_to[to] && !reserved_recipient[to]
    completes when roles[sender][ISSUER_ROLE] && !paused && !invalid_recipient[to] && may_mint_to[to] && !reserved_recipient[to] && amount <= supply_cap - total_supply
{
    require roles[sender][ISSUER_ROLE] else Unauthorized;
    require !paused else ContractPaused;
    require !invalid_recipient[to] else InvalidRecipient;
    require may_mint_to[to] else PolicyForbids;
    require !reserved_recipient[to] else AddressReserved;
    require amount <= max_u256 - total_supply else UnderOverflow;
    require amount <= supply_cap - total_supply else SupplyCapExceeded;
    total_supply += amount;
    balance[to] += amount;
}

op burn(sender: address, amount: u256)
    // Liveness (reference _burn: unpaused (T3+), issuer, then _transfer's
    // amount <= balance check) is not stated as a completes clause here:
    // tlc_c drops the balance cell's sum facts when a when-condition first
    // reads it, so 'completes when !paused && roles[sender][ISSUER_ROLE] &&
    // amount <= balance[sender]' reports a spurious supply_bound error. The
    // same holds for burn_with_memo, burn_blocked and burn_at.
    facts {
        footprint depth 0: balance[sender], total_supply, paused, roles[sender][ISSUER_ROLE];
        algebra balance[sender] delta window amount;
        algebra total_supply delta;
        algebra paused read;
        algebra roles[sender][ISSUER_ROLE] read;
        cost sload 5, sstore 2, keccak 3;
        width balance u128;
        width total_supply u128;
    }
    modifies balance[sender], total_supply
    ensures balance[sender] == old(balance[sender]) - amount && total_supply == old(total_supply) - amount
    ensures roles[sender][ISSUER_ROLE] && !paused
{
    require !paused else ContractPaused;
    require roles[sender][ISSUER_ROLE] else Unauthorized;
    require amount <= balance[sender] else InsufficientBalance;
    balance[sender] -= amount;
    total_supply -= amount;
}

op burn_with_memo(sender: address, amount: u256, memo: u256)
    modifies balance[sender], total_supply
    ensures balance[sender] == old(balance[sender]) - amount && total_supply == old(total_supply) - amount
    ensures roles[sender][ISSUER_ROLE] && !paused
{
    require !paused else ContractPaused;
    require roles[sender][ISSUER_ROLE] else Unauthorized;
    require amount <= balance[sender] else InsufficientBalance;
    balance[sender] -= amount;
    total_supply -= amount;
}

// Only an owner the policy blocks from sending can be burned.
op burn_blocked(sender: address, from: address, amount: u256)
    // Only an unprotected owner the policy blocks from sending is burned.
    modifies balance[from], total_supply
    ensures balance[from] == old(balance[from]) - amount && total_supply == old(total_supply) - amount
    ensures roles[sender][BURN_BLOCKED_ROLE] && !paused && !protected[from] && !may_send[from]
{
    require !paused else ContractPaused;
    require roles[sender][BURN_BLOCKED_ROLE] else Unauthorized;
    require !protected[from] else ProtectedAddress;
    require !may_send[from] else PolicyForbids;
    require amount <= balance[from] else InsufficientBalance;
    balance[from] -= amount;
    total_supply -= amount;
}

op burn_at(sender: address, from: address, amount: u256)
    modifies balance[from], total_supply
    ensures balance[from] == old(balance[from]) - amount && total_supply == old(total_supply) - amount
    ensures roles[sender][BURN_AT_ROLE] && !paused && !protected[from]
{
    require !paused else ContractPaused;
    require roles[sender][BURN_AT_ROLE] else Unauthorized;
    require !protected[from] else ProtectedAddress;
    require amount <= balance[from] else InsufficientBalance;
    balance[from] -= amount;
    total_supply -= amount;
}

// --- configuration ------------------------------------------------------------

op set_supply_cap(sender: address, cap: u256)
    modifies supply_cap
    ensures supply_cap == cap && roles[sender][DEFAULT_ADMIN_ROLE]
    // Reference: admin; cap < total_supply is InvalidSupplyCap; cap > U128_MAX.
    completes when roles[sender][DEFAULT_ADMIN_ROLE] && cap >= total_supply && cap <= max_u128
{
    require roles[sender][DEFAULT_ADMIN_ROLE] else Unauthorized;
    require cap >= total_supply else InvalidSupplyCap;
    require cap <= max_u128 else SupplyCapExceeded;
    supply_cap = cap;
}

op pause(sender: address)
    modifies paused
    ensures paused && roles[sender][PAUSE_ROLE]
{
    require roles[sender][PAUSE_ROLE] else Unauthorized;
    paused = true;
}

op unpause(sender: address)
    modifies paused
    ensures !paused && roles[sender][UNPAUSE_ROLE]
{
    require roles[sender][UNPAUSE_ROLE] else Unauthorized;
    paused = false;
}

op change_transfer_policy_id(sender: address, policy_id: u64)
    modifies transfer_policy_id
    ensures transfer_policy_id == policy_id && policy_exists[policy_id] && roles[sender][DEFAULT_ADMIN_ROLE]
    completes when roles[sender][DEFAULT_ADMIN_ROLE] && policy_exists[policy_id]
{
    require roles[sender][DEFAULT_ADMIN_ROLE] else Unauthorized;
    require policy_exists[policy_id] else InvalidTransferPolicyId;
    transfer_policy_id = policy_id;
}

op set_logo_uri(sender: address, uri: bytes32)
    modifies logo_uri
    ensures logo_uri == uri && !logo_uri_too_long[uri] && !logo_uri_invalid[uri]
    completes when roles[sender][DEFAULT_ADMIN_ROLE] && !logo_uri_too_long[uri] && !logo_uri_invalid[uri]
{
    require roles[sender][DEFAULT_ADMIN_ROLE] else Unauthorized;
    require !logo_uri_too_long[uri] else LogoURITooLong;
    require !logo_uri_invalid[uri] else InvalidLogoURI;
    logo_uri = uri;
}

op set_next_quote_token(sender: address, token: address)
    modifies next_quote_token
    ensures next_quote_token == token && valid_quote_token[token]
    completes when roles[sender][DEFAULT_ADMIN_ROLE] && valid_quote_token[token]
{
    require roles[sender][DEFAULT_ADMIN_ROLE] else Unauthorized;
    require valid_quote_token[token] else InvalidQuoteToken;
    next_quote_token = token;
}

op complete_quote_token_update(sender: address)
    modifies quote_token
    ensures quote_token == next_quote_token && !quote_update_cycles
    completes when roles[sender][DEFAULT_ADMIN_ROLE] && !quote_update_cycles
{
    require roles[sender][DEFAULT_ADMIN_ROLE] else Unauthorized;
    require !quote_update_cycles else InvalidQuoteToken;
    quote_token = next_quote_token;
}

// --- rewards (rewards.rs, T8+) ------------------------------------------------

// From T7 both return before any check or write.
op distribute_reward(sender: address, amount: u256)
    // T7+: returns before any check or write.
    ensures total_supply == old(total_supply) && balance[sender] == old(balance[sender]) && reward_balance[sender] == old(reward_balance[sender])
{
}

op set_reward_recipient(sender: address, recipient: address)
    ensures total_supply == old(total_supply) && balance[sender] == old(balance[sender]) && reward_balance[sender] == old(reward_balance[sender])
{
}

// Pays min(reward_balance[sender], balance[TOKEN]) from the token's balance.
op claim_rewards(sender: address)
    // rewards.rs claim_rewards: check_not_paused and
    // ensure_transfer_authorized(token, sender) first, then pays
    // min(reward_balance, the token's own balance) from the token to sender.
    modifies reward_balance[sender], balance[TOKEN], balance[sender]
    ensures !paused && may_send[TOKEN] && may_receive[sender]
    ensures reward_balance[sender] == 0 && balance[sender] == old(balance[sender]) + old(reward_balance[sender]) && balance[TOKEN] == old(balance[TOKEN]) - old(reward_balance[sender]) when reward_balance[sender] <= balance[TOKEN] && sender != TOKEN
    ensures balance[TOKEN] == 0 && reward_balance[sender] == old(reward_balance[sender]) - old(balance[TOKEN]) && balance[sender] == old(balance[sender]) + old(balance[TOKEN]) when reward_balance[sender] > balance[TOKEN] && sender != TOKEN
    // Reference: check_not_paused, ensure_transfer_authorized(token, sender);
    // the payout is capped at the token's own balance, so nothing else reverts.
    completes when !paused && may_send[TOKEN] && may_receive[sender]
{
    require !paused else ContractPaused;
    require may_send[TOKEN] && may_receive[sender] else PolicyForbids;
    if reward_balance[sender] <= balance[TOKEN] {
        let paid = reward_balance[sender];
        reward_balance[sender] -= paid;
        balance[TOKEN] -= paid;
        balance[sender] += paid;
    } else {
        let rest = balance[TOKEN];
        reward_balance[sender] -= rest;
        balance[TOKEN] -= rest;
        balance[sender] += rest;
    }
}

// --- RolesAuth (roles.rs) -----------------------------------------------------

op grant_role(sender: address, role: bytes32, account: address)
    modifies roles[account][role]
    ensures roles[account][role] && old(roles[sender][role_admins[role]])
{
    require roles[sender][role_admins[role]] else Unauthorized;
    roles[account][role] = true;
}

op revoke_role(sender: address, role: bytes32, account: address)
    modifies roles[account][role]
    ensures !roles[account][role] && old(roles[sender][role_admins[role]])
{
    require roles[sender][role_admins[role]] else Unauthorized;
    roles[account][role] = false;
}

op renounce_role(sender: address, role: bytes32)
    modifies roles[sender][role]
    ensures !roles[sender][role] && old(roles[sender][role])
{
    require roles[sender][role] else Unauthorized;
    roles[sender][role] = false;
}

op set_role_admin(sender: address, role: bytes32, admin_role: bytes32)
    modifies role_admins[role]
    ensures role_admins[role] == admin_role
{
    require roles[sender][role_admins[role]] else Unauthorized;
    role_admins[role] = admin_role;
}
