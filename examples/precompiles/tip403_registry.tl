// TIP-403 transfer policy registry as a tl-ledger program: the state-changing
// surface of crates/precompiles/src/tip403_registry/{mod,dispatch}.rs in
// tempoxyz/tempo at 18679029 (latest fork: T12+, so the T2+ typed errors,
// the T3+ virtual-address checks, T6+ receive policies and the T9+
// registry-owned token bindings apply).
//
// Ops -> reference (mod.rs):
//   create_policy                 TIP403Registry::create_policy
//   create_policy_with_accounts   create_policy_with_accounts, for a one-account list
//   set_policy_admin              set_policy_admin
//   modify_policy_whitelist       modify_policy_whitelist
//   modify_policy_blacklist       modify_policy_blacklist
//   create_compound_policy        create_compound_policy
//   set_receive_policy            set_receive_policy (TIP-1028)
//   receive_policy                receive_policy (the receivePolicy view: the
//                                 config cells, its recovery authority into
//                                 admin_out)
//   migrate_transfer_policy_ids   the address[] batch, its count into view_out
//   migrate_transfer_policy_id    single-token compatibility for the oracle adapter
//   set_token_transfer_policy     set_token_transfer_policy (pub(crate): TIP-20's
//                                 change_transfer_policy_id and initialize call it)
//   token_policy_id               TIP20Token::transfer_policy_id (tip20/mod.rs): the
//                                 effective policy every transfer, mint, fee and
//                                 DEX check asks, into view_out
//   check_receive_policy          check_receive_policy (validate_receive_policy's
//                                 reason, with the recovery authority)
//   token_transfer_policy_id      token_transfer_policy_id (the tokenTransferPolicyId
//                                 view): isSet into auth_out, the id into view_out
//
// Conventions (as tip20.tl): sender is msg.sender; checks in the reference's
// order; events are not state; extern state is read-only input as it stands
// when the op runs. The legacy token policy field is mutable foreign-account
// state: migration deletes it, preserving every other byte of token slot 7.
//
// Layout (the reference's storage, cell for field): policy_records[id].base
// is the packed PolicyData word, policy_type[id] (byte 0) and the admin
// policy_admin[id] (bytes 1..21); policy_records[id].compound the next word;
// receive_policies[a] is the packed ReceivePolicyConfig word (has, sender
// id and type, token filter id and type, recovery mode) and the recovery
// address after it; token_transfer_policies[t] one packed word. The counter
// is the stored policy_id_counter; the effective one is max(stored, 2), so
// "id exists" is id < 2 || id < policy_id_counter. Builtin policies 0 and 1
// have no record: their admin reads address(0), as the reference's.
//
// A new policy's id is max(policy_id_counter, 2): creates key its record by
// the counter cell itself (FIRST_POLICY_ID while the stored counter is below 2).
//
// Left out:
//   - pre-T2 behaviour of create_policy_with_accounts and receive policies
//     (create_policy models it: a type past BLACKLIST stored as 255):
//     InvalidPolicyType is still checked, for such legacy records;
//     the administration ops take the fork as extern pre_t2
//     (get_policy_data's T2+ existence check, PolicyType's pre-T2
//     Panic(0x11) as UnderOverflow);
//   - ABI bools (allowed, restricted) arrive as u256: 0 is false, else true.

ledger tip403_registry;

const ZERO: address = 0;
const FIRST_POLICY_ID: u64 = 2;
const U64_MAX: u256 = 18446744073709551615;
// ITIP403Registry.PolicyType.
const WHITELIST: u256 = 0;
const BLACKLIST: u256 = 1;
const COMPOUND: u256 = 2;

const REJECT_ALL: u64 = 0;
const ALLOW_ALL: u64 = 1;
const RECEIVE_POLICY_GUARD: address = 0xb10c000000000000000000000000000000000000;
// is_authorized_as's role (AuthRole): sender, recipient, mint recipient,
// transfer; before T2 the registry asks every role as transfer.
const ROLE_SENDER: u256 = 1;
const ROLE_RECIPIENT: u256 = 2;
const ROLE_MINT: u256 = 3;
const ROLE_TRANSFER: u256 = 4;
// receive_policy_guard::RecoveryMode.
const MODE_ORIGINATOR: u256 = 0;
const MODE_RECEIVER: u256 = 1;
const MODE_THIRD_PARTY: u256 = 2;

state policy_id_counter: u256;
state policy_type: map[u64] u256;
state policy_admin: map[u64] address;
state policy_set: map[u64][address] bool;
// policy_records[id].compound (TIP-1015).
state compound_sender: map[u64] u256;
state compound_recipient: map[u64] u256;
state compound_mint_recipient: map[u64] u256;
// receive_policies[a].config (TIP-1028).
state has_receive_policy: map[address] bool;
state recv_sender_policy_id: map[address] u256;
state recv_sender_policy_type: map[address] u256;
state recv_token_filter_id: map[address] u256;
state recv_token_filter_type: map[address] u256;
state recv_recovery_mode: map[address] u256;
state recv_recovery_address: map[address] address;
// token_transfer_policies[token] (T9+).
state binding_policy_id: map[address] u256;
state binding_is_set: map[address] bool;
// The token's own legacy policy id (slot 7 bytes 4..11); migration owns its
// deletion. account mut re-reads the word before writing just these bytes.
state legacy_transfer_policy_id: map[address] u256;

// What the last is_authorized_as answered, or tokenTransferPolicyId's isSet (a ghost cell).
state auth_out: bool;
// What the last view answered: view_out its first word, admin_out policyData's admin
// (ghost cells); check_receive_policy's reason and recovery authority.
state view_out: u256;
state admin_out: address;
// The id the last create op made (a ghost cell).
state created_out: u256;

// TempoAddressExt::is_virtual (TIP-1022), from T3 (before it no address is
// treated as virtual).
extern is_virtual: map[address] bool;
// set_receive_policy: the recovery authority is a precompile or virtual.
extern invalid_recovery_authority: map[address] bool;
// TIP20Factory.is_tip20. The separate migration input is read per element
// through a fallible metered host (prefix, then code). The existing scalar
// ABI host for tokenTransferPolicyId remains unchanged: sharing that input
// would either double-load code there or remove its old generated global.
extern factory_is_tip20: map[address] bool;
extern migration_is_tip20: map[address] bool;
// The fork (the reference's spec): before T2.
extern pre_t2: bool;
// Before T6.
extern pre_t6: bool;
// Before T9 (no registry-owned token bindings).
extern pre_t9: bool;

invariant counter_bound: policy_id_counter <= 18446744073709551615;
// A created id is a u64 policy id (create_policy_with_accounts keys policy_set by it).
invariant created_fit: created_out <= 18446744073709551615;
// A compound policy's sub-policy ids are u64 policy ids (create_compound_policy
// takes them as u64), so each keys the u64 maps.
invariant sender_fit[p: u64]: compound_sender[p] <= 18446744073709551615;
invariant recipient_fit[p: u64]: compound_recipient[p] <= 18446744073709551615;
invariant mint_fit[p: u64]: compound_mint_recipient[p] <= 18446744073709551615;
// A receive policy's ids are u64 policy ids (set_receive_policy takes them as u64).
invariant recv_sender_fit[a: address]: recv_sender_policy_id[a] <= 18446744073709551615;
invariant recv_filter_fit[a: address]: recv_token_filter_id[a] <= 18446744073709551615;
// set_receive_policy writes RecoveryMode's three values alone.
invariant recv_mode_fit[a: address]: recv_recovery_mode[a] <= MODE_THIRD_PARTY;
// Step invariants (docs/PROPERTIES.md): hold across every op.
invariant counter_mono: old(policy_id_counter) <= policy_id_counter;
// A token's binding, once set, stays set (set_token_transfer_policy and the
// migrations only set it; nothing clears it).
invariant binding_once[t: address]: binding_is_set[t] when old(binding_is_set[t]);

// Virtual addresses are never policy members (T3+) and never set a receive policy.
guard members: !is_virtual[account] before policy_set;
guard receivers: !is_virtual[sender] before has_receive_policy, recv_sender_policy_id, recv_sender_policy_type, recv_token_filter_id, recv_token_filter_type, recv_recovery_mode, recv_recovery_address;

// --- policy creation ------------------------------------------------------------

// createPolicy: ensure_is_simple (COMPOUND and __Invalid, any type past
// BLACKLIST: IncompatiblePolicyType from T2; before it stored as type 255),
// policy_id_counter() (FIRST_POLICY_ID while the stored counter is below
// it), the counter's increment, the base record (type, 255 for
// __Invalid, and admin), then
// PolicyCreated (the stored type, view_out) and PolicyAdminUpdated. The new
// id is the ghost created_out.
// Properties (docs/PROPERTIES.md), from create_policy: the new id is
// max(counter, 2), the counter moves one past it, and the record at a fresh
// counter holds the stored type (255 for __Invalid, pre-T2 only) and admin.
// A completing call never leaves the type past BLACKLIST from T2.
op create_policy(sender: address, admin: address, requested_type: u256)
    modifies policy_type, policy_admin, policy_id_counter, created_out, view_out
    ensures created_out == FIRST_POLICY_ID && policy_id_counter == 3 when policy_id_counter < FIRST_POLICY_ID
    ensures created_out == old(policy_id_counter) && policy_id_counter == old(policy_id_counter) + 1 when policy_id_counter >= FIRST_POLICY_ID
    ensures policy_type[FIRST_POLICY_ID] == view_out && policy_admin[FIRST_POLICY_ID] == admin when policy_id_counter < FIRST_POLICY_ID
    ensures view_out == requested_type when requested_type <= BLACKLIST
    ensures view_out == 255 when requested_type > BLACKLIST
    ensures 0 == 1 when !pre_t2 && requested_type > BLACKLIST
    ensures read(policy_id_counter)
    // Liveness (mod.rs:create_policy): ensure_is_simple (type <= BLACKLIST
    // inclusive; pre-T2 any type passes), then the u64 counter's checked_add(1).
    completes when requested_type <= BLACKLIST && policy_id_counter < U64_MAX
    completes when pre_t2 && policy_id_counter < U64_MAX
{
    if !pre_t2 {
        require requested_type <= BLACKLIST else IncompatiblePolicyType;
    }
    if policy_id_counter < FIRST_POLICY_ID {
        created_out = FIRST_POLICY_ID;
        if requested_type <= BLACKLIST {
            view_out = requested_type;
            policy_type[FIRST_POLICY_ID] = requested_type;
        } else {
            view_out = 255;
            policy_type[FIRST_POLICY_ID] = 255;
        }
        policy_admin[FIRST_POLICY_ID] = admin;
        policy_id_counter = 3;
    } else {
        require policy_id_counter < U64_MAX else UnderOverflow;
        created_out = policy_id_counter;
        if requested_type <= BLACKLIST {
            view_out = requested_type;
            policy_type[policy_id_counter] = requested_type;
        } else {
            view_out = 255;
            policy_type[policy_id_counter] = 255;
        }
        policy_admin[policy_id_counter] = admin;
        policy_id_counter = policy_id_counter + 1;
    }
}

// Its cost per account (tlc cost, aara.tl): the second loop's policy_set
// write and its created_out key read; is_virtual is an input, not storage.
op create_policy_with_accounts(sender: address, admin: address, requested_type: u256, accounts: list[address; <= 524288]) rollback
    cost (sload 6 + len(accounts), sstore 5 + len(accounts), keccak 2 + 2 * len(accounts), log 2 + len(accounts)) {
    if !pre_t2 {
        require requested_type <= BLACKLIST else IncompatiblePolicyType;
    }
    for a in accounts {
        require !is_virtual[a] else VirtualAddressNotAllowed;
    }
    if policy_id_counter < FIRST_POLICY_ID {
        created_out = FIRST_POLICY_ID;
        if requested_type <= BLACKLIST {
            view_out = requested_type;
            policy_type[FIRST_POLICY_ID] = requested_type;
        } else {
            view_out = 255;
            policy_type[FIRST_POLICY_ID] = 255;
        }
        policy_admin[FIRST_POLICY_ID] = admin;
        policy_id_counter = 3;
    } else {
        require policy_id_counter < U64_MAX else UnderOverflow;
        created_out = policy_id_counter;
        if requested_type <= BLACKLIST {
            view_out = requested_type;
            policy_type[policy_id_counter] = requested_type;
        } else {
            view_out = 255;
            policy_type[policy_id_counter] = 255;
        }
        policy_admin[policy_id_counter] = admin;
        policy_id_counter = policy_id_counter + 1;
    }
    for account in accounts {
        // never fails (the loop above): the members guard's fact here
        require !is_virtual[account] else VirtualAddressNotAllowed;
        policy_set[created_out][account] = true;
        require requested_type <= BLACKLIST else IncompatiblePolicyType;
    }
}

// validate_simple_policy for each sub-policy (a builtin passes; else the
// counter, the base word, and get_policy_data's second counter read when the
// word is all zero, which cannot fail: so the type check comes first here,
// the same errors in the same order), then policy_id_counter() once more
// (the if's condition, which gen0 reuses in the branches), the COMPOUND
// record (base word, then compound word, each flushed whole) with no admin
// and the counter write. The new id is the ghost created_out. T2+ only.
// Fresh (node fresh below): each validation reads its sub-policy's word
// again, as each runs its own get_policy_data (a sub-policy named twice is
// loaded twice).
// Properties, from create_compound_policy (validate_simple_policy per
// sub-policy): each non-builtin sub-policy exists and is simple; the new id
// is max(counter, 2), the counter moves one past it, and a record created at
// id 2 is COMPOUND with no admin and the three sub-policy ids.
op create_compound_policy(sender: address, sender_policy_id: u64, recipient_policy_id: u64, mint_recipient_policy_id: u64)
    modifies policy_type, policy_admin, compound_sender, compound_recipient, compound_mint_recipient, policy_id_counter, created_out
    ensures created_out == FIRST_POLICY_ID && policy_id_counter == 3 when policy_id_counter < FIRST_POLICY_ID
    ensures created_out == old(policy_id_counter) && policy_id_counter == old(policy_id_counter) + 1 when policy_id_counter >= FIRST_POLICY_ID
    ensures policy_type[FIRST_POLICY_ID] == COMPOUND && policy_admin[FIRST_POLICY_ID] == ZERO when policy_id_counter < FIRST_POLICY_ID
    ensures compound_sender[FIRST_POLICY_ID] == sender_policy_id && compound_recipient[FIRST_POLICY_ID] == recipient_policy_id && compound_mint_recipient[FIRST_POLICY_ID] == mint_recipient_policy_id when policy_id_counter < FIRST_POLICY_ID
    ensures sender_policy_id < old(policy_id_counter) && old(policy_type[sender_policy_id]) <= BLACKLIST when sender_policy_id >= FIRST_POLICY_ID
    ensures recipient_policy_id < old(policy_id_counter) && old(policy_type[recipient_policy_id]) <= BLACKLIST when recipient_policy_id >= FIRST_POLICY_ID
    ensures mint_recipient_policy_id < old(policy_id_counter) && old(policy_type[mint_recipient_policy_id]) <= BLACKLIST when mint_recipient_policy_id >= FIRST_POLICY_ID
{
    if sender_policy_id >= FIRST_POLICY_ID {
        require sender_policy_id < policy_id_counter else PolicyNotFound;
        require policy_type[sender_policy_id] <= BLACKLIST else PolicyNotSimple;
        if policy_type[sender_policy_id] == WHITELIST && policy_admin[sender_policy_id] == ZERO {
            require sender_policy_id < policy_id_counter else PolicyNotFound;
        }
    }
    if recipient_policy_id >= FIRST_POLICY_ID {
        require recipient_policy_id < policy_id_counter else PolicyNotFound;
        require policy_type[recipient_policy_id] <= BLACKLIST else PolicyNotSimple;
        if policy_type[recipient_policy_id] == WHITELIST && policy_admin[recipient_policy_id] == ZERO {
            require recipient_policy_id < policy_id_counter else PolicyNotFound;
        }
    }
    if mint_recipient_policy_id >= FIRST_POLICY_ID {
        require mint_recipient_policy_id < policy_id_counter else PolicyNotFound;
        require policy_type[mint_recipient_policy_id] <= BLACKLIST else PolicyNotSimple;
        if policy_type[mint_recipient_policy_id] == WHITELIST && policy_admin[mint_recipient_policy_id] == ZERO {
            require mint_recipient_policy_id < policy_id_counter else PolicyNotFound;
        }
    }
    if policy_id_counter < FIRST_POLICY_ID {
        policy_id_counter = 3;
        policy_type[FIRST_POLICY_ID] = COMPOUND;
        policy_admin[FIRST_POLICY_ID] = ZERO;
        compound_sender[FIRST_POLICY_ID] = sender_policy_id;
        compound_recipient[FIRST_POLICY_ID] = recipient_policy_id;
        compound_mint_recipient[FIRST_POLICY_ID] = mint_recipient_policy_id;
        created_out = FIRST_POLICY_ID;
    } else {
        require policy_id_counter < U64_MAX else UnderOverflow;
        created_out = policy_id_counter;
        policy_type[policy_id_counter] = COMPOUND;
        policy_admin[policy_id_counter] = ZERO;
        compound_sender[policy_id_counter] = sender_policy_id;
        compound_recipient[policy_id_counter] = recipient_policy_id;
        compound_mint_recipient[policy_id_counter] = mint_recipient_policy_id;
        policy_id_counter = policy_id_counter + 1;
    }
}

// --- policy administration (get_policy_data, then the admin check) ---------------
// get_policy_data reads the base word, and only when it is all zero (T2+)
// the counter, builtins 0 and 1 too (they have no record, so a cold SLOAD
// of the counter is charged for them): a missing id is PolicyNotFound.

op set_policy_admin(sender: address, policy_id: u64, admin: address)
    modifies policy_admin[policy_id]
    ensures policy_admin[policy_id] == admin && old(policy_admin[policy_id]) == sender
    ensures read(policy_id_counter) when !pre_t2 && policy_type[policy_id] == WHITELIST && policy_admin[policy_id] == ZERO
    // T2+: an all-zero record (WHITELIST, no admin) past the counter is not a
    // policy: PolicyNotFound (get_policy_data's existence check).
    ensures policy_id < policy_id_counter when !pre_t2 && policy_id >= FIRST_POLICY_ID && policy_type[policy_id] == WHITELIST && policy_admin[policy_id] == ZERO
{
    if !pre_t2 && policy_type[policy_id] == WHITELIST && policy_admin[policy_id] == ZERO {
        if policy_id >= policy_id_counter {
            require policy_id < FIRST_POLICY_ID else PolicyNotFound;
        }
    }
    require policy_admin[policy_id] == sender else Unauthorized;
    policy_admin[policy_id] = admin;
}

// Properties, from modify_policy_whitelist: the admin of a whitelist sets or
// clears one non-virtual member; nothing else changes.
op modify_policy_whitelist(sender: address, policy_id: u64, account: address, allowed: u256)
    modifies policy_set[policy_id][account]
    ensures policy_set[policy_id][account] when allowed >= 1
    ensures !policy_set[policy_id][account] when allowed == 0
    ensures policy_admin[policy_id] == sender && policy_type[policy_id] == WHITELIST && !is_virtual[account]
    ensures read(policy_id_counter) when !pre_t2 && policy_type[policy_id] == WHITELIST && policy_admin[policy_id] == ZERO
    // T2+: an all-zero record (WHITELIST, no admin) past the counter is not a
    // policy: PolicyNotFound (get_policy_data's existence check).
    ensures policy_id < policy_id_counter when !pre_t2 && policy_id >= FIRST_POLICY_ID && policy_type[policy_id] == WHITELIST && policy_admin[policy_id] == ZERO
    // Liveness (mod.rs:modify_policy_whitelist): account not virtual, the
    // record non-default (admin != 0 skips get_policy_data's existence check),
    // sender its admin, a whitelist.
    completes when !is_virtual[account] && policy_admin[policy_id] == sender && sender != ZERO && policy_type[policy_id] == WHITELIST
{
    require !is_virtual[account] else VirtualAddressNotAllowed;
    if !pre_t2 && policy_type[policy_id] == WHITELIST && policy_admin[policy_id] == ZERO {
        if policy_id >= policy_id_counter {
            require policy_id < FIRST_POLICY_ID else PolicyNotFound;
        }
    }
    require policy_admin[policy_id] == sender else Unauthorized;
    if pre_t2 {
        require policy_type[policy_id] <= BLACKLIST else UnderOverflow;
    } else {
        require policy_type[policy_id] <= COMPOUND else InvalidPolicyType;
    }
    require policy_type[policy_id] == WHITELIST else IncompatiblePolicyType;
    if allowed == 0 {
        policy_set[policy_id][account] = false;
    } else {
        policy_set[policy_id][account] = true;
    }
}

// Properties, from modify_policy_blacklist: as the whitelist, for a blacklist.
op modify_policy_blacklist(sender: address, policy_id: u64, account: address, restricted: u256)
    modifies policy_set[policy_id][account]
    ensures policy_set[policy_id][account] when restricted >= 1
    ensures !policy_set[policy_id][account] when restricted == 0
    ensures policy_admin[policy_id] == sender && policy_type[policy_id] == BLACKLIST && !is_virtual[account]
    ensures read(policy_id_counter) when !pre_t2 && policy_type[policy_id] == WHITELIST && policy_admin[policy_id] == ZERO
    // T2+: an all-zero record (WHITELIST, no admin) past the counter is not a
    // policy: PolicyNotFound (get_policy_data's existence check).
    ensures policy_id < policy_id_counter when !pre_t2 && policy_id >= FIRST_POLICY_ID && policy_type[policy_id] == WHITELIST && policy_admin[policy_id] == ZERO
{
    require !is_virtual[account] else VirtualAddressNotAllowed;
    if !pre_t2 && policy_type[policy_id] == WHITELIST && policy_admin[policy_id] == ZERO {
        if policy_id >= policy_id_counter {
            require policy_id < FIRST_POLICY_ID else PolicyNotFound;
        }
    }
    require policy_admin[policy_id] == sender else Unauthorized;
    if pre_t2 {
        require policy_type[policy_id] <= BLACKLIST else UnderOverflow;
    } else {
        require policy_type[policy_id] <= COMPOUND else InvalidPolicyType;
    }
    require policy_type[policy_id] == BLACKLIST else IncompatiblePolicyType;
    if restricted == 0 {
        policy_set[policy_id][account] = false;
    } else {
        policy_set[policy_id][account] = true;
    }
}

// --- receive policies (TIP-1028, T6+) ---------------------------------------------

// validate_receive_policy_id for both ids: built-in 0/1 store their id as the
// type; others must exist and be simple.
// Properties, from set_receive_policy: the caller's config word is written
// whole: both ids, each one's cached type (a builtin's id is its type, else
// the existing simple policy's stored type), and RecoveryMode::encode of the
// authority; no other account's config changes.
op set_receive_policy(sender: address, sender_policy_id: u64, token_filter_id: u64, recovery_authority: address)
    modifies has_receive_policy[sender], recv_sender_policy_id[sender], recv_sender_policy_type[sender], recv_token_filter_id[sender], recv_token_filter_type[sender], recv_recovery_mode[sender], recv_recovery_address[sender]
    ensures has_receive_policy[sender] && recv_sender_policy_id[sender] == sender_policy_id && recv_token_filter_id[sender] == token_filter_id
    ensures recv_sender_policy_type[sender] == sender_policy_id when sender_policy_id < FIRST_POLICY_ID
    ensures recv_sender_policy_type[sender] == policy_type[sender_policy_id] && sender_policy_id < policy_id_counter && policy_type[sender_policy_id] <= BLACKLIST when sender_policy_id >= FIRST_POLICY_ID
    ensures recv_token_filter_type[sender] == token_filter_id when token_filter_id < FIRST_POLICY_ID
    ensures recv_token_filter_type[sender] == policy_type[token_filter_id] && token_filter_id < policy_id_counter && policy_type[token_filter_id] <= BLACKLIST when token_filter_id >= FIRST_POLICY_ID
    ensures recv_recovery_mode[sender] == MODE_ORIGINATOR && recv_recovery_address[sender] == ZERO when recovery_authority == ZERO
    ensures recv_recovery_mode[sender] == MODE_RECEIVER && recv_recovery_address[sender] == ZERO when recovery_authority == sender && recovery_authority != ZERO
    ensures recv_recovery_mode[sender] == MODE_THIRD_PARTY && recv_recovery_address[sender] == recovery_authority when recovery_authority != ZERO && recovery_authority != sender
    ensures !is_virtual[sender] && !invalid_recovery_authority[recovery_authority]
{
    require !is_virtual[sender] else VirtualAddressNotAllowed;
    require !invalid_recovery_authority[recovery_authority] else InvalidRecoveryAuthority;
    // validate_receive_policy_id per id (the counter, then its policy word,
    // read again for the second id: node fresh), each type into a local the
    // config word is written from.
    if sender_policy_id >= FIRST_POLICY_ID {
        require sender_policy_id < policy_id_counter else PolicyNotFound;
        let sender_policy_type = policy_type[sender_policy_id];
        require sender_policy_type <= BLACKLIST else InvalidReceivePolicyType;
        if token_filter_id >= FIRST_POLICY_ID {
            require token_filter_id < policy_id_counter else PolicyNotFound;
            let token_filter_type = policy_type[token_filter_id];
            require token_filter_type <= BLACKLIST else InvalidReceivePolicyType;
            has_receive_policy[sender] = true;
            recv_sender_policy_id[sender] = sender_policy_id;
            recv_sender_policy_type[sender] = sender_policy_type;
            recv_token_filter_id[sender] = token_filter_id;
            recv_token_filter_type[sender] = token_filter_type;
        } else {
            has_receive_policy[sender] = true;
            recv_sender_policy_id[sender] = sender_policy_id;
            recv_sender_policy_type[sender] = sender_policy_type;
            recv_token_filter_id[sender] = token_filter_id;
            recv_token_filter_type[sender] = token_filter_id;
        }
    } else if token_filter_id >= FIRST_POLICY_ID {
        require token_filter_id < policy_id_counter else PolicyNotFound;
        let filter_type = policy_type[token_filter_id];
        require filter_type <= BLACKLIST else InvalidReceivePolicyType;
        has_receive_policy[sender] = true;
        recv_sender_policy_id[sender] = sender_policy_id;
        recv_sender_policy_type[sender] = sender_policy_id;
        recv_token_filter_id[sender] = token_filter_id;
        recv_token_filter_type[sender] = filter_type;
    } else {
        has_receive_policy[sender] = true;
        recv_sender_policy_id[sender] = sender_policy_id;
        recv_sender_policy_type[sender] = sender_policy_id;
        recv_token_filter_id[sender] = token_filter_id;
        recv_token_filter_type[sender] = token_filter_id;
    }
    // RecoveryMode::encode: only a third party's address is stored.
    if recovery_authority == 0 {
        recv_recovery_mode[sender] = MODE_ORIGINATOR;
        recv_recovery_address[sender] = ZERO;
    } else if recovery_authority == sender {
        recv_recovery_mode[sender] = MODE_RECEIVER;
        recv_recovery_address[sender] = ZERO;
    } else {
        recv_recovery_mode[sender] = MODE_THIRD_PARTY;
        recv_recovery_address[sender] = recovery_authority;
    }
}

// receivePolicy(account): the config word's cells (returned by the node's
// abi) and its recovery authority (RecoveryMode::decode: the account itself,
// the stored third party, or none) into admin_out. A stored type above
// COMPOUND is InvalidReceivePolicyType; a stored mode is 0..2 (recv_mode_fit).
// Properties, from receivePolicy (RecoveryMode::decode).
op receive_policy(account: address)
    modifies admin_out
    ensures admin_out == account when recv_recovery_mode[account] == MODE_RECEIVER
    ensures admin_out == recv_recovery_address[account] when recv_recovery_mode[account] == MODE_THIRD_PARTY
    ensures admin_out == ZERO when recv_recovery_mode[account] == MODE_ORIGINATOR
{
    require recv_sender_policy_type[account] <= COMPOUND else InvalidReceivePolicyType;
    require recv_token_filter_type[account] <= COMPOUND else InvalidReceivePolicyType;
    if recv_recovery_mode[account] == MODE_RECEIVER {
        admin_out = account;
    } else if recv_recovery_mode[account] == MODE_THIRD_PARTY {
        admin_out = recv_recovery_address[account];
    } else {
        admin_out = ZERO;
    }
}

// check_receive_policy(token, sender, receiver) (TIP-1028, T6+): what TIP-20
// transfer and mint, channels and the guard's claim ask before crediting
// receiver, and validateReceivePolicy. Without a receive policy it passes;
// else the token filter asks is_authorized_simple(token_filter_id, token)
// and then the sender policy is_authorized_simple(sender_policy_id, sender),
// each on the type cached in the config word: built-in 0 rejects and 1
// allows, else policy_set[id][user] is read first and then the cached type
// decides (whitelist: in the set; blacklist: not in it; any other type
// errors as PolicyData::policy_type and is_authorized_simple_inner do). A
// block answers its reason (1 TOKEN_FILTER, 2 RECEIVE_POLICY) into view_out
// and the recovery authority into admin_out: zero for the originator mode,
// receiver for its own, the stored address (the config's second word, read
// only then) for a third party. auth_out is whether it passed.
// Properties: without a receive policy everything passes; a view (answers
// only).
op check_receive_policy(token: address, sender: address, receiver: address)
    modifies auth_out, view_out, admin_out
    ensures auth_out && view_out == 0 && admin_out == ZERO when !has_receive_policy[receiver]
{
    if !has_receive_policy[receiver] {
        auth_out = true;
        view_out = 0;
        admin_out = ZERO;
    } else {
        if recv_token_filter_id[receiver] == REJECT_ALL {
            auth_out = false;
            view_out = 1;
            if recv_recovery_mode[receiver] == MODE_RECEIVER {
                admin_out = receiver;
            } else if recv_recovery_mode[receiver] == MODE_THIRD_PARTY {
                admin_out = recv_recovery_address[receiver];
            } else {
                admin_out = ZERO;
            }
        } else if recv_token_filter_id[receiver] == ALLOW_ALL {
            if recv_sender_policy_id[receiver] == REJECT_ALL {
                auth_out = false;
                view_out = 2;
                if recv_recovery_mode[receiver] == MODE_RECEIVER {
                    admin_out = receiver;
                } else if recv_recovery_mode[receiver] == MODE_THIRD_PARTY {
                    admin_out = recv_recovery_address[receiver];
                } else {
                    admin_out = ZERO;
                }
            } else if recv_sender_policy_id[receiver] == ALLOW_ALL {
                auth_out = true;
                view_out = 0;
                admin_out = ZERO;
            } else if policy_set[recv_sender_policy_id[receiver]][sender] {
                if recv_sender_policy_type[receiver] == WHITELIST {
                    auth_out = true;
                    view_out = 0;
                    admin_out = ZERO;
                } else {
                    if pre_t2 {
                        require recv_sender_policy_type[receiver] <= BLACKLIST else UnderOverflow;
                    } else {
                        require recv_sender_policy_type[receiver] != COMPOUND else IncompatiblePolicyType;
                        require recv_sender_policy_type[receiver] <= BLACKLIST else InvalidPolicyType;
                    }
                    auth_out = false;
                    view_out = 2;
                    if recv_recovery_mode[receiver] == MODE_RECEIVER {
                        admin_out = receiver;
                    } else if recv_recovery_mode[receiver] == MODE_THIRD_PARTY {
                        admin_out = recv_recovery_address[receiver];
                    } else {
                        admin_out = ZERO;
                    }
                }
            } else {
                if recv_sender_policy_type[receiver] == WHITELIST {
                    auth_out = false;
                    view_out = 2;
                    if recv_recovery_mode[receiver] == MODE_RECEIVER {
                        admin_out = receiver;
                    } else if recv_recovery_mode[receiver] == MODE_THIRD_PARTY {
                        admin_out = recv_recovery_address[receiver];
                    } else {
                        admin_out = ZERO;
                    }
                } else {
                    if pre_t2 {
                        require recv_sender_policy_type[receiver] <= BLACKLIST else UnderOverflow;
                    } else {
                        require recv_sender_policy_type[receiver] != COMPOUND else IncompatiblePolicyType;
                        require recv_sender_policy_type[receiver] <= BLACKLIST else InvalidPolicyType;
                    }
                    auth_out = true;
                    view_out = 0;
                    admin_out = ZERO;
                }
            }
        } else if policy_set[recv_token_filter_id[receiver]][token] {
            if recv_token_filter_type[receiver] == WHITELIST {
                if recv_sender_policy_id[receiver] == REJECT_ALL {
                    auth_out = false;
                    view_out = 2;
                    if recv_recovery_mode[receiver] == MODE_RECEIVER {
                        admin_out = receiver;
                    } else if recv_recovery_mode[receiver] == MODE_THIRD_PARTY {
                        admin_out = recv_recovery_address[receiver];
                    } else {
                        admin_out = ZERO;
                    }
                } else if recv_sender_policy_id[receiver] == ALLOW_ALL {
                    auth_out = true;
                    view_out = 0;
                    admin_out = ZERO;
                } else if policy_set[recv_sender_policy_id[receiver]][sender] {
                    if recv_sender_policy_type[receiver] == WHITELIST {
                        auth_out = true;
                        view_out = 0;
                        admin_out = ZERO;
                    } else {
                        if pre_t2 {
                            require recv_sender_policy_type[receiver] <= BLACKLIST else UnderOverflow;
                        } else {
                            require recv_sender_policy_type[receiver] != COMPOUND else IncompatiblePolicyType;
                            require recv_sender_policy_type[receiver] <= BLACKLIST else InvalidPolicyType;
                        }
                        auth_out = false;
                        view_out = 2;
                        if recv_recovery_mode[receiver] == MODE_RECEIVER {
                            admin_out = receiver;
                        } else if recv_recovery_mode[receiver] == MODE_THIRD_PARTY {
                            admin_out = recv_recovery_address[receiver];
                        } else {
                            admin_out = ZERO;
                        }
                    }
                } else {
                    if recv_sender_policy_type[receiver] == WHITELIST {
                        auth_out = false;
                        view_out = 2;
                        if recv_recovery_mode[receiver] == MODE_RECEIVER {
                            admin_out = receiver;
                        } else if recv_recovery_mode[receiver] == MODE_THIRD_PARTY {
                            admin_out = recv_recovery_address[receiver];
                        } else {
                            admin_out = ZERO;
                        }
                    } else {
                        if pre_t2 {
                            require recv_sender_policy_type[receiver] <= BLACKLIST else UnderOverflow;
                        } else {
                            require recv_sender_policy_type[receiver] != COMPOUND else IncompatiblePolicyType;
                            require recv_sender_policy_type[receiver] <= BLACKLIST else InvalidPolicyType;
                        }
                        auth_out = true;
                        view_out = 0;
                        admin_out = ZERO;
                    }
                }
            } else {
                if pre_t2 {
                    require recv_token_filter_type[receiver] <= BLACKLIST else UnderOverflow;
                } else {
                    require recv_token_filter_type[receiver] != COMPOUND else IncompatiblePolicyType;
                    require recv_token_filter_type[receiver] <= BLACKLIST else InvalidPolicyType;
                }
                auth_out = false;
                view_out = 1;
                if recv_recovery_mode[receiver] == MODE_RECEIVER {
                    admin_out = receiver;
                } else if recv_recovery_mode[receiver] == MODE_THIRD_PARTY {
                    admin_out = recv_recovery_address[receiver];
                } else {
                    admin_out = ZERO;
                }
            }
        } else {
            if recv_token_filter_type[receiver] == WHITELIST {
                auth_out = false;
                view_out = 1;
                if recv_recovery_mode[receiver] == MODE_RECEIVER {
                    admin_out = receiver;
                } else if recv_recovery_mode[receiver] == MODE_THIRD_PARTY {
                    admin_out = recv_recovery_address[receiver];
                } else {
                    admin_out = ZERO;
                }
            } else {
                if pre_t2 {
                    require recv_token_filter_type[receiver] <= BLACKLIST else UnderOverflow;
                } else {
                    require recv_token_filter_type[receiver] != COMPOUND else IncompatiblePolicyType;
                    require recv_token_filter_type[receiver] <= BLACKLIST else InvalidPolicyType;
                }
                if recv_sender_policy_id[receiver] == REJECT_ALL {
                    auth_out = false;
                    view_out = 2;
                    if recv_recovery_mode[receiver] == MODE_RECEIVER {
                        admin_out = receiver;
                    } else if recv_recovery_mode[receiver] == MODE_THIRD_PARTY {
                        admin_out = recv_recovery_address[receiver];
                    } else {
                        admin_out = ZERO;
                    }
                } else if recv_sender_policy_id[receiver] == ALLOW_ALL {
                    auth_out = true;
                    view_out = 0;
                    admin_out = ZERO;
                } else if policy_set[recv_sender_policy_id[receiver]][sender] {
                    if recv_sender_policy_type[receiver] == WHITELIST {
                        auth_out = true;
                        view_out = 0;
                        admin_out = ZERO;
                    } else {
                        if pre_t2 {
                            require recv_sender_policy_type[receiver] <= BLACKLIST else UnderOverflow;
                        } else {
                            require recv_sender_policy_type[receiver] != COMPOUND else IncompatiblePolicyType;
                            require recv_sender_policy_type[receiver] <= BLACKLIST else InvalidPolicyType;
                        }
                        auth_out = false;
                        view_out = 2;
                        if recv_recovery_mode[receiver] == MODE_RECEIVER {
                            admin_out = receiver;
                        } else if recv_recovery_mode[receiver] == MODE_THIRD_PARTY {
                            admin_out = recv_recovery_address[receiver];
                        } else {
                            admin_out = ZERO;
                        }
                    }
                } else {
                    if recv_sender_policy_type[receiver] == WHITELIST {
                        auth_out = false;
                        view_out = 2;
                        if recv_recovery_mode[receiver] == MODE_RECEIVER {
                            admin_out = receiver;
                        } else if recv_recovery_mode[receiver] == MODE_THIRD_PARTY {
                            admin_out = recv_recovery_address[receiver];
                        } else {
                            admin_out = ZERO;
                        }
                    } else {
                        if pre_t2 {
                            require recv_sender_policy_type[receiver] <= BLACKLIST else UnderOverflow;
                        } else {
                            require recv_sender_policy_type[receiver] != COMPOUND else IncompatiblePolicyType;
                            require recv_sender_policy_type[receiver] <= BLACKLIST else InvalidPolicyType;
                        }
                        auth_out = true;
                        view_out = 0;
                        admin_out = ZERO;
                    }
                }
            }
        }
    }
}

// --- token bindings (T9+) -----------------------------------------------------------

// migrateTransferPolicyIds: eligibility is checked anew for each element,
// including duplicates. Invalid prefixes never load code, undeployed tokens
// never load storage, and an already-bound token never loads its legacy id.
// The zero reset is immediately before the loop, the form accepted by
// check.tl's structural count rule (no count axiom). Root must validate
// this canonical instance with the checker before generating the module.
//
// Storage effect order of each successful iteration (T9+):
// SLOAD binding; SLOAD legacy; SSTORE binding; SLOAD legacy; SSTORE legacy.
// The account read flushes the previous packed word; the account write
// flushes the binding, then performs a fresh RMW of the token word. The
// packed flush's group-load helper is a no-op from T4, hence at every fork
// where this selector exists. Fallible input/account bindings latch the
// FIRST NP error and suppress all later metered effects in the loop.
// The capacity is TF_MAXW = 524288 (pc_sys.tl), NOT a smaller convenience
// bound; parse.tl MAX_ALEN = 1048576 admits it, and gen0's ABI array
// helpers use the same 524288 ceiling. Real ABI runtime gates cover sparse
// full-capacity fixtures; they do not establish universal equivalence.
// Its cost per token (tlc cost, aara.tl; view_out is a ghost the spec
// counts as a cell): three reads and four writes.
op migrate_transfer_policy_ids(sender: address, tokens: list[address; <= 524288])
    cost (sload 3 * len(tokens), sstore 1 + 4 * len(tokens), keccak 5 * len(tokens), log 0) {
    view_out = 0;
    for token in tokens {
        if migration_is_tip20[token] {
            if !binding_is_set[token] {
                binding_policy_id[token] = legacy_transfer_policy_id[token];
                binding_is_set[token] = true;
                legacy_transfer_policy_id[token] = 0;
                view_out += 1;
            }
        }
    }
}

// Old OP name/signature retained for the existing reference adapter. It
// does not dispatch a selector and does not change view_out. The reference
// adapter still calls the Rust batch with one token; include its deletion
// and whole-binding zero-fill now that both are explicit source state.
// Properties: an unbound TIP-20 token's legacy id moves into its binding
// (the legacy slot zeroed); a bound or non-TIP-20 token is untouched.
op migrate_transfer_policy_id(sender: address, token: address)
    modifies binding_policy_id[token], binding_is_set[token], legacy_transfer_policy_id[token]
    ensures binding_is_set[token] && binding_policy_id[token] == old(legacy_transfer_policy_id[token]) && legacy_transfer_policy_id[token] == 0 when factory_is_tip20[token] && !binding_is_set[token]
    ensures binding_policy_id[token] == old(binding_policy_id[token]) && legacy_transfer_policy_id[token] == old(legacy_transfer_policy_id[token]) when binding_is_set[token]
    ensures binding_policy_id[token] == old(binding_policy_id[token]) && legacy_transfer_policy_id[token] == old(legacy_transfer_policy_id[token]) when !factory_is_tip20[token]
    ensures !binding_is_set[token] when !factory_is_tip20[token] && !binding_is_set[token]
{
    if factory_is_tip20[token] && !binding_is_set[token] {
        binding_policy_id[token] = legacy_transfer_policy_id[token];
        binding_is_set[token] = true;
        legacy_transfer_policy_id[token] = 0;
    }
}

// Called by the token itself (its address is token), with no checks of its own.
// Properties: the token's binding is set to policy_id; its legacy slot is
// kept (the reference does not delete it).
op set_token_transfer_policy(token: address, policy_id: u64)
    modifies binding_policy_id[token], binding_is_set[token]
    ensures binding_policy_id[token] == policy_id && binding_is_set[token]
{
    binding_policy_id[token] = policy_id;
    binding_is_set[token] = true;
    // The reference stores a whole TokenTransferPolicy struct, zeroing
    // unused bytes from T4 (node pad 4 ... whole). It does NOT delete the
    // token's legacy field.
}

// TIP20Token::transfer_policy_id: from T9 the registry's binding when set,
// else the token's own (legacy) slot; the binding word is read first.
op token_policy_id(token: address)
    modifies view_out
    ensures view_out == binding_policy_id[token] when !pre_t9 && binding_is_set[token]
    ensures view_out == legacy_transfer_policy_id[token] when !binding_is_set[token]
    ensures view_out == legacy_transfer_policy_id[token] when pre_t9
{
    if !pre_t9 && binding_is_set[token] {
        view_out = binding_policy_id[token];
    } else {
        view_out = legacy_transfer_policy_id[token];
    }
}

// tokenTransferPolicyId(token) (T9+): a TIP-20 token's binding, or its
// legacy slot while unbound, with isSet into auth_out.
op token_transfer_policy_id(token: address)
    modifies auth_out, view_out
    ensures factory_is_tip20[token]
    ensures auth_out && view_out == binding_policy_id[token] when binding_is_set[token]
    ensures !auth_out && view_out == legacy_transfer_policy_id[token] when !binding_is_set[token]
{
    require factory_is_tip20[token] else InvalidToken;
    if binding_is_set[token] {
        auth_out = true;
        view_out = binding_policy_id[token];
    } else {
        auth_out = false;
        view_out = legacy_transfer_policy_id[token];
    }
}

// --- authorization (is_authorized_as, TIP-1015) ------------------------------
// What TIP-20 transfer and mint, the fee manager, the DEX, channels and the
// receive-policy guard ask the registry (TIP403Registry::is_authorized_as),
// into the ghost auth_out: from T6 the receive-policy guard is always
// authorized; built-in 0 rejects and 1 allows; a compound policy asks its
// sub-policy for the role (is_authorized_simple: a transfer asks the
// sender's, then, before T2 always and from T2 only when the sender passed,
// the recipient's, its base word read even when the sender already failed,
// as is_authorized_simple's get_policy_data reads it); a simple one is in its
// set (whitelist) or not (blacklist). Storage is read in the reference's order (the gas it
// charges): the base word, the counter when get_policy_data's record is
// all-zero (from T2), the compound word, each sub-policy's base word, then
// policy_set[id][user]. A sub-policy's type is never checked:
// create_compound_policy admits only existing simple ones
// (validate_simple_policy) and a policy's type never changes, so the
// reference's IncompatiblePolicyType and InvalidPolicyType there are
// unreachable; a simple policy's type is (a policy created before T2 with an
// invalid type stores 255): Panic(0x11) before T2, InvalidPolicyType from it.
// A compound policy is never all-zero, so its PolicyNotFound check is dead.
op is_authorized_as(policy_id: u64, user: address, role: u256)
    ensures read(policy_type[compound_recipient[policy_id]]) when pre_t2 && pre_t6 && policy_id >= FIRST_POLICY_ID && policy_type[policy_id] == COMPOUND && role == ROLE_TRANSFER && compound_recipient[policy_id] >= FIRST_POLICY_ID
{
    if !pre_t6 && user == RECEIVE_POLICY_GUARD {
        auth_out = true;
    } else if policy_id == ALLOW_ALL {
        auth_out = true;
    } else if policy_id == REJECT_ALL {
        auth_out = false;
    } else if policy_type[policy_id] == COMPOUND {
        // The fork gate on the role, here and nowhere else: before T2 every
        // caller asks as Transfer (AuthRole::sender(), recipient() and
        // mint_recipient() are AuthRole::transfer_or), so a caller passes
        // the role it means and cannot forget the gate (#674).
        if role != ROLE_TRANSFER && !pre_t2 {
            if role == ROLE_RECIPIENT {
                if compound_recipient[policy_id] == ALLOW_ALL {
                    auth_out = true;
                } else if compound_recipient[policy_id] == REJECT_ALL {
                    auth_out = false;
                } else {
                    if !pre_t2 && policy_type[compound_recipient[policy_id]] == WHITELIST && policy_admin[compound_recipient[policy_id]] == ZERO {
                        require compound_recipient[policy_id] < policy_id_counter else PolicyNotFound;
                    }
                    if policy_set[compound_recipient[policy_id]][user] {
                        if policy_type[compound_recipient[policy_id]] == WHITELIST {
                            auth_out = true;
                        } else {
                            auth_out = false;
                        }
                    } else {
                        if policy_type[compound_recipient[policy_id]] == WHITELIST {
                            auth_out = false;
                        } else {
                            auth_out = true;
                        }
                    }
                }
            } else if role == ROLE_MINT {
                if compound_mint_recipient[policy_id] == ALLOW_ALL {
                    auth_out = true;
                } else if compound_mint_recipient[policy_id] == REJECT_ALL {
                    auth_out = false;
                } else {
                    if !pre_t2 && policy_type[compound_mint_recipient[policy_id]] == WHITELIST && policy_admin[compound_mint_recipient[policy_id]] == ZERO {
                        require compound_mint_recipient[policy_id] < policy_id_counter else PolicyNotFound;
                    }
                    if policy_set[compound_mint_recipient[policy_id]][user] {
                        if policy_type[compound_mint_recipient[policy_id]] == WHITELIST {
                            auth_out = true;
                        } else {
                            auth_out = false;
                        }
                    } else {
                        if policy_type[compound_mint_recipient[policy_id]] == WHITELIST {
                            auth_out = false;
                        } else {
                            auth_out = true;
                        }
                    }
                }
            } else {
                if compound_sender[policy_id] == ALLOW_ALL {
                    auth_out = true;
                } else if compound_sender[policy_id] == REJECT_ALL {
                    auth_out = false;
                } else {
                    if !pre_t2 && policy_type[compound_sender[policy_id]] == WHITELIST && policy_admin[compound_sender[policy_id]] == ZERO {
                        require compound_sender[policy_id] < policy_id_counter else PolicyNotFound;
                    }
                    if policy_set[compound_sender[policy_id]][user] {
                        if policy_type[compound_sender[policy_id]] == WHITELIST {
                            auth_out = true;
                        } else {
                            auth_out = false;
                        }
                    } else {
                        if policy_type[compound_sender[policy_id]] == WHITELIST {
                            auth_out = false;
                        } else {
                            auth_out = true;
                        }
                    }
                }
            }
        } else {
            if compound_sender[policy_id] == ALLOW_ALL {
                if compound_recipient[policy_id] == ALLOW_ALL {
                    auth_out = true;
                } else if compound_recipient[policy_id] == REJECT_ALL {
                    auth_out = false;
                } else {
                    if !pre_t2 && policy_type[compound_recipient[policy_id]] == WHITELIST && policy_admin[compound_recipient[policy_id]] == ZERO {
                        require compound_recipient[policy_id] < policy_id_counter else PolicyNotFound;
                    }
                    if policy_set[compound_recipient[policy_id]][user] {
                        if policy_type[compound_recipient[policy_id]] == WHITELIST {
                            auth_out = true;
                        } else {
                            auth_out = false;
                        }
                    } else {
                        if policy_type[compound_recipient[policy_id]] == WHITELIST {
                            auth_out = false;
                        } else {
                            auth_out = true;
                        }
                    }
                }
            } else if compound_sender[policy_id] == REJECT_ALL {
                if pre_t2 {
                    if compound_recipient[policy_id] == ALLOW_ALL {
                        auth_out = false;
                    } else if compound_recipient[policy_id] == REJECT_ALL {
                        auth_out = false;
                    } else {
                        if !pre_t2 && policy_type[compound_recipient[policy_id]] == WHITELIST && policy_admin[compound_recipient[policy_id]] == ZERO {
                            require compound_recipient[policy_id] < policy_id_counter else PolicyNotFound;
                        }
                        auth_out = false;
                        if policy_type[compound_recipient[policy_id]] == WHITELIST {
                            auth_out = false;
                        }
                        if policy_set[compound_recipient[policy_id]][user] {
                            auth_out = false;
                        }
                    }
                } else {
                    auth_out = false;
                }
            } else {
                if !pre_t2 && policy_type[compound_sender[policy_id]] == WHITELIST && policy_admin[compound_sender[policy_id]] == ZERO {
                    require compound_sender[policy_id] < policy_id_counter else PolicyNotFound;
                }
                if policy_set[compound_sender[policy_id]][user] {
                    if policy_type[compound_sender[policy_id]] == WHITELIST {
                        if compound_recipient[policy_id] == ALLOW_ALL {
                            auth_out = true;
                        } else if compound_recipient[policy_id] == REJECT_ALL {
                            auth_out = false;
                        } else {
                            // the recipient policy's own read (node fresh is_authorized_as
                            // policy_type): the reference loads its PolicyData again, even when
                            // it is the sender policy just checked
                            let w_recipient_type = policy_type[compound_recipient[policy_id]];
                            if !pre_t2 && w_recipient_type == WHITELIST && policy_admin[compound_recipient[policy_id]] == ZERO {
                                require compound_recipient[policy_id] < policy_id_counter else PolicyNotFound;
                            }
                            if policy_set[compound_recipient[policy_id]][user] {
                                if policy_type[compound_recipient[policy_id]] == WHITELIST {
                                    auth_out = true;
                                } else {
                                    auth_out = false;
                                }
                            } else {
                                if policy_type[compound_recipient[policy_id]] == WHITELIST {
                                    auth_out = false;
                                } else {
                                    auth_out = true;
                                }
                            }
                        }
                    } else {
                        if pre_t2 {
                            if compound_recipient[policy_id] == ALLOW_ALL {
                                auth_out = false;
                            } else if compound_recipient[policy_id] == REJECT_ALL {
                                auth_out = false;
                            } else {
                                if !pre_t2 && policy_type[compound_recipient[policy_id]] == WHITELIST && policy_admin[compound_recipient[policy_id]] == ZERO {
                                    require compound_recipient[policy_id] < policy_id_counter else PolicyNotFound;
                                }
                                auth_out = false;
                                if policy_type[compound_recipient[policy_id]] == WHITELIST {
                                    auth_out = false;
                                }
                                if policy_set[compound_recipient[policy_id]][user] {
                                    auth_out = false;
                                }
                            }
                        } else {
                            auth_out = false;
                        }
                    }
                } else {
                    if policy_type[compound_sender[policy_id]] == WHITELIST {
                        if pre_t2 {
                            if compound_recipient[policy_id] == ALLOW_ALL {
                                auth_out = false;
                            } else if compound_recipient[policy_id] == REJECT_ALL {
                                auth_out = false;
                            } else {
                                if !pre_t2 && policy_type[compound_recipient[policy_id]] == WHITELIST && policy_admin[compound_recipient[policy_id]] == ZERO {
                                    require compound_recipient[policy_id] < policy_id_counter else PolicyNotFound;
                                }
                                auth_out = false;
                                if policy_type[compound_recipient[policy_id]] == WHITELIST {
                                    auth_out = false;
                                }
                                if policy_set[compound_recipient[policy_id]][user] {
                                    auth_out = false;
                                }
                            }
                        } else {
                            auth_out = false;
                        }
                    } else {
                        if compound_recipient[policy_id] == ALLOW_ALL {
                            auth_out = true;
                        } else if compound_recipient[policy_id] == REJECT_ALL {
                            auth_out = false;
                        } else {
                            // the recipient policy's own read (node fresh is_authorized_as
                            // policy_type): the reference loads its PolicyData again, even when
                            // it is the sender policy just checked
                            let b_recipient_type = policy_type[compound_recipient[policy_id]];
                            if !pre_t2 && b_recipient_type == WHITELIST && policy_admin[compound_recipient[policy_id]] == ZERO {
                                require compound_recipient[policy_id] < policy_id_counter else PolicyNotFound;
                            }
                            if policy_set[compound_recipient[policy_id]][user] {
                                if policy_type[compound_recipient[policy_id]] == WHITELIST {
                                    auth_out = true;
                                } else {
                                    auth_out = false;
                                }
                            } else {
                                if policy_type[compound_recipient[policy_id]] == WHITELIST {
                                    auth_out = false;
                                } else {
                                    auth_out = true;
                                }
                            }
                        }
                    }
                }
            }
        }
    } else {
        if !pre_t2 && policy_type[policy_id] == WHITELIST && policy_admin[policy_id] == ZERO {
            require policy_id < policy_id_counter else PolicyNotFound;
        }
        if policy_set[policy_id][user] {
            if policy_type[policy_id] == WHITELIST {
                auth_out = true;
            } else {
                if pre_t2 {
                    require policy_type[policy_id] <= BLACKLIST else UnderOverflow;
                } else {
                    require policy_type[policy_id] <= BLACKLIST else InvalidPolicyType;
                }
                auth_out = false;
            }
        } else {
            if policy_type[policy_id] == WHITELIST {
                auth_out = false;
            } else {
                if pre_t2 {
                    require policy_type[policy_id] <= BLACKLIST else UnderOverflow;
                } else {
                    require policy_type[policy_id] <= BLACKLIST else InvalidPolicyType;
                }
                auth_out = true;
            }
        }
    }
}

// --- views (policyIdCounter, policyExists, policyData, compoundPolicyData) -------
// Their answers go to the ghosts view_out and admin_out (compoundPolicyData's
// last two words are its compound cells, read after the op). Storage is read
// in the reference's order: the counter (max(stored, 2)); get_policy_data's
// base word, then (T2+) the counter when it is all-zero; the compound word.

op get_policy_id_counter()
    modifies view_out
    ensures view_out == policy_id_counter when policy_id_counter >= FIRST_POLICY_ID
    ensures view_out == FIRST_POLICY_ID when policy_id_counter < FIRST_POLICY_ID
{
    view_out = policy_id_counter;
    if view_out < FIRST_POLICY_ID {
        view_out = FIRST_POLICY_ID;
    }
}

op policy_exists(policy_id: u64)
    modifies view_out
    ensures view_out == 1 when policy_id < FIRST_POLICY_ID
    ensures view_out == 1 when policy_id < policy_id_counter
    ensures view_out == 0 when policy_id >= FIRST_POLICY_ID && policy_id >= policy_id_counter
{
    if policy_id < FIRST_POLICY_ID {
        view_out = 1;
    } else if policy_id < policy_id_counter {
        view_out = 1;
    } else {
        view_out = 0;
    }
}

// Before T2 an id the counter has not reached is PolicyNotFound and a stored
// type past BLACKLIST panics (Panic(0x11)); from T2 builtins 0 and 1 are
// virtual (their id is their type), a missing id is get_policy_data's
// PolicyNotFound and a stored invalid type (255) is InvalidPolicyType.
op policy_data(policy_id: u64)
    modifies view_out, admin_out
    ensures view_out == policy_type[policy_id] && admin_out == policy_admin[policy_id] when pre_t2
    ensures view_out == policy_id && admin_out == ZERO when !pre_t2 && policy_id < FIRST_POLICY_ID
    ensures view_out == policy_type[policy_id] && admin_out == policy_admin[policy_id] when policy_id >= FIRST_POLICY_ID
{
    if pre_t2 {
        if policy_id >= FIRST_POLICY_ID {
            require policy_id < policy_id_counter else PolicyNotFound;
        }
        require policy_type[policy_id] <= BLACKLIST else UnderOverflow;
        view_out = policy_type[policy_id];
        admin_out = policy_admin[policy_id];
    } else if policy_id < FIRST_POLICY_ID {
        view_out = policy_id;
        admin_out = ZERO;
    } else {
        if policy_type[policy_id] == WHITELIST && policy_admin[policy_id] == ZERO {
            require policy_id < policy_id_counter else PolicyNotFound;
        }
        require policy_type[policy_id] <= COMPOUND else InvalidPolicyType;
        view_out = policy_type[policy_id];
        admin_out = policy_admin[policy_id];
    }
}

// T2+: get_policy_data (its counter read for any all-zero record, builtins
// too), then a non-compound policy is IncompatiblePolicyType when it exists
// (the counter read again) and PolicyNotFound when not.
op compound_policy_data(policy_id: u64)
    modifies view_out
    ensures view_out == compound_sender[policy_id] && policy_type[policy_id] == COMPOUND
{
    if policy_type[policy_id] == WHITELIST && policy_admin[policy_id] == ZERO {
        if policy_id >= policy_id_counter {
            require policy_id < FIRST_POLICY_ID else PolicyNotFound;
        }
    }
    if policy_type[policy_id] != COMPOUND {
        if policy_id >= FIRST_POLICY_ID {
            require policy_id < policy_id_counter else PolicyNotFound;
        }
        require policy_type[policy_id] == COMPOUND else IncompatiblePolicyType;
    }
    view_out = compound_sender[policy_id];
}

// ---- node bindings (gen0 -> src-tl/node/pc_lg_tip403_registry.tl) ----
// The registry's administration selectors run from the generated
// tlg_tip403_registry_abi. The base word of policy_records[id] (slot 1) packs the
// type (byte 0) and the admin (bytes 1..21); the compound word is the next
// slot; receive_policies[a] (slot 3) packs the config word, the recovery
// address the next; token_transfer_policies[t] (slot 4) the binding.
// is_virtual comes from np_403_host (the account argument, from T3).
node checked;
node account np_a_403;
node slot policy_id_counter = 0 checked 8;
node slot policy_type = 1 field 31 1;
node slot policy_admin = 1 field 11 20;
node slot policy_set = 2;
node slot compound_sender = 1 word 1 field 24 8;
node slot compound_recipient = 1 word 1 field 16 8;
node slot compound_mint_recipient = 1 word 1 field 8 8;
node slot has_receive_policy = 3 field 31 1;
node slot recv_sender_policy_id = 3 field 23 8;
node slot recv_sender_policy_type = 3 field 22 1;
node slot recv_token_filter_id = 3 field 14 8;
node slot recv_token_filter_type = 3 field 13 1;
node slot recv_recovery_mode = 3 field 12 1;
node slot recv_recovery_address = 3 word 1 field 12 20;
node slot binding_policy_id = 4 field 24 8;
node slot binding_is_set = 4 field 23 1;
// The packed words' bytes no cell holds. The reference writes each of
// these structs whole (PolicyRecord's base and compound words,
// ReceivePolicyConfig, TokenTransferPolicy): its store loads the word
// first before T4, keeping them, and from T4 writes it from zero
// (precompiles-macros storable.rs), so gen0 clears them from T4 on every
// write of the word's cells.
node pad 1 field 0 11 whole;
node pad 1 word 1 field 0 8 whole;
node pad 3 field 0 12 whole;
node pad 4 field 0 23 whole;
node input is_virtual host np_403_virtual;
node input invalid_recovery_authority;
node input factory_is_tip20;
node input migration_is_tip20 host np_403_migration_tip20 metered;
node slot legacy_transfer_policy_id = 7 field 4 8 account mut;
node fork_before pre_t2 = T2;
node fork_before pre_t6 = T6;
node fork_before pre_t9 = T9;
node ghost auth_out;
node ghost view_out;
node ghost admin_out;
node ghost created_out;
node fresh create_compound_policy;
node fresh set_receive_policy;
node fresh is_authorized_as policy_type;
node entry is_authorized_as metered returns auth_out;
node entry token_policy_id metered returns view_out;
node entry get_policy_id_counter metered returns view_out;
node entry check_receive_policy metered returns view_out;
node event create_policy = 0x718d87917f0c4cfd1263707ef0e77c656ed8d8bfaca06152bdb0b8094142ec27 (created_out, sender) view_out;
node event create_policy = 0x98925cfb1bc09c5b43dd0dd56d3d95aa04fb3300927580cc588c3f5dd58c15e1 (created_out, sender, admin);
node event create_policy_with_accounts = 0xb15f514df899cf1b4ef0dc78f930c10d98883756fa3a1a8853a98132e7f4c5a6 (created_out, sender, accounts) 1 each accounts when requested_type 0;
node event create_policy_with_accounts = 0x94c23f8f319426f2da63b46b024acbc55fe44a5c59dc4c00d11b792515083c54 (created_out, sender, accounts) 1 each accounts when requested_type 1;
node event create_policy_with_accounts = 0x718d87917f0c4cfd1263707ef0e77c656ed8d8bfaca06152bdb0b8094142ec27 (created_out, sender) view_out;
node event create_policy_with_accounts = 0x98925cfb1bc09c5b43dd0dd56d3d95aa04fb3300927580cc588c3f5dd58c15e1 (created_out, sender, admin);
node event set_policy_admin = 0x98925cfb1bc09c5b43dd0dd56d3d95aa04fb3300927580cc588c3f5dd58c15e1 (policy_id, sender, admin);
node event modify_policy_whitelist = 0xb15f514df899cf1b4ef0dc78f930c10d98883756fa3a1a8853a98132e7f4c5a6 (policy_id, sender, account) allowed;
node event modify_policy_blacklist = 0x94c23f8f319426f2da63b46b024acbc55fe44a5c59dc4c00d11b792515083c54 (policy_id, sender, account) restricted;
node event create_compound_policy = 0x6e054cdd4e9405e97868ec27e55ca41ee66a481d8cbab2f0283a87a6727a9ab6 (created_out, sender) sender_policy_id, recipient_policy_id, mint_recipient_policy_id;
node event set_receive_policy = 0xf0d46e7e04f2bf4cc56ea683299f4145c2650ef690e276e069bc2b806d68b2ea (sender) sender_policy_id, token_filter_id, recovery_authority;
node abi_group PA_TIP403;
node abi set_policy_admin = 0x25f7d376 caller sender mut;
node abi modify_policy_whitelist = 0x71ec67a3 caller sender arg allowed bool mut;
node abi modify_policy_blacklist = 0xc62b27d4 caller sender arg restricted bool mut;
node abi get_policy_id_counter = 0x3cc32f9c returns view_out;
node abi policy_exists = 0x330f5637 returns view_out;
node abi policy_data = 0x50214329 returns view_out admin_out;
node abi compound_policy_data = 0xb6266019 since T2 returns view_out compound_recipient(policy_id) compound_mint_recipient(policy_id);
node abi create_policy = 0xca5d55f6 caller sender mut arg requested_type enum 3 returns created_out;
node abi create_policy_with_accounts = 0xa2d3044f caller sender mut arg requested_type enum 3 returns created_out;
node abi create_compound_policy = 0x5da414ee caller sender mut since T2 returns created_out;
node abi check_receive_policy = 0xb72b0c59 since T6 returns auth_out view_out;
node abi migrate_transfer_policy_ids = 0xa783dc99 caller sender mut since T9 returns view_out;
node abi token_transfer_policy_id = 0x23143aff since T9 host np_403_tip20 returns auth_out view_out;
node abi set_receive_policy = 0xdda03d86 caller sender mut since T6 host np_403_recv_host;
node abi receive_policy = 0xe111e611 since T6 returns has_receive_policy(account) recv_sender_policy_id(account) recv_sender_policy_type(account) recv_token_filter_id(account) recv_token_filter_type(account) admin_out;
node abi is_authorized_as = 0x55a1179e arg role = 4 returns auth_out;
node abi is_authorized_as = 0x14abd81d arg role = 1 since T2 returns auth_out;
node abi is_authorized_as = 0x6fbc13d6 arg role = 2 since T2 returns auth_out;
node abi is_authorized_as = 0xb389e305 arg role = 3 since T2 returns auth_out;
node revert PolicyNotFound = 0x720caa4f;
node revert Unauthorized = 0x82b42900;
node revert VirtualAddressNotAllowed = 0x83d22f77;
node revert InvalidPolicyType = 0xcb9f942f;
node revert IncompatiblePolicyType = 0xf1011ef5;
node revert PolicyNotSimple = 0x7d1fd1a1;
node revert InvalidReceivePolicyType = 0x83fbd1c6;
node revert InvalidRecoveryAuthority = 0x9f78d2e3;
node revert InvalidToken = 0xc1ab6dc1;
node revert UnderOverflow = panic 0x11;
