// Validator Config V2 as a tl-ledger program: the state-changing surface of
// Tempo's reference node, crates/precompiles/src/validator_config_v2/mod.rs in
// tempoxyz/tempo at 18679029 (latest fork: T14+ endpoint rules).
//
// Ops, each mirroring the reference function's checks in its order:
//   initialize                             mod.rs:initialize (genesis)
//   add_validator                          mod.rs:add_validator (+ append_validator)
//   deactivate_validator                   mod.rs:deactivate_validator
//   rotate_validator                       mod.rs:rotate_validator
//   set_fee_recipient                      mod.rs:set_fee_recipient
//   set_ip_addresses                       mod.rs:set_ip_addresses
//   transfer_validator_ownership           mod.rs:transfer_validator_ownership
//   transfer_ownership                     mod.rs:transfer_ownership
//   set_network_identity_rotation_epoch    mod.rs:set_network_identity_rotation_epoch
//   migrate_validator                      mod.rs:migrate_validator (+ require_migration_owner)
//   initialize_if_migrated                 mod.rs:initialize_if_migrated
//
// Conventions (as in tip20.tl): a parameter named sender is msg.sender;
// events are not state; error names are IValidatorConfigV2's.
//
// Layout: the reference's validators: Vec<ValidatorRecord> is index-canonical,
// so each record field is a map keyed by the record's index (u64):
// v_pubkey, v_ingress, v_egress, v_fee, v_active_idx, v_deactivated
// (deactivated_at_height). address_to_index, pubkey_to_index and
// active_indices.len() are addr_index, pubkey_index and active_count.
// Representation choices, each equal to the reference in every state it can
// reach:
//   - v_live[i] is 1 while record i is active, else 0; sum(v_live) ==
//     active_count proves active_indices holds one slot per active record.
//     Activeness is checked on v_live (the reference checks
//     deactivated_at_height != 0, set to the block number in the same writes;
//     the two differ only for a deactivation in block 0);
//   - addr_active[a] is the reference's "address_to_index[a] != 0 and that
//     record is not deactivated" (require_new_address), kept by the writes that
//     change either side;
//   - active_ingress_ips[k] (bool) is ingress_holder[k], the 1-based index of
//     the active record holding ingress key k (nonzero <=> true), so "the new
//     ingress is the record's own" is ingress_holder[k] == idx + 1;
//   - active_indices' contents are the inverse of v_active_idx (the
//     reference's backpointer); swap-and-pop names the record holding the last
//     slot by a witness checked against that backpointer;
//   - the owner is config.owner, compared with the caller; owner == 0 is
//     config.owner.is_zero(). Activeness reads v_live >= 1 (the same as == 1
//     for a 0/1 cell, one fact cheaper).
// Opaque values: public keys and fee recipients are bytes32 (the fee
// recipient as its ABI word); an ingress is its ingress_key (the keccak of the
// parsed socket address, what uniqueness is about).
//
// Externs (verdicts and inputs the ledger does not own, as they stand when
// the op runs): the block number; this call's
// endpoint and signature verdicts, as the first failing check's code
// (validate_endpoints: 1 ingress InvalidIp, 2 ingress NotIpPort, 3 egress
// InvalidIp, 4 egress NotIp; verify_validator_signature: 1 undecodable
// signature, 2 undecodable public key, 3 bad signature; 0 = passes); and V1's
// state, read by migration (another precompile's storage).
//
// New slots are keyed by validator_count itself, written before it moves
// ('validator_count < 2^64 - 1 else UnderOverflow' keeps the Vec length a u64;
// unreachable in practice). WITNESS parameters (tl has no address values in
// maps and no keys from u256 map cells): validator names the record's address
// (addr_index[validator] == idx + 1, which for an active record holds exactly
// for its validator_address); moved names the record holding the last active
// slot (v_active_idx[moved] == active_count). A wrong witness reverts with
// WitnessMismatch, which the reference never returns.
//
// Left out, and why:
//   - the ingress/egress strings themselves (event and view data; the record
//     keeps the ingress key and the egress hash), and endpoint verdicts are
//     looked up by the ingress key alone;
//   - migrate_validator's egress (V1's outbound IP, an extern string): not
//     written to the migrated slot;
//   - rotate_validator's snapshot copies the old record's opaque fields
//     (public key, address, ingress, fee recipient) to the appended slot: tl
//     cannot copy one map cell into another; the snapshot's heights, its
//     pubkey_to_index entry and its inactive slot are modelled;
//   - added_at_height (history only, never read by a state change: the busiest
//     ops sit at the checker's 64-fact bound, where each written map cell
//     costs two); add_validator's deactivated_at_height = 0 (a new slot is
//     never written before, so already 0);
//   - config.init_at_height (written once by initialize and
//     initialize_if_migrated, never read by a state change) and V1's count
//     beyond u8 (the reference truncates it; v1_config[V1_COUNT] is the truncated
//     value): the program is at the 32-state bound.

ledger validator_config_v2;

// Fields of V1's config read by migration.
const V1_COUNT: u64 = 0;
const V1_NEXT_DKG: u64 = 1;
const NEXT_EPOCH: u64 = 2;
const SKIPPED: u64 = 3;
const BLOCK_NUMBER: u64 = 0;

state owner: address;
state is_init: bool;
state validator_count: u256;
state active_count: u256;
state v_pubkey: map[u64] bytes32;
state v_ingress: map[u64] bytes32;
state v_egress: map[u64] bytes32;
state v_fee: map[u64] bytes32;
state v_active_idx: map[u64] u256;
state v_deactivated: map[u64] u256;
state v_live: map[u64] u256;
state addr_index: map[address] u256;
state addr_active: map[address] bool;
state pubkey_index: map[bytes32] u256;
state ingress_holder: map[bytes32] u256;
// Config fields read by few ops, by field (V1_COUNT: config.v1_validator_count;
// SKIPPED: config.migration_skipped_count; NEXT_EPOCH:
// next_network_identity_rotation_epoch): tl gives every scalar
// two facts in every op, and the busiest ops sit at the 64-fact bound.
state cfg: map[u64] u256;

// The block number, as env[BLOCK_NUMBER] (a map extern: a scalar costs the
// checker two facts in every op, and migrate_validator sits at the bound).
extern env: map[u64] u256;
// This call's validate_endpoints verdict, by its ingress, and its
// verify_validator_signature verdict, by its public key (map externs: tl gives
// every scalar two facts in every op, and these are only read by three).
extern endpoint_error: map[bytes32] u256;
extern signature_error: map[bytes32] u256;
// V1 (validator_config.tl's state): its validator count as u8 and next DKG
// epoch (v1_config), its owner test (v1_is_owner, nonzero when true); validators_array[i] == a (v1_at);
// ingress_key(record i's inboundAddress) == k (v1_ingress_is); and
// v1_record[i][k], record i read with public key k, as one code: 0 = record
// i's public key is not k (a wrong witness); 1 = skipped (public key not
// Ed25519 or outbound address not a SocketAddr: the same effect); 2 = inbound
// address not a SocketAddr (reverts); 3 = parses, active; 4 = parses,
// inactive (where codes 0-2 have already been ruled out, active is tested as
// <= 3, one fact cheaper than == 3). v1_at and v1_ingress_is are nonzero when true (tested with
// != 0, which costs the checker no fact). (One code, not one extern per verdict: migrate_validator's
// deepest path sits at the checker's 64-fact bound.)
// V1's validator count as u8 (V1_COUNT) and next DKG epoch (V1_NEXT_DKG).
extern v1_config: map[u64] u256;
extern v1_is_owner: map[address] u256;
extern v1_at: map[u64][address] u256;
extern v1_ingress_is: map[u64][bytes32] u256;
extern v1_record: map[u64][bytes32] u256;

invariant active_slots: sum(v_live) == active_count;
invariant active_bound: active_count <= validator_count;
invariant count_bound: validator_count <= 18446744073709551615;
// Step invariants (docs/PROPERTIES.md): hold across every op.
invariant count_mono: old(validator_count) <= validator_count;
invariant init_once: is_init when old(is_init);
// pubkey_to_index is never deleted: a public key, once used, is never free
// again (add, rotate and migrate only set entries to an index + 1 >= 1).
invariant pubkey_once[k: bytes32]: pubkey_index[k] >= 1 when old(pubkey_index[k]) >= 1;

// Genesis: the node calls initialize(owner) (fully initialized; no checks, as
// there). It writes the whole config (Config::new): the migration counters
// read 0 after it, as after a call on a contract a migration had begun.
op initialize(new_owner: address)
    modifies owner, is_init, cfg
    ensures owner == new_owner && is_init && cfg[V1_COUNT] == 0 && cfg[SKIPPED] == 0
    // Liveness (mod.rs:initialize, genesis): no checks.
    completes
{
    owner = new_owner;
    is_init = true;
    cfg[V1_COUNT] = 0;
    cfg[SKIPPED] = 0;
}

// --- owner-only -------------------------------------------------------------

// Properties (docs/PROPERTIES.md), from add_validator / append_validator:
// the owner of an initialized contract appends one active record (nonzero,
// unused key; nonzero, free address; valid, unused ingress) and indexes its
// key, address and ingress by the new 1-based index; nothing else changes.
op add_validator(sender: address, validator: address, public_key: bytes32, ingress: bytes32, egress: bytes32, fee: bytes32)
    modifies ingress_holder[ingress], pubkey_index[public_key], addr_index[validator], addr_active[validator], v_active_idx, v_live, v_pubkey, v_ingress, v_egress, v_fee, active_count, validator_count
    ensures validator_count == old(validator_count) + 1 && active_count == old(active_count) + 1
    ensures ingress_holder[ingress] == validator_count && pubkey_index[public_key] == validator_count && addr_index[validator] == validator_count && addr_active[validator]
    ensures old(pubkey_index[public_key]) == 0 && old(ingress_holder[ingress]) == 0 && !old(addr_active[validator])
    ensures is_init && owner == sender
    ensures 0 == 1 when public_key == 0
    ensures 0 == 1 when validator == 0
    // Liveness (mod.rs:add_validator): require_init, require_owner,
    // require_new_pubkey, require_new_address, validate_endpoints,
    // require_unique_ingress, verify_validator_signature, then validators.push
    // (fails at u32::MAX entries, storage/types/vec.rs).
    completes when is_init && owner == sender && validator != 0 && !addr_active[validator] && public_key != 0 && pubkey_index[public_key] == 0 && endpoint_error[ingress] == 0 && ingress_holder[ingress] == 0 && signature_error[public_key] == 0 && validator_count < 4294967295
{
    require is_init else NotInitialized;
    require owner == sender else Unauthorized;
    require public_key != 0 else InvalidPublicKey;
    require pubkey_index[public_key] == 0 else PublicKeyAlreadyExists;
    require validator != 0 else InvalidValidatorAddress;
    require !addr_active[validator] else AddressAlreadyHasValidator;
    require endpoint_error[ingress] != 1 else InvalidIp;
    require endpoint_error[ingress] != 2 else NotIpPort;
    require endpoint_error[ingress] != 3 else InvalidIp;
    require endpoint_error[ingress] != 4 else NotIp;
    require ingress_holder[ingress] == 0 else IngressAlreadyExists;
    require signature_error[public_key] != 1 else InvalidSignatureFormat;
    require signature_error[public_key] != 2 else InvalidPublicKey;
    require signature_error[public_key] != 3 else InvalidSignature;
    require validator_count < 18446744073709551615 else UnderOverflow;
    ingress_holder[ingress] = validator_count + 1;
    pubkey_index[public_key] = validator_count + 1;
    addr_index[validator] = validator_count + 1;
    addr_active[validator] = true;
    v_active_idx[validator_count] = active_count + 1;
    v_live[validator_count] += 1;
    v_pubkey[validator_count] = public_key;
    v_ingress[validator_count] = ingress;
    v_egress[validator_count] = egress;
    v_fee[validator_count] = fee;
    active_count += 1;
    validator_count += 1;
}

op transfer_ownership(sender: address, new_owner: address)
    modifies owner
    ensures owner == new_owner && old(owner) == sender && is_init
    ensures 0 == 1 when new_owner == 0
    // Liveness (mod.rs:transfer_ownership): newOwner != 0, require_init, require_owner.
    completes when new_owner != 0 && is_init && owner == sender
{
    require new_owner != 0 else InvalidOwner;
    require is_init else NotInitialized;
    require owner == sender else Unauthorized;
    owner = new_owner;
}

op set_network_identity_rotation_epoch(sender: address, epoch: u64)
    modifies cfg
    ensures cfg[NEXT_EPOCH] == epoch && cfg[V1_COUNT] == old(cfg[V1_COUNT]) && cfg[SKIPPED] == old(cfg[SKIPPED])
    ensures owner == sender && is_init
    // Liveness: require_init, require_owner.
    completes when is_init && owner == sender
{
    require is_init else NotInitialized;
    require owner == sender else Unauthorized;
    cfg[NEXT_EPOCH] = epoch;
}

// --- owner or the validator itself ------------------------------------------

// Not gated on initialization (callable during migration). Swap-and-pop.
// Properties, from deactivate_validator: an active record (by the owner or
// its own address) leaves the active set by swap-and-pop: its slot is
// cleared, the last slot's record takes its place, its ingress is freed,
// its height stamped; the record count never changes.
op deactivate_validator(sender: address, idx: u64, validator: address, moved: u64)
    modifies ingress_holder, v_deactivated[idx], v_active_idx[idx], v_active_idx[moved], active_count, v_live[idx], addr_active[validator]
    ensures idx < validator_count && old(v_live[idx]) >= 1
    ensures v_live[idx] == old(v_live[idx]) - 1 && active_count == old(active_count) - 1
    ensures v_active_idx[idx] == 0 && v_deactivated[idx] == env[BLOCK_NUMBER] && !addr_active[validator]
    ensures ingress_holder[v_ingress[idx]] == 0
    ensures v_active_idx[moved] == old(v_active_idx[idx]) when v_active_idx[idx] != active_count
    ensures owner == sender when sender != validator
    // Liveness (mod.rs:deactivate_validator): get_active_validator (idx in
    // range, not deactivated), then the validator itself or the owner (no
    // require_init in the reference). WITNESS atoms: validator is idx's
    // address, moved holds the last active slot.
    completes when idx < validator_count && v_live[idx] >= 1 && addr_index[validator] == idx + 1 && v_active_idx[moved] == active_count && sender == validator
    completes when idx < validator_count && v_live[idx] >= 1 && addr_index[validator] == idx + 1 && v_active_idx[moved] == active_count && owner == sender
{
    require idx < validator_count else ValidatorNotFound;
    require v_live[idx] >= 1 else ValidatorAlreadyDeactivated;
    require addr_index[validator] == idx + 1 else WitnessMismatch; // WITNESS
    if sender != validator {
        require owner == sender else Unauthorized;
    }
    let slot = v_active_idx[idx];
    if slot != active_count {
        require v_active_idx[moved] == active_count else WitnessMismatch; // WITNESS
        ingress_holder[v_ingress[idx]] = 0;
        v_deactivated[idx] = env[BLOCK_NUMBER];
        v_active_idx[moved] = slot;
        v_active_idx[idx] = 0;
        active_count -= 1;
        v_live[idx] -= 1;
        addr_active[validator] = false;
    } else {
        ingress_holder[v_ingress[idx]] = 0;
        v_deactivated[idx] = env[BLOCK_NUMBER];
        v_active_idx[idx] = 0;
        active_count -= 1;
        v_live[idx] -= 1;
        addr_active[validator] = false;
    }
}

// Appends an inactive snapshot of the old identity at validator_count and rewrites
// slot idx in place with the new key and ingress.
// Properties, from rotate_validator: an active record of an initialized
// contract takes a new, unused nonzero key and unused ingress in place (the
// key and ingress indexed at idx + 1); one inactive snapshot is appended.
op rotate_validator(sender: address, idx: u64, public_key: bytes32, ingress: bytes32, egress: bytes32, validator: address)
    modifies ingress_holder, v_deactivated, pubkey_index, validator_count, v_pubkey[idx], v_ingress[idx], v_egress[idx]
    ensures idx < old(validator_count) && v_live[idx] >= 1 && is_init
    ensures validator_count == old(validator_count) + 1
    ensures v_pubkey[idx] == public_key && v_ingress[idx] == ingress && v_egress[idx] == egress
    ensures pubkey_index[public_key] == idx + 1 && ingress_holder[ingress] == idx + 1
    ensures old(pubkey_index[public_key]) == 0 && old(ingress_holder[ingress]) == 0
    ensures owner == sender when sender != validator
    ensures 0 == 1 when public_key == 0
    // Liveness (mod.rs:rotate_validator): get_active_validator,
    // require_init, require_owner_or_validator (WITNESS: validator is idx's
    // address), require_new_pubkey, validate_endpoints,
    // require_unique_ingress, the signature, then the snapshot push.
    completes when idx < validator_count && v_live[idx] >= 1 && is_init && addr_index[validator] == idx + 1 && sender == validator && public_key != 0 && pubkey_index[public_key] == 0 && endpoint_error[ingress] == 0 && ingress_holder[ingress] == 0 && signature_error[public_key] == 0 && validator_count < 4294967295
    completes when idx < validator_count && v_live[idx] >= 1 && is_init && addr_index[validator] == idx + 1 && owner == sender && public_key != 0 && pubkey_index[public_key] == 0 && endpoint_error[ingress] == 0 && ingress_holder[ingress] == 0 && signature_error[public_key] == 0 && validator_count < 4294967295
{
    require idx < validator_count else ValidatorNotFound;
    require v_live[idx] >= 1 else ValidatorAlreadyDeactivated;
    require is_init else NotInitialized;
    require addr_index[validator] == idx + 1 else WitnessMismatch; // WITNESS
    if sender != validator {
        require owner == sender else Unauthorized;
    }
    require public_key != 0 else InvalidPublicKey;
    require pubkey_index[public_key] == 0 else PublicKeyAlreadyExists;
    require endpoint_error[ingress] != 1 else InvalidIp;
    require endpoint_error[ingress] != 2 else NotIpPort;
    require endpoint_error[ingress] != 3 else InvalidIp;
    require endpoint_error[ingress] != 4 else NotIp;
    require ingress_holder[ingress] == 0 else IngressAlreadyExists;
    require signature_error[public_key] != 1 else InvalidSignatureFormat;
    require signature_error[public_key] != 2 else InvalidPublicKey;
    require signature_error[public_key] != 3 else InvalidSignature;
    require validator_count < 18446744073709551615 else UnderOverflow;
    ingress_holder[v_ingress[idx]] = 0;
    ingress_holder[ingress] = idx + 1;
    v_deactivated[validator_count] = env[BLOCK_NUMBER];
    pubkey_index[v_pubkey[idx]] = validator_count + 1;
    validator_count += 1;
    v_pubkey[idx] = public_key;
    v_ingress[idx] = ingress;
    v_egress[idx] = egress;
    pubkey_index[public_key] = idx + 1;
}

op set_fee_recipient(sender: address, idx: u64, fee: bytes32, validator: address)
    modifies v_fee[idx]
    ensures v_fee[idx] == fee && idx < validator_count && v_live[idx] >= 1 && is_init
    ensures owner == sender when sender != validator
    // Liveness (mod.rs:set_fee_recipient): get_active_validator, require_init,
    // require_owner_or_validator (WITNESS: validator is idx's address).
    completes when idx < validator_count && v_live[idx] >= 1 && is_init && addr_index[validator] == idx + 1 && sender == validator
    completes when idx < validator_count && v_live[idx] >= 1 && is_init && addr_index[validator] == idx + 1 && owner == sender
{
    require idx < validator_count else ValidatorNotFound;
    require v_live[idx] >= 1 else ValidatorAlreadyDeactivated;
    require is_init else NotInitialized;
    require addr_index[validator] == idx + 1 else WitnessMismatch; // WITNESS
    if sender != validator {
        require owner == sender else Unauthorized;
    }
    v_fee[idx] = fee;
}

// Properties, from set_ip_addresses: an active record's endpoints are set;
// a changed ingress must be unused and moves its index entry.
op set_ip_addresses(sender: address, idx: u64, ingress: bytes32, egress: bytes32, validator: address)
    modifies ingress_holder, v_ingress[idx], v_egress[idx]
    ensures v_egress[idx] == egress && ingress_holder[ingress] == idx + 1
    ensures v_ingress[idx] == ingress && old(ingress_holder[ingress]) == 0 when ingress_holder[ingress] != idx + 1
    ensures idx < validator_count && v_live[idx] >= 1 && is_init
    ensures owner == sender when sender != validator
    // Liveness (mod.rs:set_ip_addresses): as set_fee_recipient, then
    // validate_endpoints passes and the new ingress is free.
    completes when idx < validator_count && v_live[idx] >= 1 && is_init && addr_index[validator] == idx + 1 && sender == validator && endpoint_error[ingress] == 0 && ingress_holder[ingress] == 0
    completes when idx < validator_count && v_live[idx] >= 1 && is_init && addr_index[validator] == idx + 1 && owner == sender && endpoint_error[ingress] == 0 && ingress_holder[ingress] == 0
{
    require idx < validator_count else ValidatorNotFound;
    require v_live[idx] >= 1 else ValidatorAlreadyDeactivated;
    require is_init else NotInitialized;
    require addr_index[validator] == idx + 1 else WitnessMismatch; // WITNESS
    if sender != validator {
        require owner == sender else Unauthorized;
    }
    require endpoint_error[ingress] != 1 else InvalidIp;
    require endpoint_error[ingress] != 2 else NotIpPort;
    require endpoint_error[ingress] != 3 else InvalidIp;
    require endpoint_error[ingress] != 4 else NotIp;
    if ingress_holder[ingress] != idx + 1 {
        require ingress_holder[ingress] == 0 else IngressAlreadyExists;
        ingress_holder[v_ingress[idx]] = 0;
        ingress_holder[ingress] = idx + 1;
        v_ingress[idx] = ingress;
    }
    v_egress[idx] = egress;
}

// Properties, from transfer_validator_ownership: the record's address index
// moves from validator to a nonzero address with no active record.
op transfer_validator_ownership(sender: address, idx: u64, new_address: address, validator: address)
    modifies addr_index[validator], addr_index[new_address], addr_active[validator], addr_active[new_address]
    ensures addr_index[new_address] == idx + 1 && addr_active[new_address] && !old(addr_active[new_address])
    ensures addr_index[validator] == 0 && !addr_active[validator] when validator != new_address
    ensures idx < validator_count && v_live[idx] >= 1 && is_init
    ensures owner == sender when sender != validator
    ensures 0 == 1 when new_address == 0
    // Liveness (mod.rs:transfer_validator_ownership): as set_fee_recipient,
    // then require_new_address (nonzero, not an active validator's).
    completes when idx < validator_count && v_live[idx] >= 1 && is_init && addr_index[validator] == idx + 1 && sender == validator && new_address != 0 && !addr_active[new_address]
    completes when idx < validator_count && v_live[idx] >= 1 && is_init && addr_index[validator] == idx + 1 && owner == sender && new_address != 0 && !addr_active[new_address]
{
    require idx < validator_count else ValidatorNotFound;
    require v_live[idx] >= 1 else ValidatorAlreadyDeactivated;
    require is_init else NotInitialized;
    require addr_index[validator] == idx + 1 else WitnessMismatch; // WITNESS
    if sender != validator {
        require owner == sender else Unauthorized;
    }
    require new_address != 0 else InvalidValidatorAddress;
    require !addr_active[new_address] else AddressAlreadyHasValidator;
    addr_index[validator] = 0;
    addr_index[new_address] = idx + 1;
    addr_active[validator] = false;
    addr_active[new_address] = true;
}

// --- migration from V1 --------------------------------------------------------
// The reference's index check (total >= v1_count || idx != v1_count - total -
// 1, total = validator_count + skipped) and completeness check (total <
// v1_count) are written without the sum, which tl could not bound with
// skipped in a map cell: the same verdicts, the same error. A skip's
// saturating_add(1) never saturates (skipped < v1_validator_count <= 255 by
// the index check), so it is a plain += 1, proved from that check.
// require_migration_owner: on the first call (owner zero) the owner (V1's,
// which the owner check then pins to sender) and V1's
// count are copied from V1 before the owner check; a revert undoes that copy,
// so here it is written on each succeeding path, after every check (the op's
// body is written out once per owner case, to keep each path within the
// checker's 64-fact bound).

// Migrates V1 record idx (in reverse index order) or skips it. The new slot's
// deactivated_at_height = 0 (active) and fee_recipient = Address::ZERO are not
// written: a slot at validator_count was never written, so both are already 0.
// Properties, from migrate_validator / require_migration_owner: only before
// initialization, only V1's owner (copied with V1's nonzero count on the
// first call), only the next index in reverse order (idx + migrated +
// skipped + 1 == V1's count), and each call either migrates or skips exactly
// one record.
op migrate_validator(sender: address, idx: u64, validator: address, public_key: bytes32, ingress: bytes32)
    modifies owner, cfg, v_active_idx, v_live, ingress_holder[ingress], active_count, addr_active[validator], v_deactivated, v_pubkey, v_ingress, pubkey_index[public_key], addr_index[validator], validator_count
    ensures !is_init && owner == sender
    ensures idx + old(validator_count) + old(cfg[SKIPPED]) + 1 == cfg[V1_COUNT]
    ensures validator_count + cfg[SKIPPED] == old(validator_count) + old(cfg[SKIPPED]) + 1
    ensures cfg[V1_COUNT] == v1_config[V1_COUNT] when owner == 0
    // (cfg[V1_COUNT] unchanged when owner != 0 holds too, but that path sits at
    // the checker's 64-fact bound, where the owner fact is dropped.)
{
    require !is_init else AlreadyInitialized;
    if owner == 0 {
        require v1_config[V1_COUNT] != 0 else EmptyV1ValidatorSet;
        require v1_is_owner[sender] != 0 else Unauthorized;
        require cfg[SKIPPED] < v1_config[V1_COUNT] else InvalidMigrationIndex;
        require idx + validator_count + 1 == v1_config[V1_COUNT] - cfg[SKIPPED] else InvalidMigrationIndex;
        require v1_at[idx][validator] != 0 else WitnessMismatch; // WITNESS
        require v1_record[idx][public_key] != 0 else WitnessMismatch; // WITNESS
        if v1_record[idx][public_key] == 1 {
            owner = sender;
            cfg[V1_COUNT] = v1_config[V1_COUNT];
            cfg[SKIPPED] += 1;
        } else if pubkey_index[public_key] >= 1 {
            owner = sender;
            cfg[V1_COUNT] = v1_config[V1_COUNT];
            cfg[SKIPPED] += 1;
        } else {
            require !addr_active[validator] else AddressAlreadyHasValidator;
            require v1_record[idx][public_key] != 2 else NotIpPort;
            require v1_ingress_is[idx][ingress] != 0 else WitnessMismatch; // WITNESS
            if v1_record[idx][public_key] <= 3 && ingress_holder[ingress] != 0 {
                owner = sender;
                cfg[V1_COUNT] = v1_config[V1_COUNT];
                cfg[SKIPPED] += 1;
            } else {
                require validator_count < 18446744073709551615 else UnderOverflow;
                owner = sender;
                cfg[V1_COUNT] = v1_config[V1_COUNT];
                if v1_record[idx][public_key] <= 3 {
                    v_active_idx[validator_count] = active_count + 1;
                    v_live[validator_count] += 1;
                    ingress_holder[ingress] = validator_count + 1;
                    active_count += 1;
                    addr_active[validator] = true;
                } else {
                    v_deactivated[validator_count] = env[BLOCK_NUMBER];
                }
                v_pubkey[validator_count] = public_key;
                v_ingress[validator_count] = ingress;
                pubkey_index[public_key] = validator_count + 1;
                addr_index[validator] = validator_count + 1;
                validator_count += 1;
            }
        }
    } else {
        require owner == sender else Unauthorized;
        require cfg[SKIPPED] < cfg[V1_COUNT] else InvalidMigrationIndex;
        require idx + validator_count + 1 == cfg[V1_COUNT] - cfg[SKIPPED] else InvalidMigrationIndex;
        require v1_at[idx][validator] != 0 else WitnessMismatch; // WITNESS
        require v1_record[idx][public_key] != 0 else WitnessMismatch; // WITNESS
        if v1_record[idx][public_key] == 1 {
            cfg[SKIPPED] += 1;
        } else if pubkey_index[public_key] >= 1 {
            cfg[SKIPPED] += 1;
        } else {
            require !addr_active[validator] else AddressAlreadyHasValidator;
            require v1_record[idx][public_key] != 2 else NotIpPort;
            require v1_ingress_is[idx][ingress] != 0 else WitnessMismatch; // WITNESS
            if v1_record[idx][public_key] <= 3 && ingress_holder[ingress] != 0 {
                cfg[SKIPPED] += 1;
            } else {
                require validator_count < 18446744073709551615 else UnderOverflow;
                if v1_record[idx][public_key] <= 3 {
                    v_active_idx[validator_count] = active_count + 1;
                    v_live[validator_count] += 1;
                    ingress_holder[ingress] = validator_count + 1;
                    active_count += 1;
                    addr_active[validator] = true;
                } else {
                    v_deactivated[validator_count] = env[BLOCK_NUMBER];
                }
                v_pubkey[validator_count] = public_key;
                v_ingress[validator_count] = ingress;
                pubkey_index[public_key] = validator_count + 1;
                addr_index[validator] = validator_count + 1;
                validator_count += 1;
            }
        }
    }
}

// Properties, from initialize_if_migrated: once every V1 record is migrated
// or skipped, V1's owner (or the owner migration copied) initializes and
// copies V1's next DKG epoch.
op initialize_if_migrated(sender: address)
    modifies owner, cfg, is_init
    ensures is_init && owner == sender && cfg[NEXT_EPOCH] == v1_config[V1_NEXT_DKG]
    ensures 0 == 1 when is_init
    ensures cfg[SKIPPED] == old(cfg[SKIPPED])
    ensures cfg[V1_COUNT] == v1_config[V1_COUNT] when owner == 0
    ensures cfg[V1_COUNT] == old(cfg[V1_COUNT]) when owner != 0
    // Liveness (mod.rs:initialize_if_migrated): require_migration_owner (not
    // init; owner 0: V1's count nonzero and sender V1's owner, else the owner),
    // then V1's count nonzero and validator_count + skipped >= it (inclusive).
    // migration_skipped_count is a u32 (the bound below).
    completes when !is_init && owner == 0 && v1_config[V1_COUNT] >= 1 && v1_is_owner[sender] >= 1 && cfg[SKIPPED] <= 4294967295 && validator_count + cfg[SKIPPED] >= v1_config[V1_COUNT]
    completes when !is_init && owner != 0 && owner == sender && cfg[V1_COUNT] >= 1 && cfg[SKIPPED] <= 4294967295 && validator_count + cfg[SKIPPED] >= cfg[V1_COUNT]
    reverts when owner == 0 && v1_config[V1_COUNT] == 0
    reverts when owner == 0 && cfg[SKIPPED] <= 4294967295 && validator_count + cfg[SKIPPED] < v1_config[V1_COUNT]
    reverts when owner != 0 && cfg[V1_COUNT] == 0
    reverts when owner != 0 && cfg[SKIPPED] <= 4294967295 && validator_count + cfg[SKIPPED] < cfg[V1_COUNT]
{
    require !is_init else AlreadyInitialized;
    if owner == 0 {
        require v1_config[V1_COUNT] != 0 else EmptyV1ValidatorSet;
        require v1_is_owner[sender] != 0 else Unauthorized;
        if cfg[SKIPPED] < v1_config[V1_COUNT] {
            require validator_count >= v1_config[V1_COUNT] - cfg[SKIPPED] else MigrationNotComplete;
        }
        owner = sender;
        cfg[V1_COUNT] = v1_config[V1_COUNT];
    } else {
        require owner == sender else Unauthorized;
        require cfg[V1_COUNT] != 0 else MigrationNotComplete;
        if cfg[SKIPPED] < cfg[V1_COUNT] {
            require validator_count >= cfg[V1_COUNT] - cfg[SKIPPED] else MigrationNotComplete;
        }
    }
    cfg[NEXT_EPOCH] = v1_config[V1_NEXT_DKG];
    is_init = true;
}
