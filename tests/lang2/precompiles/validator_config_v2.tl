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
// the op runs): the block number; this call's endpoint and signature
// verdicts, as the first failing check's code (validate_endpoints: 1 ingress
// InvalidIp, 2 ingress NotIpPort, 3 egress InvalidIp, 4 egress NotIp;
// verify_validator_signature: 1 undecodable signature, 2 undecodable public
// key, 3 bad signature; 0 = passes); and V1's state, read by migration
// (another precompile's storage): its owner, and per index its
// validators_array address, public key, ingress key and egress hash plus one
// verdict code (v1_status).
//
// The record's validator_address is stored (v_addr, an address-valued map),
// so ops name a record by its index alone, and rotate_validator's snapshot
// copies every field of the old record (cell-to-cell copies). New slots are
// keyed by validator_count itself, written before it moves
// ('validator_count < 2^64 - 1 else UnderOverflow' keeps the Vec length a
// u64; unreachable in practice). One WITNESS parameter remains: moved names
// the record holding the last active slot (v_active_idx[moved] ==
// active_count; WitnessMismatch, which the reference never returns): the
// reference reads it as active_indices[len - 1], and a key cannot be a cell
// minus a constant (active_indices is 1-based, so a stored inverse would be
// written at active_count + 1 by add and read at active_count by deactivate).
//
// Left out, and why:
//   - the ingress/egress strings themselves (event and view data; the record
//     keeps the ingress key and the egress hash), and endpoint verdicts are
//     looked up by the ingress key alone;
//   - V1's count beyond u8 (the reference truncates it; v1_config[V1_COUNT]
//     is the truncated value).
//
// lang2 version (docs/ARCHITECTURE.md: address values in maps, cell-to-cell copies,
// map cells as keys, MAX_FACTS 256): checked by the tl0 tlc built from
// lane/lang2 once its check.tl lands. examples/precompiles/validator_config_v2.tl
// is the version the frozen Rust tlc checks (validator address and V1 record
// as WITNESS parameters, no snapshot copies, no added_at_height).

ledger validator_config_v2;

// Fields of V1's config read by migration.
const V1_COUNT: u64 = 0;
const V1_NEXT_DKG: u64 = 1;
const NEXT_EPOCH: u64 = 2;
const SKIPPED: u64 = 3;
const INIT_AT: u64 = 4;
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
state v_addr: map[u64] address;
state v_added: map[u64] u256;
state addr_index: map[address] u256;
state addr_active: map[address] bool;
state pubkey_index: map[bytes32] u256;
state ingress_holder: map[bytes32] u256;
// Config fields read by few ops, by field (V1_COUNT: config.v1_validator_count;
// SKIPPED: config.migration_skipped_count; NEXT_EPOCH:
// next_network_identity_rotation_epoch; INIT_AT: config.init_at_height).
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
// epoch (v1_config[V1_COUNT], v1_config[V1_NEXT_DKG]); its owner; record i's
// validators_array address, public key, ingress_key(inboundAddress) and the
// hash of its outbound IP string; and v1_status[i], record i's verdict code:
// 1 = skipped (public key not Ed25519 or outbound address not a SocketAddr:
// the same effect); 2 = inbound address not a SocketAddr (reverts); 3 =
// parses, active; 4 = parses, inactive (active is tested as <= 3 once codes
// 1-2 are ruled out).
extern v1_config: map[u64] u256;
extern v1_owner: address;
extern v1_addr: map[u64] address;
extern v1_pubkey: map[u64] bytes32;
extern v1_ingress: map[u64] bytes32;
extern v1_egress: map[u64] bytes32;
extern v1_status: map[u64] u256;

invariant active_slots: sum(v_live) == active_count;
invariant active_bound: active_count <= validator_count;
invariant count_bound: validator_count <= 18446744073709551615;

// Genesis: the node calls initialize(owner) (fully initialized at this
// block; no checks, as there).
op initialize(new_owner: address) {
    owner = new_owner;
    is_init = true;
    cfg[INIT_AT] = env[BLOCK_NUMBER];
}

// --- owner-only -------------------------------------------------------------

op add_validator(sender: address, validator: address, public_key: bytes32, ingress: bytes32, egress: bytes32, fee: bytes32) {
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
    v_addr[validator_count] = validator;
    v_pubkey[validator_count] = public_key;
    v_ingress[validator_count] = ingress;
    v_egress[validator_count] = egress;
    v_fee[validator_count] = fee;
    v_added[validator_count] = env[BLOCK_NUMBER];
    active_count += 1;
    validator_count += 1;
}

op transfer_ownership(sender: address, new_owner: address) {
    require new_owner != 0 else InvalidOwner;
    require is_init else NotInitialized;
    require owner == sender else Unauthorized;
    owner = new_owner;
}

op set_network_identity_rotation_epoch(sender: address, epoch: u64) {
    require is_init else NotInitialized;
    require owner == sender else Unauthorized;
    cfg[NEXT_EPOCH] = epoch;
}

// --- owner or the validator itself ------------------------------------------
// require_owner_or_validator(sender, v.validator_address) is
// 'if v_addr[idx] != sender { require owner == sender }'.

// Not gated on initialization (callable during migration). Swap-and-pop.
op deactivate_validator(sender: address, idx: u64, moved: u64) {
    require idx < validator_count else ValidatorNotFound;
    require v_live[idx] >= 1 else ValidatorAlreadyDeactivated;
    if v_addr[idx] != sender {
        require owner == sender else Unauthorized;
    }
    let slot = v_active_idx[idx];
    if slot != active_count {
        require v_active_idx[moved] == active_count else WitnessMismatch; // WITNESS
        ingress_holder[v_ingress[idx]] = 0;
        addr_active[v_addr[idx]] = false;
        v_deactivated[idx] = env[BLOCK_NUMBER];
        v_active_idx[moved] = slot;
        v_active_idx[idx] = 0;
        active_count -= 1;
        v_live[idx] -= 1;
    } else {
        ingress_holder[v_ingress[idx]] = 0;
        addr_active[v_addr[idx]] = false;
        v_deactivated[idx] = env[BLOCK_NUMBER];
        v_active_idx[idx] = 0;
        active_count -= 1;
        v_live[idx] -= 1;
    }
}

// Appends an inactive snapshot of the old record at validator_count and
// rewrites slot idx in place with the new key, ingress and egress. Cells read
// as keys (v_ingress[idx], v_pubkey[idx]) are used before those maps are
// written.
op rotate_validator(sender: address, idx: u64, public_key: bytes32, ingress: bytes32, egress: bytes32) {
    require idx < validator_count else ValidatorNotFound;
    require v_live[idx] >= 1 else ValidatorAlreadyDeactivated;
    require is_init else NotInitialized;
    if v_addr[idx] != sender {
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
    pubkey_index[v_pubkey[idx]] = validator_count + 1;
    // The snapshot (index validator_count, active_idx 0).
    v_addr[validator_count] = v_addr[idx];
    v_pubkey[validator_count] = v_pubkey[idx];
    v_ingress[validator_count] = v_ingress[idx];
    v_egress[validator_count] = v_egress[idx];
    v_fee[validator_count] = v_fee[idx];
    v_added[validator_count] = v_added[idx];
    v_deactivated[validator_count] = env[BLOCK_NUMBER];
    validator_count += 1;
    // In place at idx.
    v_pubkey[idx] = public_key;
    v_ingress[idx] = ingress;
    v_egress[idx] = egress;
    v_added[idx] = env[BLOCK_NUMBER];
    pubkey_index[public_key] = idx + 1;
}

op set_fee_recipient(sender: address, idx: u64, fee: bytes32) {
    require idx < validator_count else ValidatorNotFound;
    require v_live[idx] >= 1 else ValidatorAlreadyDeactivated;
    require is_init else NotInitialized;
    if v_addr[idx] != sender {
        require owner == sender else Unauthorized;
    }
    v_fee[idx] = fee;
}

op set_ip_addresses(sender: address, idx: u64, ingress: bytes32, egress: bytes32) {
    require idx < validator_count else ValidatorNotFound;
    require v_live[idx] >= 1 else ValidatorAlreadyDeactivated;
    require is_init else NotInitialized;
    if v_addr[idx] != sender {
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

op transfer_validator_ownership(sender: address, idx: u64, new_address: address) {
    require idx < validator_count else ValidatorNotFound;
    require v_live[idx] >= 1 else ValidatorAlreadyDeactivated;
    require is_init else NotInitialized;
    if v_addr[idx] != sender {
        require owner == sender else Unauthorized;
    }
    require new_address != 0 else InvalidValidatorAddress;
    require !addr_active[new_address] else AddressAlreadyHasValidator;
    addr_index[v_addr[idx]] = 0;
    addr_active[v_addr[idx]] = false;
    addr_index[new_address] = idx + 1;
    addr_active[new_address] = true;
    v_addr[idx] = new_address;
}

// --- migration from V1 --------------------------------------------------------
// The reference's index check (total >= v1_count || idx != v1_count - total -
// 1, total = validator_count + skipped) and completeness check (total <
// v1_count) are written without the sum, which tl could not bound with
// skipped in a map cell: the same verdicts, the same error. A skip's
// saturating_add(1) never saturates (skipped < v1_validator_count <= 255 by
// the index check), so it is a plain += 1, proved from that check.
// require_migration_owner: on the first call (owner zero) the owner (V1's,
// which the owner check then pins to sender) and V1's count are copied from
// V1 before the owner check; a revert undoes that copy, so here it is
// written on each succeeding path, after every check (the op's body is
// written out once per owner case).
//
// Migrates V1 record idx (in reverse index order) or skips it: V1's record is
// read through v1_addr[idx], v1_pubkey[idx], v1_ingress[idx], v1_egress[idx]
// and v1_status[idx] (no witnesses). The new slot's deactivated_at_height = 0
// (active) and fee_recipient = Address::ZERO are not written: a slot at
// validator_count was never written, so both are already 0.
op migrate_validator(sender: address, idx: u64) {
    require !is_init else AlreadyInitialized;
    if owner == 0 {
        require v1_config[V1_COUNT] != 0 else EmptyV1ValidatorSet;
        require v1_owner == sender else Unauthorized;
        require cfg[SKIPPED] < v1_config[V1_COUNT] else InvalidMigrationIndex;
        require idx + validator_count + 1 == v1_config[V1_COUNT] - cfg[SKIPPED] else InvalidMigrationIndex;
        if v1_status[idx] == 1 {
            owner = sender;
            cfg[V1_COUNT] = v1_config[V1_COUNT];
            cfg[SKIPPED] += 1;
        } else if pubkey_index[v1_pubkey[idx]] >= 1 {
            owner = sender;
            cfg[V1_COUNT] = v1_config[V1_COUNT];
            cfg[SKIPPED] += 1;
        } else {
            require !addr_active[v1_addr[idx]] else AddressAlreadyHasValidator;
            require v1_status[idx] != 2 else NotIpPort;
            if v1_status[idx] <= 3 && ingress_holder[v1_ingress[idx]] != 0 {
                owner = sender;
                cfg[V1_COUNT] = v1_config[V1_COUNT];
                cfg[SKIPPED] += 1;
            } else {
                require validator_count < 18446744073709551615 else UnderOverflow;
                owner = sender;
                cfg[V1_COUNT] = v1_config[V1_COUNT];
                if v1_status[idx] <= 3 {
                    v_active_idx[validator_count] = active_count + 1;
                    v_live[validator_count] += 1;
                    ingress_holder[v1_ingress[idx]] = validator_count + 1;
                    addr_active[v1_addr[idx]] = true;
                    active_count += 1;
                } else {
                    v_deactivated[validator_count] = env[BLOCK_NUMBER];
                }
                pubkey_index[v1_pubkey[idx]] = validator_count + 1;
                addr_index[v1_addr[idx]] = validator_count + 1;
                v_addr[validator_count] = v1_addr[idx];
                v_pubkey[validator_count] = v1_pubkey[idx];
                v_ingress[validator_count] = v1_ingress[idx];
                v_egress[validator_count] = v1_egress[idx];
                v_added[validator_count] = env[BLOCK_NUMBER];
                validator_count += 1;
            }
        }
    } else {
        require owner == sender else Unauthorized;
        require cfg[SKIPPED] < cfg[V1_COUNT] else InvalidMigrationIndex;
        require idx + validator_count + 1 == cfg[V1_COUNT] - cfg[SKIPPED] else InvalidMigrationIndex;
        if v1_status[idx] == 1 {
            cfg[SKIPPED] += 1;
        } else if pubkey_index[v1_pubkey[idx]] >= 1 {
            cfg[SKIPPED] += 1;
        } else {
            require !addr_active[v1_addr[idx]] else AddressAlreadyHasValidator;
            require v1_status[idx] != 2 else NotIpPort;
            if v1_status[idx] <= 3 && ingress_holder[v1_ingress[idx]] != 0 {
                cfg[SKIPPED] += 1;
            } else {
                require validator_count < 18446744073709551615 else UnderOverflow;
                if v1_status[idx] <= 3 {
                    v_active_idx[validator_count] = active_count + 1;
                    v_live[validator_count] += 1;
                    ingress_holder[v1_ingress[idx]] = validator_count + 1;
                    addr_active[v1_addr[idx]] = true;
                    active_count += 1;
                } else {
                    v_deactivated[validator_count] = env[BLOCK_NUMBER];
                }
                pubkey_index[v1_pubkey[idx]] = validator_count + 1;
                addr_index[v1_addr[idx]] = validator_count + 1;
                v_addr[validator_count] = v1_addr[idx];
                v_pubkey[validator_count] = v1_pubkey[idx];
                v_ingress[validator_count] = v1_ingress[idx];
                v_egress[validator_count] = v1_egress[idx];
                v_added[validator_count] = env[BLOCK_NUMBER];
                validator_count += 1;
            }
        }
    }
}

op initialize_if_migrated(sender: address) {
    require !is_init else AlreadyInitialized;
    if owner == 0 {
        require v1_config[V1_COUNT] != 0 else EmptyV1ValidatorSet;
        require v1_owner == sender else Unauthorized;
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
    cfg[INIT_AT] = env[BLOCK_NUMBER];
    is_init = true;
}
