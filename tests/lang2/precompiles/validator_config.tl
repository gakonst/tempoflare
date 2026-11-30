// Validator Config (V1) as a tl-ledger program: the state-changing surface of
// Tempo's reference node, crates/precompiles/src/validator_config/mod.rs in
// tempoxyz/tempo at 18679029 (latest fork, so the T2+ error formatting and
// the T1+ changeValidatorStatusByIndex apply).
//
// Ops, each mirroring the reference function's checks in its order:
//   initialize                         mod.rs:ValidatorConfig::initialize (genesis)
//   add_validator                      mod.rs:add_validator
//   update_validator                   mod.rs:update_validator
//   change_validator_status            mod.rs:change_validator_status
//   change_validator_status_by_index   mod.rs:change_validator_status_by_index
//   change_owner                       mod.rs:change_owner
//   set_next_full_dkg_ceremony         mod.rs:set_next_full_dkg_ceremony
//
// Conventions (as in tip20.tl): a parameter named sender is msg.sender;
// events are not state; error names are IValidatorConfig's.
//
// Layout. The reference keeps validators: Mapping<Address, Validator> and an
// append-only validators_array: Vec<Address>. A record never moves index (a
// rotation rewrites validators_array[index] to the new address and copies the
// record), so here each record's fields are keyed by its index (u64), and the
// address side keeps only what is keyed by address:
//   - registered[a] is 1 while a's public key is non-zero (validator_exists),
//     else 0, and sum(registered) == validator_count: every add and rotation
//     keeps the number of live addresses equal to the array's length; the
//     keyed invariant one[a] keeps each entry 0 or 1 (so dropping
//     add_validator's ValidatorAlreadyExists check is caught);
//   - index_of[a] is the record's index (Validator.index), a u64 (keyed
//     invariant index_u64[a]), used directly as the record's key
//     (v_pubkey[index_of[sender]]: a lang2 KEY_NODE);
//   - v_pubkey / v_addrs / v_active by index: the Ed25519 key, the hash of the
//     (inboundAddress, outboundAddress) strings (opaque; only the reference's
//     ensure_address_is_ip_port verdicts on them matter, and those are extern),
//     and the active flag;
//   - validators_array[i] (an address value) is stored: the inverse of
//     index_of for every registered address.
// Owner: the owner address scalar, compared with the caller as the reference
// does (check_owner); before initialize it is the zero address, as there.
//
// A new record's slot is keyed by validator_count itself; an existing record
// is keyed by index_of[a] (no witness). add_validator's 'validator_count <
// 2^64 - 1 else UnderOverflow' keeps the Vec length a u64 (unreachable in
// practice: the reference's push would fail long before).
//
// Left out: the strings themselves (event and view data only; their hash is
// the record's v_addrs), the record's validator_address field (it equals the
// mapping key), the Vec length's own bound (validator_count <= 2^64 is proved
// from the u64 witness), and the pre-T2 Debug formatting of NotHostPort /
// NotIpPort messages (same variants).
//
// lang2 version (docs/ARCHITECTURE.md): address-valued map, map cells as keys, keyed
// invariants; checked by the tl0 tlc built from lane/lang2 once its check.tl
// lands. examples/precompiles/validator_config.tl is the version the frozen
// Rust tlc checks (with idx WITNESS parameters).

ledger validator_config;

state owner: address;
state next_dkg_ceremony: u256;

state validator_count: u256;
state registered: map[address] u256;
state index_of: map[address] u256;
state v_pubkey: map[u64] bytes32;
state v_addrs: map[u64] bytes32;
state v_active: map[u64] bool;
state validators_array: map[u64] address;

// ensure_address_is_ip_port on inboundAddress / outboundAddress, by the hash
// of the (inbound, outbound) pair.
extern inbound_invalid: map[bytes32] bool;
extern outbound_invalid: map[bytes32] bool;

invariant slots: sum(registered) == validator_count;
invariant count_bound: validator_count <= 18446744073709551615;
invariant one[a: address]: registered[a] <= 1;
invariant index_u64[a: address]: index_of[a] <= 18446744073709551615;
invariant epoch_bound: next_dkg_ceremony <= 18446744073709551615;

guard owner_only: owner == sender before next_dkg_ceremony, validator_count, v_active;

// Genesis: the node calls initialize(owner) once (no checks, as there).
op initialize(new_owner: address) {
    owner = new_owner;
}

op add_validator(sender: address, new_validator: address, public_key: bytes32, addrs: bytes32, active: u256) {
    require public_key != 0 else InvalidPublicKey;
    require owner == sender else Unauthorized;
    require registered[new_validator] == 0 else ValidatorAlreadyExists;
    require !inbound_invalid[addrs] else NotHostPort;
    require !outbound_invalid[addrs] else NotIpPort;
    require validator_count < 18446744073709551615 else UnderOverflow;
    registered[new_validator] += 1;
    index_of[new_validator] = validator_count;
    validators_array[validator_count] = new_validator;
    v_pubkey[validator_count] = public_key;
    v_addrs[validator_count] = addrs;
    if active == 0 {
        v_active[validator_count] = false;
    } else {
        v_active[validator_count] = true;
    }
    validator_count += 1;
}

// A validator updates its own record, optionally rotating to a new address
// (the record keeps its index and active flag).
op update_validator(sender: address, new_validator: address, public_key: bytes32, addrs: bytes32) {
    require public_key != 0 else InvalidPublicKey;
    require registered[sender] >= 1 else ValidatorNotFound;
    if new_validator != sender {
        require registered[new_validator] == 0 else ValidatorAlreadyExists;
        require !inbound_invalid[addrs] else NotHostPort;
        require !outbound_invalid[addrs] else NotIpPort;
        // Record writes first: index_of[sender] is read as their key.
        validators_array[index_of[sender]] = new_validator;
        v_pubkey[index_of[sender]] = public_key;
        v_addrs[index_of[sender]] = addrs;
        registered[sender] -= 1;
        registered[new_validator] += 1;
        index_of[new_validator] = index_of[sender];
        index_of[sender] = 0;
    } else {
        require !inbound_invalid[addrs] else NotHostPort;
        require !outbound_invalid[addrs] else NotIpPort;
        v_pubkey[index_of[sender]] = public_key;
        v_addrs[index_of[sender]] = addrs;
    }
}

op change_validator_status(sender: address, validator: address, active: u256) {
    require owner == sender else Unauthorized;
    require registered[validator] >= 1 else ValidatorNotFound;
    if active == 0 {
        v_active[index_of[validator]] = false;
    } else {
        v_active[index_of[validator]] = true;
    }
}

op change_validator_status_by_index(sender: address, index: u64, active: u256) {
    require owner == sender else Unauthorized;
    require index < validator_count else ValidatorNotFound;
    if active == 0 {
        v_active[index] = false;
    } else {
        v_active[index] = true;
    }
}

op change_owner(sender: address, new_owner: address) {
    require owner == sender else Unauthorized;
    owner = new_owner;
}

op set_next_full_dkg_ceremony(sender: address, epoch: u64) {
    require owner == sender else Unauthorized;
    next_dkg_ceremony = epoch;
}
