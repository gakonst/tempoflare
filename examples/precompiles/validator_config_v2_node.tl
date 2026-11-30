// Validator Config V2, node-bound (gen0): the selectors of Tempo's
// ValidatorConfigV2 (crates/precompiles/src/validator_config_v2/{mod,
// dispatch}.rs) that the node runs from this program, over the
// reference's real storage layout, every selector (node abi_group PA_VC2);
// node/pc_vc2.tl keeps the host steps and pc.tl's seam keeps the pre-T2
// empty contract (every call succeeds with empty output).
// examples/precompiles/validator_config_v2.tl is the model of the
// state-changing surface the oracle checks; this program binds storage,
// so its cells are the reference's fields (#[contract] ValidatorConfigV2):
//   slot 0 config (one packed word, big-endian byte indexes): owner
//          bytes 12..31, is_init byte 11, init_at_height bytes 3..10,
//          migration_skipped_count byte 2, v1_validator_count byte 1,
//          byte 0 unused
//   slot 1 validators: Vec<ValidatorRecord>, its length (the count)
//   slot 4 next_network_identity_rotation_epoch: u64
// Slice 1: the views owner(), isInitialized() (a nonzero byte is true),
// getInitializedAtHeight() (fields of slot 0, one metered SLOAD each), validatorCount() (the Vec's
// length, Panic(0x11) past u32) and getNextNetworkIdentityRotationEpoch()
// (a u64 read with from_word: Panic(0x11) above it); transferOwnership
// (mod.rs transfer_ownership: InvalidOwner for zero, then config.read(),
// require_init, require_owner, config.write with the new owner (the
// struct stored whole: a nonzero is_init byte stored back as 1), and
// OwnershipTransferred(old owner, which is the caller, new owner)) and
// setNetworkIdentityRotationEpoch (mod.rs: config.read(), require_init,
// require_owner, the epoch read and written, and
// NetworkIdentityRotationEpochSet(previous, next)).
// Slice 2, the record views: validatorByIndex (validator_count read, then
// the record; ValidatorNotFound at or past it), validatorByAddress and
// validatorByPublicKey (the 1-based address_to_index / pubkey_to_index
// word, Panic(0x11) past u64; ValidatorNotFound for 0), each the whole
// record read (mod.rs read_validator_at: its six words, a string's head
// then its data words) and returned as IValidatorConfigV2::Validator, and
// getActiveValidators (active_indices' length, then each entry, a 1-based
// record index, and its record), over
//   slot 1 validators: record i at keccak(1) + 6 i: +0 public_key, +1
//          validator_address bytes 12..31, +2 ingress, +3 egress (strings),
//          +4 fee_recipient bytes 12..31 | index bytes 4..11, +5
//          active_idx bytes 24..31 | added_at_height bytes 16..23 |
//          deactivated_at_height bytes 8..15
//   slot 2 address_to_index, slot 3 pubkey_to_index (1-based u64s)
//   slot 6 active_indices: Vec<u64> packed four to a slot
// Slice 3, the record's first write: setFeeRecipient(idx, feeRecipient)
// (mod.rs set_fee_recipient: get_active_validator, the count read and the
// record read whole, ValidatorNotFound at or past the count and
// ValidatorAlreadyDeactivated for a deactivated one; then config.read(),
// require_init and require_owner_or_validator; the record written whole
// with the new fee recipient (validators[idx].write(v)); and
// FeeRecipientUpdated(index, feeRecipient, caller)).
// Slice 4: transferValidatorOwnership(idx, newAddress) (mod.rs
// transfer_validator_ownership: get_active_validator, config.read(),
// require_init and require_owner_or_validator as setFeeRecipient; then
// require_new_address: InvalidValidatorAddress for zero, then addr_free
// (its address_to_index read and, when set, that record's
// deactivated_at_height read alone), AddressAlreadyHasValidator when it is
// active; address_to_index[old] deleted and [new] set to idx + 1; the record
// written whole with the new address (its slots apart from the map's, so
// the order of the stores does not change their gas);
// ValidatorOwnershipTransferred(index, old, new, caller)).
// Slice 5, string arguments: setIpAddresses(idx, ingress, egress) (mod.rs
// set_ip_addresses: get_active_validator, config.read(), require_init and
// require_owner_or_validator as setFeeRecipient; then, as the host step
// ip_step (node/pc_vc2.tl v2_ip_step), validate_endpoints(ingress, egress)
// (NotIpPort, NotIp and from T14 InvalidIp, each with its input and the
// parse error's message) and update_ingress_ip_tracking(the record's
// ingress, the new one) (IngressAlreadyExists(ingress), then
// active_ingress_ips[old] deleted and [new] set); the record written whole
// with the new strings; IpAddressesUpdated(index, ingress, egress, caller),
// a log of the host's (v2_ip_log)). Its two strings are ABI strings the
// host decodes (arg P string: a decode error, or from T11 invalid UTF-8,
// reverts empty before the static-call check; before T11 invalid UTF-8 is
// replaced).
// Slice 6: rotateValidator(idx, publicKey, ingress, egress, signature)
// (mod.rs rotate_validator: get_active_validator, config.read(),
// require_init and require_owner_or_validator as setFeeRecipient;
// require_new_pubkey: InvalidPublicKey for zero, PublicKeyAlreadyExists
// when pubkey_to_index (Panic(0x11) past u64) has it; then the host step
// rot_check (node/pc_vc2.tl v2_rot_check): validate_endpoints,
// require_unique_ingress, the ed25519 signature over the record's address
// and the new endpoints (InvalidSignatureFormat, InvalidSignature) and
// update_ingress_ip_tracking; the host step rot_push (v2_rot_push): the old
// identity pushed as a record deactivated at the block's height
// (validators.len() read, the record stored INIT at its end, the length
// written), pubkey_to_index[old key] set to it, and the record read again
// (validators[idx].read(), its gas: every write after the checks is
// apart from the others' slots, so their order leaves the gas as is);
// the record written whole with the new key, strings and added_at_height
// (the block's height, the input height); pubkey_to_index[new key] set to
// idx + 1; ValidatorRotated(index, deactivatedIndex, address, oldPublicKey,
// newPublicKey, ingress, egress, caller), the host's log (v2_rot_log)).
// Its strings are string arguments as setIpAddresses', its signature an
// ABI bytes argument (arg P bytes: checked with the others, kept by
// v2_sig_arg for the host step).
// Slice 7: addValidator(validatorAddress, publicKey, ingress, egress,
// feeRecipient, signature) (mod.rs add_validator: config.read(),
// require_init and require_owner; require_new_pubkey as rotateValidator's;
// require_new_address as transferValidatorOwnership's (InvalidValidator
// Address for zero, then addr_free); then the host step add_step
// (v2_add_step), given the address: validate_endpoints,
// require_unique_ingress, the ed25519 signature over the address, the
// endpoints and the fee recipient, active_ingress_ips[key] set, and
// append_validator (active_indices pushed, the record pushed INIT with
// added_at_height the block's, pubkey_to_index and address_to_index set to
// count + 1), its index the input add_index; ValidatorAdded(index, address,
// publicKey, ingress, egress, feeRecipient), the host's log (v2_add_log);
// the index returned as a uint64).
// Slice 8: deactivateValidator(idx) (mod.rs deactivate_validator:
// get_active_validator, then config.read() and require_owner_or_validator,
// with no require_init; the host step step, node/pc_vc2.tl v2_deact_step:
// active_ingress_ips[ingress_key(the record's ingress)] deleted, NotIpPort
// for a stored ingress that does not parse; then field writes (node fields:
// each field's word loaded and stored, the record not stored whole):
// deactivated_at_height set to the block's height, active_indices'
// swap-and-pop (its length read, then for a record not at the end the last
// entry moved into the record's position and that entry's record's
// active_idx set to it; the pop's length read, the last entry read and
// cleared, the length written) and active_idx cleared;
// ValidatorDeactivated(index, address)). The list and the moved record are
// keyed by the 1-based indexes they store (node slot .. base 1:
// active_indices by position, v_active_at by record), so the op keys them
// by those cells; its reads of active_count in the if are its condition's
// one read (the pop's), and out = active_count before it is the swap's.
// An empty list (the reference's len - 1 would wrap) is unsupported, as a
// 1-based index of 0 is.
// Slice 9: initializeIfMigrated() (mod.rs initialize_if_migrated:
// require_migration_owner, then the count, V1's DKG epoch and the config
// written initialized). The config is written twice when it has no owner:
// require_migration_owner writes a fresh one (V1's owner and count, the
// rest zero; node flush stores it at the owner's write) while the op goes
// on with the one it read, V1's owner and count in it, so the skipped
// count it checks and writes back is the read one (ghost out). V1's owner
// is an account cell (slot 0 of 0xcccc..00) and its validators_array
// length and next_full_dkg_ceremony a metered host input (v2_v1_word),
// Panic(0x11) past u32 and u64 as validator_count() and
// get_next_full_dkg_ceremony() read them.
// Slice 10: migrateValidator(idx) (mod.rs migrate_validator:
// require_migration_owner as initializeIfMigrated's, its config as read;
// validator_count read once; InvalidMigrationIndex unless idx is
// v1_count - (count + skipped) - 1, the next V1 index from the end; then
// the host step step, node/pc_vc2.tl v2_mig_step, given idx and the read
// skipped count (step = skipped * 2^64 + idx): V1's
// validators(validators_array(idx)) (Panic(0x32) past V1's array), the
// skips (a key that does not decode, an outbound that does not parse, a
// key pubkey_to_index has, an active V1 ingress already tracked: the
// SkippedValidatorMigration event and migration_skipped_count written as
// a field, the read count plus one, saturating), AddressAlreadyHasValidator
// for an address an active record holds, else append_validator (deactivated
// at the block's height for an inactive V1 record), the ingress tracked
// when active and ValidatorMigrated(index, address, publicKey)). Nothing
// after the step reverts, so the step emits its event itself.
ledger validator_config_v2_node;

const NO_ADDRESS: address = 0;
// Validator Config V1 (initializeIfMigrated's source) and its slots
const V1: address = 0xcccccccc00000000000000000000000000000000;
const V1_COUNT: u64 = 1;
const V1_DKG: u64 = 3;

state owner: address;
state is_init: u256;
state init_at_height: u256;
state skipped: u256;
state v1_count: u256;
state validator_count: u256;
state next_epoch: u256;
// the previous epoch, for the event, and a view's word (ghosts, not
// storage)
state prev_epoch: u256;
state out: u256;
state address_to_index: map[address] u256;
state pubkey_to_index: map[bytes32] u256;
// the record's fields (strings by their id), the tuple's in this order
state v_public_key: map[u64] bytes32;
state v_address: map[u64] address;
state v_ingress: map[u64] bytes32;
state v_egress: map[u64] bytes32;
state v_fee_recipient: map[u64] address;
state v_index: map[u64] u256;
state v_active_idx: map[u64] u256;
state v_added_at: map[u64] u256;
state v_deactivated_at: map[u64] u256;
state active_count: u256;
state active_indices: map[u64] u256;
// the record a view returns (a ghost)
state at: u256;
// transferValidatorOwnership's old address (a ghost, for its event)
state old_addr: address;
// require_new_address's lookup: the address has no active validator (its
// address_to_index, then that record's deactivated_at_height read alone,
// one SLOAD: a host input, as the record's own key is the op's)
extern addr_free: map[address] bool;
// The host steps (ghosts, node hook; each op's hooks its own): step, given
// an index, setIpAddresses' (the endpoints validated and the ingress
// tracked), rotateValidator's push of the old identity and
// deactivateValidator's (the ingress untracked); step_addr, given an
// address, rotateValidator's checks and addValidator's step
state step: u256;
state step_addr: address;
// the block's height (node input height u64: np_valconf2 sets it)
extern height: u256;
// the index addValidator's host step appended at (node input add_index
// u64: the step sets it)
extern add_index: u256;
// V1's owner (slot 0's address, node slot .. account) and its words (node
// input v1_word host v2_v1_word metered): validators_array's length (slot
// 1, Panic(0x11) past u32) and next_full_dkg_ceremony (slot 3, Panic(0x11)
// past u64)
extern v1_owner: map[address] address;
extern v1_word: map[u64] u256;
// the count and the skipped count are u32 and u8 (a checked read, a byte)
invariant validator_count_u32: validator_count <= 4294967295;
invariant skipped_u8: skipped <= 255;
// the list's entries and the records' active_idx are u64s (8-byte fields)
invariant entry_u64[k: u64]: active_indices[k] <= 18446744073709551615;
invariant active_idx_u64[k: u64]: v_active_idx[k] <= 18446744073709551615;
invariant active_count_u32: active_count <= 4294967295;

// Ledger properties (docs/PROPERTIES.md) on the program the node's module
// is generated from. validator_config_v2.tl's active_slots (sum(v_live) ==
// active_count) has no counterpart here (no live flag per record: the
// active list is active_indices, and add_validator's push and
// migrate_validator's record write are host steps), so what is stated is
// what the generated ops keep: the record count never shrinks, the active
// count never grows and stays within the record count, an initialized
// config stays initialized, and a registered public key stays registered.
invariant count_mono: old(validator_count) <= validator_count;
invariant active_down: active_count <= old(active_count);
invariant active_bound: active_count <= validator_count;
invariant init_once: is_init >= 1 when old(is_init) >= 1;
invariant pubkey_once[k: bytes32]: pubkey_to_index[k] >= 1 when old(pubkey_to_index[k]) >= 1;
// active_idx keyed by 1-based record index (node slot .. base 1): the
// record whose index the active list holds, written by field writes alone
state v_active_at: map[u64] u256;

// isInitialized(): the is_init byte as a bool (nonzero is true)
op is_initialized() {
    if is_init != 0 {
        out = 1;
    } else {
        out = 0;
    }
}

op transfer_ownership(sender: address, new_owner: address) {
    require new_owner != 0 else InvalidOwner;
    require is_init != 0 else NotInitialized;
    require owner == sender else Unauthorized;
    owner = new_owner;
    // config.write stores the struct whole: is_init, a bool, as 1
    is_init = 1;
}

op set_epoch(sender: address, epoch: u64) {
    require is_init != 0 else NotInitialized;
    require owner == sender else Unauthorized;
    prev_epoch = next_epoch;
    next_epoch = epoch;
}

op set_fee_recipient(sender: address, idx: u64, fee: address) {
    require idx < validator_count else ValidatorNotFound;
    require v_deactivated_at[idx] == 0 else ValidatorAlreadyDeactivated;
    require is_init != 0 else NotInitialized;
    if owner != sender {
        require v_address[idx] == sender else Unauthorized;
    }
    v_fee_recipient[idx] = fee;
}

op transfer_validator_ownership(sender: address, idx: u64, new_addr: address) {
    require idx < validator_count else ValidatorNotFound;
    require v_deactivated_at[idx] == 0 else ValidatorAlreadyDeactivated;
    require is_init != 0 else NotInitialized;
    if owner != sender {
        require v_address[idx] == sender else Unauthorized;
    }
    require new_addr != NO_ADDRESS else InvalidValidatorAddress;
    require addr_free[new_addr] else AddressAlreadyHasValidator;
    old_addr = v_address[idx];
    address_to_index[v_address[idx]] = 0;
    address_to_index[new_addr] = idx + 1;
    v_address[idx] = new_addr;
}

// ingress and egress: string arguments (their words stand for the
// strings, which the record's string cells take)
op set_ip_addresses(sender: address, idx: u64, ingress: bytes32, egress: bytes32) {
    require idx < validator_count else ValidatorNotFound;
    require v_deactivated_at[idx] == 0 else ValidatorAlreadyDeactivated;
    require is_init != 0 else NotInitialized;
    if owner != sender {
        require v_address[idx] == sender else Unauthorized;
    }
    step = idx;
    v_ingress[idx] = ingress;
    v_egress[idx] = egress;
}

// ingress and egress: string arguments as set_ip_addresses'; signature:
// an ABI bytes argument the host steps read
op rotate_validator(sender: address, idx: u64, public_key: bytes32, ingress: bytes32, egress: bytes32, signature: bytes32) {
    require idx < validator_count else ValidatorNotFound;
    require v_deactivated_at[idx] == 0 else ValidatorAlreadyDeactivated;
    require is_init != 0 else NotInitialized;
    if owner != sender {
        require v_address[idx] == sender else Unauthorized;
    }
    require public_key != 0 else InvalidPublicKey;
    require pubkey_to_index[public_key] == 0 else PublicKeyAlreadyExists;
    step_addr = v_address[idx];
    step = idx;
    v_public_key[idx] = public_key;
    v_ingress[idx] = ingress;
    v_egress[idx] = egress;
    v_added_at[idx] = height;
    pubkey_to_index[public_key] = idx + 1;
}

// ingress and egress: string arguments as set_ip_addresses'; signature:
// an ABI bytes argument the host step reads
op add_validator(sender: address, addr: address, public_key: bytes32, ingress: bytes32, egress: bytes32, fee: address, signature: bytes32) {
    require is_init != 0 else NotInitialized;
    require owner == sender else Unauthorized;
    require public_key != 0 else InvalidPublicKey;
    require pubkey_to_index[public_key] == 0 else PublicKeyAlreadyExists;
    require addr != NO_ADDRESS else InvalidValidatorAddress;
    require addr_free[addr] else AddressAlreadyHasValidator;
    step_addr = addr;
    out = add_index;
}

// deactivateValidator(idx) (mod.rs deactivate_validator): the record read
// whole (get_active_validator), then field writes (node fields), the
// list's and records' keys their stored 1-based indexes (base 1)
op deactivate_validator(sender: address, idx: u64) rollback {
    require idx < validator_count else ValidatorNotFound;
    require v_deactivated_at[idx] == 0 else ValidatorAlreadyDeactivated;
    if owner != sender {
        require v_address[idx] == sender else Unauthorized;
    }
    old_addr = v_address[idx];
    step = idx;
    v_deactivated_at[idx] = height;
    // the swap's active_indices.len(); the if's read of it is the pop's
    out = active_count;
    if active_count != v_active_idx[idx] {
        require active_count > 0 else ListEmpty;
        // validators[moved - 1].active_idx = active_idx, where moved is the
        // last entry; active_indices[active_idx - 1] = moved
        v_active_at[active_indices[active_count]] = v_active_idx[idx];
        active_indices[v_active_idx[idx]] = active_indices[active_count];
        active_indices[active_count] = 0;
        active_count = active_count - 1;
    } else {
        require active_count > 0 else ListEmpty;
        // the pop's read of the last entry
        prev_epoch = active_indices[active_count];
        active_indices[active_count] = 0;
        active_count = active_count - 1;
    }
    v_active_idx[idx] = 0;
}

// initializeIfMigrated() (mod.rs initialize_if_migrated):
// require_migration_owner (config.read(), require_not_init; with no owner
// V1's owner and validator_count, EmptyV1ValidatorSet for none, and a
// fresh config written then, node flush; require_owner), over the config
// as read with V1's owner and count (out keeps its skipped count, which
// the fresh one zeroes, for the count and the last write);
// MigrationNotComplete unless V1's count is reached (the records plus the
// skipped ones); V1's next_full_dkg_ceremony written as the epoch; the
// config written initialized at the block's height; Initialized(height)
op initialize_if_migrated(sender: address) rollback {
    require is_init == 0 else AlreadyInitialized;
    out = skipped;
    if owner == NO_ADDRESS {
        old_addr = v1_owner[V1];
        at = v1_word[V1_COUNT];
        require at != 0 else EmptyV1ValidatorSet;
        v1_count = at;
        is_init = 0;
        init_at_height = 0;
        skipped = 0;
        owner = old_addr;
    }
    require owner == sender else Unauthorized;
    require v1_count != 0 else MigrationNotComplete;
    require validator_count + out >= v1_count else MigrationNotComplete;
    next_epoch = v1_word[V1_DKG];
    skipped = out;
    init_at_height = height;
    is_init = 1;
    out = height;
}

// migrateValidator(idx) (mod.rs migrate_validator): require_migration_owner
// as initialize_if_migrated's, then the index check over the config as read
// (out keeps its skipped count) and validator_count read once (total); the
// rest is the host step (step: idx, and the read skipped count above 2^64)
op migrate_validator(sender: address, idx: u64) rollback {
    require is_init == 0 else AlreadyInitialized;
    out = skipped;
    if owner == NO_ADDRESS {
        old_addr = v1_owner[V1];
        at = v1_word[V1_COUNT];
        require at != 0 else EmptyV1ValidatorSet;
        v1_count = at;
        is_init = 0;
        init_at_height = 0;
        skipped = 0;
        owner = old_addr;
    }
    require owner == sender else Unauthorized;
    let total = validator_count + out;
    require total < v1_count else InvalidMigrationIndex;
    require idx == v1_count - total - 1 else InvalidMigrationIndex;
    step = out * 18446744073709551616 + idx;
}

op validator_by_index(index: u64) {
    require index < validator_count else ValidatorNotFound;
    at = index;
}

op validator_by_address(addr: address) {
    let idx1 = address_to_index[addr];
    require idx1 > 0 else ValidatorNotFound;
    at = idx1 - 1;
}

op validator_by_public_key(key: bytes32) {
    let idx1 = pubkey_to_index[key];
    require idx1 > 0 else ValidatorNotFound;
    at = idx1 - 1;
}

node checked;
node account np_a_vc2;
node slot owner = 0 field 12 20;
node slot is_init = 0 field 11 1;
node slot init_at_height = 0 field 3 8;
node slot skipped = 0 field 2 1;
node slot v1_count = 0 field 1 1;
node pad 0 field 0 1 whole;
node slot validator_count = 1 checked 4;
node slot next_epoch = 4 checked 8;
node ghost prev_epoch;
node abi_group PA_VC2;
node view owner = 0x8da5cb5b;
node ghost out;
node abi is_initialized = 0x392e53cd returns out word;
node view init_at_height = 0xf926b083;
node view validator_count = 0x0f43a677;
node view next_epoch = 0x42739f79;
node abi transfer_ownership = 0xf2fde38b caller sender mut;
node event transfer_ownership = 0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0 (sender, new_owner);
node abi set_epoch = 0xcb8425d2 caller sender mut;
node event set_epoch = 0x713bea732fe97c115b54c1b99ac96d7439806000ff4970322cc60f240180e3d0 (prev_epoch, epoch);
node slot address_to_index = 2 checked 8;
node slot pubkey_to_index = 3 checked 8;
node slot v_public_key = 1 rec 6 word 0;
node slot v_address = 1 rec 6 word 1 field 12 20;
node slot v_ingress = 1 rec 6 word 2 string;
node slot v_egress = 1 rec 6 word 3 string;
node slot v_fee_recipient = 1 rec 6 word 4 field 12 20;
node slot v_index = 1 rec 6 word 4 field 4 8;
node slot v_active_idx = 1 rec 6 word 5 field 24 8 hidden;
node slot v_added_at = 1 rec 6 word 5 field 16 8;
node slot v_deactivated_at = 1 rec 6 word 5 field 8 8;
node slot v_active_at = 1 rec 6 word 5 field 24 8 base 1;
node slot active_count = 6 checked 4;
node slot active_indices = 6 packed 8 base 1;
node ghost at;
node ghost old_addr;
node input addr_free host v2_addr_free_in metered;
node abi validator_by_index = 0xecb14a34 returns rec at;
node abi validator_by_address = 0x1a6dda94 returns rec at;
node abi validator_by_public_key = 0x1b425d5e returns rec at;
node view rec = 0x9de70258 each active_indices active_count;
node revert ValidatorNotFound = 0x580e542f;
node revert ValidatorAlreadyDeactivated = 0xfb1ba7c3;
node revert InvalidValidatorAddress = 0x713ce511;
node revert AddressAlreadyHasValidator = 0x77a6ca7e;
node abi transfer_validator_ownership = 0x9e38a5f1 caller sender mut;
node event transfer_validator_ownership = 0x424eaa11c8177b4916856bb34ad6fb8843c76b6c3a3ef340925dc733e3203fac (idx, old_addr, new_addr) sender;
node abi set_fee_recipient = 0x572e4068 caller sender mut;
node event set_fee_recipient = 0x22b6921469e5c41d4013782fda1738d3f501be71802a08377c25987f0a2a68c0 (idx) fee sender;
node revert InvalidOwner = 0x49e27cff;
node revert NotInitialized = 0x87138d5c;
node revert Unauthorized = 0x82b42900;
node ghost step;
node ghost step_addr;
node hook set_ip_addresses step host v2_ip_step;
node emit set_ip_addresses host v2_ip_log;
node abi set_ip_addresses = 0x55f25dc6 caller sender mut arg ingress string v2_str_arg arg egress string v2_str_arg;
node input height u64;
node hook rotate_validator step_addr host v2_rot_check;
node hook rotate_validator step host v2_rot_push;
node emit rotate_validator host v2_rot_log;
node abi rotate_validator = 0x82f20dbe caller sender mut arg ingress string v2_str_arg arg egress string v2_str_arg arg signature bytes v2_sig_arg;
node revert InvalidPublicKey = 0xa2d0fee8;
node revert PublicKeyAlreadyExists = 0xbfa96094;
node input add_index u64;
node hook add_validator step_addr host v2_add_step;
node emit add_validator host v2_add_log;
node abi add_validator = 0x6dcf616a caller sender mut arg ingress string v2_str_arg arg egress string v2_str_arg arg signature bytes v2_sig_arg returns out;
node hook deactivate_validator step host v2_deact_step;
node fields deactivate_validator;
node abi deactivate_validator = 0x8f289544 caller sender mut;
node event deactivate_validator = 0x67d2695de7744d47781e04f4e6e3c98540bd3efdf5eba283c32734701cf0d240 (idx, old_addr);
node revert ListEmpty = unsupported 150;
node slot v1_owner = 0 field 12 20 account;
node input v1_word host v2_v1_word metered;
node flush initialize_if_migrated owner;
node abi initialize_if_migrated = 0x2f88bb4f caller sender mut;
node event initialize_if_migrated = 0xc7f505b2f371ae2175ee4913f4499e1f2633a7b5936321eed1cdaeb6115181d2 () out;
node revert AlreadyInitialized = 0x0dc149f0;
node revert EmptyV1ValidatorSet = 0x77c218dd;
node revert MigrationNotComplete = 0xcf45835b;
node hook migrate_validator step host v2_mig_step;
node flush migrate_validator owner;
node abi migrate_validator = 0xc8e73200 caller sender mut;
node revert InvalidMigrationIndex = 0x34e4bb70;
