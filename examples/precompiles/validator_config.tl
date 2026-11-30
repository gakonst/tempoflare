// Validator Config (V1) as a tl-ledger program: the state-changing surface of
// Tempo's reference node, crates/precompiles/src/validator_config/mod.rs and
// dispatch.rs in tempoxyz/tempo, with its state laid out as the reference
// stores it (and as src-tl/node/pc_vc.tl reads and writes it), so a twin can
// bind each state to its slot.
//
// Ops, each mirroring the reference function's checks, reads and writes in
// their order:
//   initialize                         mod.rs:ValidatorConfig::initialize (genesis)
//   add_validator                      mod.rs:add_validator
//   update_validator                   mod.rs:update_validator
//   change_validator_status            mod.rs:change_validator_status
//   change_validator_status_by_index   mod.rs:change_validator_status_by_index
//                                      (dispatch.rs: since T1)
//   change_owner                       mod.rs:change_owner
//   set_next_full_dkg_ceremony         mod.rs:set_next_full_dkg_ceremony
//   validators_of                      mod.rs:validators (a view: the
//                                      record at the address, read whole;
//                                      the node's getValidators reads each
//                                      validators_array element's record,
//                                      its validatorAddress the element)
//
// Conventions (as in tip20.tl): a parameter named sender is msg.sender;
// events are not state (V1 emits none); error names are IValidatorConfig's.
//
// Layout (#[contract] ValidatorConfig, one state per stored field):
//   owner              slot 0
//   validators_array   slot 1, Vec<Address>: validator_count is its length
//                      (slot 1), validators_array[i] its element i (slot
//                      keccak(1) + i)
//   validators         slot 2, Mapping<Address, Validator>: the record of a
//                      at b = keccak(pad(a) . 2), four slots, one state per
//                      field, keyed by the mapping key:
//                        v_pubkey[a]   b + 0  public_key (zero: no record)
//                        v_active[a]   b + 1  byte 31
//                        v_index[a]    b + 1  bytes 23..30
//                        v_address[a]  b + 1  bytes 3..22
//                        v_inbound[a]  b + 2  inbound_address (a string)
//                        v_outbound[a] b + 3  outbound_address (a string)
//   next_dkg_ceremony  slot 3
// tl-ledger has no strings: v_inbound / v_outbound hold a string's id, the
// oracle's keccak256 of its bytes with the empty string (what a cleared slot
// reads as) id 0. The reference writes and deletes a record whole; so does
// every op here, writing each of its six fields (an unchanged field is
// written its own value), and a rotation deletes the old record by zeroing
// all six.
//
// Externs (what tl-ledger cannot compute):
//   - ip_port_invalid[s]: the reference's ensure_address_is_ip_port refuses
//     the string with id s (SocketAddr parsing). One verdict per string: the
//     same check gives NotHostPort for inboundAddress and NotIpPort for
//     outboundAddress.
//   - pre_t1: the block's fork is before T1, where dispatch does not know
//     changeValidatorStatusByIndex (UnknownFunctionSelector).
//
// add_validator's 'validator_count < 2^64 - 1 else UnderOverflow' keeps the
// Vec length a u64 (unreachable: the reference's push and the node's length
// word fail long before), which count_bound needs.
//
// Left out, below this program's abstraction (the twin's codec, not its
// state): the strings' bytes and their long-form data slots (keccak(b + 2)
// + i; from T5 a store loads the old head first and zeroes a longer old
// tail), the packed group's bytes 0..2 (kept before T4, zeroed from T4;
// always zero here), calldata decoding (an invalid UTF-8 string is
// from_utf8_lossy before T11 and a decode error from T11; uint64 and bool
// words are checked from T11), and the pre-T2 Debug formatting of the
// NotHostPort / NotIpPort messages (same variants).

ledger validator_config;

state owner: address;
state validators_array: map[u64] address;
state validator_count: u256;
state v_pubkey: map[address] bytes32;
state v_active: map[address] bool;
state v_index: map[address] u256;
state v_address: map[address] address;
state v_inbound: map[address] bytes32;
state v_outbound: map[address] bytes32;
state next_dkg_ceremony: u256;
// the address whose record a view returns (a ghost)
state at: address;

const NO_ADDRESS: address = 0;
const NO_WORD: bytes32 = 0;

extern pre_t1: bool;
extern ip_port_invalid: map[bytes32] bool;

invariant count_bound: validator_count <= 18446744073709551615;
invariant index_bound[a: address]: v_index[a] <= 18446744073709551615;
invariant epoch_bound: next_dkg_ceremony <= 18446744073709551615;
// Step invariants (docs/PROPERTIES.md): hold across every op.
invariant count_mono: old(validator_count) <= validator_count;

guard owner_only: owner == sender before validator_count, next_dkg_ceremony;

// Genesis: the node calls initialize(owner) once (no checks, as there).
op initialize(new_owner: address)
    modifies owner
    ensures owner == new_owner
{
    owner = new_owner;
}

// The record at index validator_count, then the push (element, length).
// Properties (docs/PROPERTIES.md), from add_validator: the owner writes a
// new record (nonzero key, none there before, both addresses valid) whole at
// index count, and pushes its address; nothing else changes. Reads charged:
// the owner, the record's key (validator_exists), the array length.
op add_validator(sender: address, new_validator: address, public_key: bytes32, inbound: bytes32, outbound: bytes32, active: u256)
    modifies v_pubkey[new_validator], v_active[new_validator], v_index[new_validator], v_address[new_validator], v_inbound[new_validator], v_outbound[new_validator], validators_array, validator_count
    ensures v_pubkey[new_validator] == public_key && v_index[new_validator] == old(validator_count) && v_address[new_validator] == new_validator
    ensures v_inbound[new_validator] == inbound && v_outbound[new_validator] == outbound
    ensures v_active[new_validator] when active >= 1
    ensures !v_active[new_validator] when active == 0
    ensures validator_count == old(validator_count) + 1
    ensures owner == sender && old(v_pubkey[new_validator]) == 0
    ensures !ip_port_invalid[inbound] && !ip_port_invalid[outbound]
    ensures 0 == 1 when public_key == 0
    ensures read(owner) && read(v_pubkey[new_validator]) && read(validator_count)
{
    require public_key != 0 else InvalidPublicKey;
    require owner == sender else Unauthorized;
    require v_pubkey[new_validator] == 0 else ValidatorAlreadyExists;
    require !ip_port_invalid[inbound] else NotHostPort;
    require !ip_port_invalid[outbound] else NotIpPort;
    require validator_count < 18446744073709551615 else UnderOverflow;
    v_pubkey[new_validator] = public_key;
    if active == 0 {
        v_active[new_validator] = false;
    } else {
        v_active[new_validator] = true;
    }
    v_index[new_validator] = validator_count;
    v_address[new_validator] = new_validator;
    v_inbound[new_validator] = inbound;
    v_outbound[new_validator] = outbound;
    validators_array[validator_count] = new_validator;
    validator_count += 1;
}

// A validator updates its own record. Rotating to a new address points
// validators_array[index] at it and deletes the old record before the
// address checks (a revert undoes both); the new record keeps the old one's
// index and active flag. The two rotation branches differ only in the
// active flag they carry over.
// Properties, from update_validator: only an existing validator (sender)
// updates, with a nonzero key and valid addresses. In place: key, index,
// address (itself) and strings rewritten, active kept. Rotating: the new
// address must be free, the array slot at the old index names it, the old
// record is deleted whole and the new one keeps the old index and active
// flag. The validator count never changes.
op update_validator(sender: address, new_validator: address, public_key: bytes32, inbound: bytes32, outbound: bytes32) rollback
    modifies v_pubkey[sender], v_active[sender], v_index[sender], v_address[sender], v_inbound[sender], v_outbound[sender], v_pubkey[new_validator], v_active[new_validator], v_index[new_validator], v_address[new_validator], v_inbound[new_validator], v_outbound[new_validator], validators_array
    ensures 0 == 1 when public_key == 0
    ensures 0 == 1 when v_pubkey[sender] == 0
    ensures !ip_port_invalid[inbound] && !ip_port_invalid[outbound]
    ensures v_pubkey[new_validator] == public_key && v_index[new_validator] == old(v_index[sender]) && v_address[new_validator] == new_validator
    ensures v_inbound[new_validator] == inbound && v_outbound[new_validator] == outbound
    ensures v_active[new_validator] when old(v_active[sender])
    ensures !v_active[new_validator] when !old(v_active[sender])
    ensures old(v_pubkey[new_validator]) == 0 when new_validator != sender
    ensures v_pubkey[sender] == 0 && !v_active[sender] && v_index[sender] == 0 && v_address[sender] == NO_ADDRESS when new_validator != sender
    ensures v_inbound[sender] == 0 && v_outbound[sender] == 0 when new_validator != sender
    ensures validator_count == old(validator_count)
    ensures read(v_pubkey[sender]) && read(v_index[sender])
{
    require public_key != 0 else InvalidPublicKey;
    require v_pubkey[sender] != 0 else ValidatorNotFound;
    let idx = v_index[sender];
    if new_validator != sender {
        require v_pubkey[new_validator] == 0 else ValidatorAlreadyExists;
        validators_array[v_index[sender]] = new_validator;
        if v_active[sender] {
            v_pubkey[sender] = NO_WORD;
            v_active[sender] = false;
            v_index[sender] = 0;
            v_address[sender] = NO_ADDRESS;
            v_inbound[sender] = NO_WORD;
            v_outbound[sender] = NO_WORD;
            require !ip_port_invalid[inbound] else NotHostPort;
            require !ip_port_invalid[outbound] else NotIpPort;
            v_pubkey[new_validator] = public_key;
            v_active[new_validator] = true;
            v_index[new_validator] = idx;
            v_address[new_validator] = new_validator;
            v_inbound[new_validator] = inbound;
            v_outbound[new_validator] = outbound;
        } else {
            v_pubkey[sender] = NO_WORD;
            v_active[sender] = false;
            v_index[sender] = 0;
            v_address[sender] = NO_ADDRESS;
            v_inbound[sender] = NO_WORD;
            v_outbound[sender] = NO_WORD;
            require !ip_port_invalid[inbound] else NotHostPort;
            require !ip_port_invalid[outbound] else NotIpPort;
            v_pubkey[new_validator] = public_key;
            v_active[new_validator] = false;
            v_index[new_validator] = idx;
            v_address[new_validator] = new_validator;
            v_inbound[new_validator] = inbound;
            v_outbound[new_validator] = outbound;
        }
    } else {
        require !ip_port_invalid[inbound] else NotHostPort;
        require !ip_port_invalid[outbound] else NotIpPort;
        v_pubkey[sender] = public_key;
        v_index[sender] = idx;
        v_address[sender] = sender;
        v_inbound[sender] = inbound;
        v_outbound[sender] = outbound;
    }
}

// The record read, then written back whole with the new active flag.
// Properties, from change_validator_status: the owner flips an existing
// record's active flag; every other field is written back unchanged.
op change_validator_status(sender: address, validator: address, active: u256)
    modifies v_active[validator]
    ensures v_active[validator] when active >= 1
    ensures !v_active[validator] when active == 0
    ensures owner == sender
    ensures 0 == 1 when v_pubkey[validator] == 0
    ensures read(owner) && read(v_pubkey[validator])
{
    require owner == sender else Unauthorized;
    require v_pubkey[validator] != 0 else ValidatorNotFound;
    v_pubkey[validator] = v_pubkey[validator];
    if active == 0 {
        v_active[validator] = false;
    } else {
        v_active[validator] = true;
    }
    v_index[validator] = v_index[validator];
    v_address[validator] = v_address[validator];
    v_inbound[validator] = v_inbound[validator];
    v_outbound[validator] = v_outbound[validator];
}

// No existence check: the element at index names a record (validators_array
// holds only live addresses), read and written back whole as above.
// Properties, from change_validator_status_by_index (T1+): the owner flips
// the active flag of the record the array names at an in-bounds index.
op change_validator_status_by_index(sender: address, index: u64, active: u256)
    modifies v_active
    ensures v_active[validators_array[index]] when active >= 1
    ensures !v_active[validators_array[index]] when active == 0
    ensures !pre_t1 && owner == sender && index < validator_count
    ensures read(owner) && read(validator_count) && read(validators_array[index])
{
    require !pre_t1 else UnknownFunctionSelector;
    require owner == sender else Unauthorized;
    require index < validator_count else ValidatorNotFound;
    v_pubkey[validators_array[index]] = v_pubkey[validators_array[index]];
    if active == 0 {
        v_active[validators_array[index]] = false;
    } else {
        v_active[validators_array[index]] = true;
    }
    v_index[validators_array[index]] = v_index[validators_array[index]];
    v_address[validators_array[index]] = v_address[validators_array[index]];
    v_inbound[validators_array[index]] = v_inbound[validators_array[index]];
    v_outbound[validators_array[index]] = v_outbound[validators_array[index]];
}

op change_owner(sender: address, new_owner: address)
    modifies owner
    ensures owner == new_owner && old(owner) == sender
    ensures read(owner)
{
    require owner == sender else Unauthorized;
    owner = new_owner;
}

op set_next_full_dkg_ceremony(sender: address, epoch: u64)
    modifies next_dkg_ceremony
    ensures next_dkg_ceremony == epoch && owner == sender
    ensures read(owner)
{
    require owner == sender else Unauthorized;
    next_dkg_ceremony = epoch;
}

// The node's binding (gen0, src-tl/node/pc_lg_validator_config.tl), for
// every selector (node abi_group PA_VC). validators_array is a vec
// cell (element i at keccak(1) + i) whose length validator_count binds at
// slot 1, read as the reference's u32 Vec length (Panic(0x11) past it).
// owner and the elements are addresses alone in their words (field 12 20
// whole: read as their low 20 bytes, written whole with no group load);
// next_dkg_ceremony a checked u64. The record is the mapping at slot 2, its
// fields at their word offsets, its strings' head words copied whole or
// written addValidator's string arguments (their markers: vc_rstore stores
// the arguments' bytes). addValidator's calldata is (address, bytes32,
// bool, string, string): active is word 2. ip_port_invalid is the host's
// SocketAddr parse of the argument a marker names (vc_ip_bad), and
// NotHostPort / NotIpPort carry (field, input, message) strings the host
// builds (vc_rev_inbound, vc_rev_outbound). validator_count is once: a
// call reads it once and keeps it until it writes a cell outside the
// record (addValidator's count, then the push's own len() after the
// element's write). updateValidator reads two records (the caller's,
// kept, and a rotation's new address, loaded by its existence check) and
// is a probe (validator_exists loads the caller's record before the op
// loads it again); a rotation zeroes every field of the caller's record,
// which deletes it there (delete vc_rdel: Validator::delete, before the
// address checks, as the reference), and the new record is stored whole
// at the op's end.
op validators_of(validator: address) {
    at = validator;
}

node checked;
node account np_a_vc;
node slot owner = 0 field 12 20 whole;
node slot validators_array = 1 vec field 12 20 whole once;
node slot validator_count = 1 checked 4 once;
node slot v_pubkey = 2;
node slot v_active = 2 word 1 field 31 1;
node slot v_index = 2 word 1 field 23 8;
node slot v_address = 2 word 1 field 3 20;
node slot v_inbound = 2 word 2 string;
node slot v_outbound = 2 word 3 string;
node slot next_dkg_ceremony = 3 checked 8;
node pad 2 word 1 field 0 3 whole;
node record 2 vc_rload vc_rstore delete vc_rdel;
node probe change_validator_status;
node probe update_validator;
node input ip_port_invalid host vc_ip_bad;
node fork_before pre_t1 = T1;
node abi_group PA_VC;
node abi change_owner = 0xa6f9dae1 caller sender mut;
node abi set_next_full_dkg_ceremony = 0xc3576d46 caller sender mut;
node abi change_validator_status = 0xa1b3f4a9 caller sender mut;
node abi change_validator_status_by_index = 0x5aa3d0e1 caller sender mut since T1;
node view owner = 0x8da5cb5b;
node view next_dkg_ceremony = 0x281a69ec;
node view validator_count = 0x0f43a677;
node view validators_array = 0x031fadbd;
node ghost at;
node abi validators_of = 0xfa52c7d8 returns rec at;
node view rec = 0xb7ab4db5 each validators_array validator_count key v_address;
node revert Unauthorized = 0x82b42900;
node revert ValidatorNotFound = 0x580e542f;
node revert InvalidPublicKey = 0xa2d0fee8;
node revert ValidatorAlreadyExists = 0x8d09a73e;
node revert NotHostPort = host vc_rev_inbound;
node revert NotIpPort = host vc_rev_outbound;
node abi add_validator = 0xffb4822e caller sender mut arg active bool arg active word 2 arg inbound string vc_str_arg arg inbound word 3 arg outbound string vc_str_arg arg outbound word 4;
node abi update_validator = 0x09970c76 caller sender mut arg inbound string vc_str_arg arg outbound string vc_str_arg;
