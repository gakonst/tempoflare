// gen0 must reject it (tests/gen0/run.sh): an each view's key field that
// is not an address; it was otherwise recaddr.tl's node record's cells as the record
// views' fields (record.tl's V1 validator record, keyed by address): an
// abi's returns rec G (G an address ghost) and a view rec .. each over the
// address vec, its key field the element; a bool field read as != 0.

ledger validator_config;
state at: address;
state owner: address;
state validators_array: map[u64] address;
state validator_count: u256;
state v_pubkey: map[address] bytes32;
state v_active: map[address] bool;
state v_index: map[address] u256;
state v_address: map[address] address;
state v_inbound: map[address] bytes32;
state v_outbound: map[address] bytes32;
const NO_ADDRESS: address = 0;
const NO_WORD: bytes32 = 0;
extern pre_t1: bool;
invariant count_bound: validator_count <= 18446744073709551615;
invariant index_bound[a: address]: v_index[a] <= 18446744073709551615;
op change_validator_status(sender: address, validator: address, active: u256) {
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
op change_validator_status_by_index(sender: address, index: u64, active: u256) {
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
op validators_of(validator: address) {
    at = validator;
}
op change_owner(sender: address, new_owner: address) {
    require owner == sender else Unauthorized;
    owner = new_owner;
}
node account np_a_vc;
node slot owner = 0 field 12 20 whole;
node slot validators_array = 1 vec field 12 20 whole once;
node slot validator_count = 1 checked 4;
node slot v_pubkey = 2;
node slot v_active = 2 word 1 field 31 1;
node slot v_index = 2 word 1 field 23 8;
node slot v_address = 2 word 1 field 3 20;
node slot v_inbound = 2 word 2 string;
node slot v_outbound = 2 word 3 string;
node pad 2 word 1 field 0 3 whole;
node record 2 vc_rload vc_rstore;
node probe change_validator_status;
node fork_before pre_t1 = T1;
node abi_group PA_VC else np_vc_rest;
node abi change_owner = 0xa6f9dae1 caller sender mut;
node abi change_validator_status = 0xa1b3f4a9 caller sender mut;
node abi change_validator_status_by_index = 0x5aa3d0e1 caller sender mut since T1;
node ghost at;
node abi validators_of = 0xfa52c7d8 returns rec at;
node view rec = 0xb7ab4db5 each validators_array validator_count key v_pubkey;
node revert Unauthorized = 0x82b42900;
node revert ValidatorNotFound = 0x580e542f;
