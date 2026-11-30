// gen0 must accept (tests/gen0/run.sh): a node record's op with string
// arguments (V1's addValidator, examples/precompiles/validator_config.tl):
// their markers written to the record's string cells and keying a host
// input, reverts whose data a host builds, and parameters read from
// calldata words apart from their order (arg P word N).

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
const NO_ADDRESS: address = 0;
const NO_WORD: bytes32 = 0;
extern pre_t1: bool;
extern ip_port_invalid: map[bytes32] bool;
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
op add_validator(sender: address, new_validator: address, public_key: bytes32, inbound: bytes32, outbound: bytes32, active: u256) {
    require public_key != 0 else InvalidPublicKey;
    require owner == sender else Unauthorized;
    require v_pubkey[new_validator] == 0 else ValidatorAlreadyExists;
    require !ip_port_invalid[inbound] else NotHostPort;
    require !ip_port_invalid[outbound] else NotIpPort;
    let count = validator_count;
    require count < 18446744073709551615 else UnderOverflow;
    v_pubkey[new_validator] = public_key;
    if active == 0 {
        v_active[new_validator] = false;
    } else {
        v_active[new_validator] = true;
    }
    v_index[new_validator] = count;
    v_address[new_validator] = new_validator;
    v_inbound[new_validator] = inbound;
    v_outbound[new_validator] = outbound;
    validators_array[validator_count] = new_validator;
    validator_count = count + 1;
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
node input ip_port_invalid host vc_ip_bad;
node abi_group PA_VC else np_vc_rest;
node abi change_owner = 0xa6f9dae1 caller sender mut;
node abi change_validator_status = 0xa1b3f4a9 caller sender mut;
node abi change_validator_status_by_index = 0x5aa3d0e1 caller sender mut since T1;
node revert Unauthorized = 0x82b42900;
node revert ValidatorNotFound = 0x580e542f;
node abi add_validator = 0xffb4822e caller sender mut arg active bool arg active word 2 arg inbound string vc_str_arg arg inbound word 3 arg outbound string vc_str_arg arg outbound word 4;
node revert InvalidPublicKey = 0xa2d0fee8;
node revert ValidatorAlreadyExists = 0x8d09a73e;
node revert NotHostPort = host vc_rev_inbound;
node revert NotIpPort = host vc_rev_outbound;
