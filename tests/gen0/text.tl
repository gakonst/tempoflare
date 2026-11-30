// gen0 must accept (tests/gen0/run.sh): text cells without a record (the
// string runtime alone; the node runs the generated tip20_node module,
// which tests/node/pcvec/tip20_strings.txt checks against the reference)
ledger txt;
state owner: address;
state label: bytes32;
op set_owner(sender: address, new_owner: address) {
    require sender == owner else Unauthorized;
    owner = new_owner;
}
node account t_acct;
node slot owner = 0 field 12 20 whole;
node slot label = 1 text;
node abi_group txt;
node abi set_owner = 0xa6f9dae1 caller sender mut;
node view text label = 0x06fdde03;
node revert Unauthorized = 0x82b42900;
