// gen0 unit test (tests/gen0/run.sh): a vec cell, its length's checked scalar, an address alone in its word (gen0 accepts it)

ledger vct;

state owner: address;
state n: u256;
state arr: map[u64] address;
state keyed: map[address] address;

invariant n_bound: n <= 4294967295;

op change_owner(sender: address, new_owner: address) {
    require sender == owner else Unauthorized;
    owner = new_owner;
}

node account t_acct;
node slot owner = 0 field 12 20 whole;
node slot n = 1 checked 4;
node slot arr = 1 vec field 12 20 whole;
node slot keyed = 2;
node abi_group vct else t_rest;
node abi change_owner = 0xa6f9dae1 caller sender mut;
node view owner = 0x8da5cb5b;
node view n = 0x0f43a677;
node view arr = 0x031fadbd;
node revert Unauthorized = 0x82b42900;
