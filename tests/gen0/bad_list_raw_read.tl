// gen0 must reject (tests/gen0/run.sh): a raw entry of an op that reads a cell.

ledger lst;

state epoch: u256;
state ids: bytes32;
state other: bytes32;

invariant epoch_bound: epoch <= 18446744073709551615;

op set(sender: address, new_epoch: u64, keys: bytes32) {
    require sender == 0 else Unauthorized;
    epoch = new_epoch;
    ids = keys;
}

op poke(v: bytes32) {
    require other == 0 else Unauthorized;
    other = v;
}

node account t_acct;
node slot epoch = 0;
node slot ids = 1 list;
node slot other = 2;
node entry set raw;
node entry poke raw;
node abi_group lst;
node view epoch u64 ids = 0xb2a275f9;
node abi set = 0x229bdd9c caller sender arg keys list mut system 153;
node abi poke = 0x11111111 mut;
node revert Unauthorized = 0x82b42900;
