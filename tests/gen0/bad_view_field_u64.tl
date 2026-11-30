// gen0 rejects it (tests/gen0/run.sh): a field cell's scalar view takes no
// u64 check (the field fits its width).

ledger view_field_u64;

state next_id: u256;
state lo: u256;

op poke(v: u64) {
    lo = v;
}

node account t_acct;
node slot next_id = 0 field 28 4;
node slot lo = 0 field 0 28;
node abi_group view_field_u64;
node view next_id u64 = 0x266db436;
node abi poke = 0x11111111 mut;
