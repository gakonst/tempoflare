// gen0 unit test (tests/gen0/run.sh): scalar views of field cells ("node
// view CELL = SEL" over "field OFF WIDTH"), as the zone factory's owner()
// and nextZoneId(): one metered sload each, the field's bytes right-aligned
// in the returned word (an address at bytes 8..27, a u32 at 28..31), the
// word's other bytes dropped.

ledger view_field;

state owner: address;
state next_id: u256;
state other: u256;

op poke(v: u64) {
    other = v;
}

node account t_acct;
node slot owner = 0 field 8 20;
node slot next_id = 0 field 28 4;
node pad 0 field 0 8 kept;
node slot other = 1;
node abi_group view_field;
node view owner = 0x8da5cb5b;
node view next_id = 0x266db436;
node abi poke = 0x11111111 mut;
