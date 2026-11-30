// gen0 rejects it (tests/gen0/run.sh): "inner K" on a cell that is not a
// map2 (its second map's base needs a first map).

ledger bad_inner_map;

state head: map[bytes32] u128;
state g_head: u256;

op level(key: bytes32) {
    g_head = head[key];
}

node account t_acct;
node slot head = 0 inner 2 field 16 16;
node ghost g_head;
node abi_group bad_inner_map;
node abi level = 0x14141414 returns g_head;
