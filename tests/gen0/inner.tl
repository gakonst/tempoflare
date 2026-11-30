// gen0 unit test (tests/gen0/run.sh): a map2 cell whose second map lies
// inside a struct the first map holds ("inner 2": an Orderbook's bids at
// word 2, keyed by an int16 tick), its slot keccak(tick . (keccak(key . 0)
// + 2)); its word 0 packs head (low 16 bytes) and tail.

ledger inner_cells;

state head: map[bytes32][u64] u128;
state tail: map[bytes32][u64] u128;
state g_head: u256;
state g_tail: u256;

op level(key: bytes32, tick: u64) {
    g_head = head[key][tick];
    g_tail = tail[key][tick];
}

node account t_acct;
node slot head = 0 inner 2 field 16 16;
node slot tail = 0 inner 2 field 0 16;
node ghost g_head;
node ghost g_tail;
node abi_group inner_cells;
node abi level = 0x14141414 arg tick uint16 returns g_head g_tail;
