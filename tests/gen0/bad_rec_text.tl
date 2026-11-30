// gen0 must reject it (tests/gen0/run.sh): a text view of a cell that is
// not text; it was otherwise rec.tl's record view cells (node slot C = N
// rec W word K: a field, a whole word, a string and a hidden field), an
// abi's returns rec G, a view rec .. each over a packed list and text
// cells' views (a scalar and a map of strings at N + K; the node
// runs the generated validator_config_v2_node module, which
// tests/node/pcvec/vc2_records.txt checks against the reference)
ledger rct;
state n: u256;
state r_key: map[u64] bytes32;
state r_name: map[u64] bytes32;
state r_a: map[u64] u256;
state r_b: map[u64] u256;
state r_c: map[u64] u256;
state lst: map[u64] u256;
state ln: u256;
state at: u256;
state t_one: bytes32;
state owner_s: bytes32;
state t_many: map[u64] bytes32;

op item(i: u64) {
    require i < n else NotFound;
    at = i;
}
node account t_acct;
node slot n = 0 checked 4;
node slot r_key = 0 rec 3 word 0;
node slot r_name = 0 rec 3 word 1 string;
node slot r_a = 0 rec 3 word 2 field 24 8;
node slot r_b = 0 rec 3 word 2 field 0 4 hidden;
node slot r_c = 0 rec 3 word 2 field 4 20;
node slot lst = 1 packed 4;
node slot ln = 1 checked 4;
node ghost at;
node abi_group rct;
node abi item = 0x11111111 returns rec at;
node view rec = 0x22222222 each lst ln;
node slot t_one = 5 text;
node slot owner_s = 9;
node slot t_many = 7 text;
node view text owner_s = 0x33333333;
node view text t_many 2 = 0x44444444;
node revert NotFound = 0x580e542f;
