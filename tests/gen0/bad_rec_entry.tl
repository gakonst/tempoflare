// gen0 must reject it (tests/gen0/run.sh): an entry beside an op on record
// cells (the op record runtime runs abi ops alone). It was recop.tl: an op that reads and writes record
// cells (the op record runtime: the record loaded whole at its first access,
// stored whole at the op's end), beside rec.tl's views. It was rec.tl:
// record view cells (node slot C = N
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
state t_many: map[u64] bytes32;

op set_a(i: u64, v: u64) {
    require i < n else NotFound;
    require r_a[i] != 7 else NotFound;
    r_a[i] = v;
}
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
node abi set_a = 0x55555555 mut;
node entry set_a;
node view rec = 0x22222222 each lst ln;
node slot t_one = 5 text;
node slot t_many = 7 text;
node view text t_one = 0x33333333;
node view text t_many 2 = 0x44444444;
node revert NotFound = 0x580e542f;
