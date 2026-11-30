// gen0 must reject it (tests/gen0/run.sh): a tuple field of word 2 before one of word 1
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

op item(i: u64) {
    require i < n else NotFound;
    at = i;
}
node account t_acct;
node slot n = 0 checked 4;
node slot r_key = 0 rec 3 word 2 field 0 4;
node slot r_name = 0 rec 3 word 1 string;
node slot r_a = 0 rec 3 word 2 field 24 8;
node slot r_b = 0 rec 3 word 0 hidden;
node slot r_c = 0 rec 3 word 2 field 4 20;
node slot lst = 1 packed 4;
node slot ln = 1 checked 4;
node ghost at;
node abi_group rct;
node abi item = 0x11111111 returns rec at;
node view rec = 0x22222222 each lst ln;
node revert NotFound = 0x580e542f;
