// gen0 must reject (tests/gen0/run.sh): a walk's head cell keyed by a
// string argument, which an op may only write to a string cell ("C[k] =
// P;"): gen0's string-argument pass reads the walk's head expression too.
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
state hd: map[bytes32] u128;
state nx: map[u128] u128;

op set_a(i: u64, v: u64) {
    require i < n else NotFound;
    require r_a[i] != 7 else NotFound;
    r_a[i] = v;
}
op set_name(i: u64, s: bytes32) {
    require i < n else NotFound;
    r_name[i] = s;
    walk v from hd[s] next nx {
        at = i;
    }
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
node abi set_name = 0x66666666 mut arg s string t_str;
node view rec = 0x22222222 each lst ln;
node slot t_one = 5 text;
node slot t_many = 7 text;
node slot hd = 8;
node slot nx = 9;
node view text t_one = 0x33333333;
node view text t_many 2 = 0x44444444;
node revert NotFound = 0x580e542f;
