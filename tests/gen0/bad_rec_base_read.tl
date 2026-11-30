// gen0 must reject: an op reads a base 1 record cell (it stands for a
// field another op writes by 1-based index; the record's own cell is read)
ledger rcf;
state n: u256;
state r_key: map[u64] bytes32;
state r_name: map[u64] bytes32;
state r_a: map[u64] u256;
state r_c: map[u64] u256;
state r_at: map[u64] u256;
state lst: map[u64] u256;
state ln: u256;
state at: u256;
invariant lst_u64[k: u64]: lst[k] <= 18446744073709551615;
invariant ln_u32: ln <= 4294967295;

op item(i: u64) {
    require i < n else NotFound;
    at = i;
}

op drop(i: u64) rollback {
    require i < n else NotFound;
    require r_at[i] == 0 else NotFound;
    r_c[i] = 1;
}
node account t_acct;
node slot n = 0 checked 4;
node slot r_key = 0 rec 3 word 0;
node slot r_name = 0 rec 3 word 1 string;
node slot r_a = 0 rec 3 word 2 field 24 8;
node slot r_c = 0 rec 3 word 2 field 4 20;
node slot r_at = 0 rec 3 word 2 field 24 8 base 1;
node slot lst = 1 packed 4 base 1;
node slot ln = 1 checked 4;
node ghost at;
node abi_group rcf;
node abi item = 0x11111111 returns rec at;
node abi drop = 0x66666666 mut;
node view rec = 0x22222222 each lst ln;
node revert NotFound = 0x580e542f;
node fields drop;
