// lang2: a u64-valued extern keys a u64 map with no extra proof (st_u128 = 2).
ledger ext64;

extern derived_id: map[address][bytes32] u64;
extern wide_id: map[address][bytes32] u256;
state is_token: map[u64] bool;

op create(sender: address, salt: bytes32) {
    require !is_token[derived_id[sender][salt]] else Exists;
    is_token[derived_id[sender][salt]] = true;
}
