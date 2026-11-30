// sugar (tl-ledger): Rust-style types. Map<K, V>, Map<K1, Map<K2, V>>,
// Vec<T, N> and List<T, N>, Address U256 U128 U64 Bool Bytes32, and a
// state { .. } block (an extern { .. } one too).
ledger sugar_types lang2;


state balance: map[address] u256;
state allowance: map[address][address] u256;
state frozen: map[address] bool;
state code: map[bytes32] u128;
state nonce: map[u64] u256;
state total_supply: u256;


extern blocked: map[address] bool;
extern price: u64;

const LIMIT: u256 = 1000;

invariant conserve: sum(balance) == total_supply;

op approve(owner: address, spender: address, amount: u256) {
    require !blocked[owner] else Blocked;
    allowance[owner][spender] = amount;
}

op freeze_all(accounts: list[address; <= 16]) {
    for a in accounts {
        frozen[a] = true;
    }
}

op thaw_all(accounts: list[address; <= 8], salt: bytes32, n: u64, w: u128) {
    code[salt] = w;
    nonce[n] = 1;
    for a in accounts {
        frozen[a] = false;
    }
}
