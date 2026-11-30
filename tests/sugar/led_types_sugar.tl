// sugar (tl-ledger): Rust-style types. Map<K, V>, Map<K1, Map<K2, V>>,
// Vec<T, N> and List<T, N>, Address U256 U128 U64 Bool Bytes32, and a
// state { .. } block (an extern { .. } one too).
ledger sugar_types lang2;

state {
    balance: Map<Address, U256>,
    allowance: Map<Address, Map<Address, U256>>,
    frozen: Map<Address, Bool>,
    code: Map<Bytes32, U128>,
    nonce: Map<U64, U256>,
    total_supply: U256,
}
extern {
    blocked: Map<Address, Bool>,
    price: U64
}
const LIMIT: U256 = 1000;

invariant conserve: sum(balance) == total_supply;

fn approve(owner: Address, spender: Address, amount: U256) {
    require!(!blocked[owner], Blocked);
    allowance[owner][spender] = amount;
}

fn freeze_all(accounts: Vec<Address, 16>) {
    for a in accounts {
        frozen[a] = true;
    }
}

fn thaw_all(accounts: List<Address, 8>, salt: Bytes32, n: U64, w: U128) {
    code[salt] = w;
    nonce[n] = 1;
    for a in accounts {
        frozen[a] = false;
    }
}
