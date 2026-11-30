// sugar (tl-ledger): fn and pub fn for op, require!(C, E) and
// ensure!(C, E) for require C else E. Plain twin: led_fn_plain.tl.
ledger sugar_fn;

state balance: map[address] u256;
state total_supply: u256;

invariant conserve: sum(balance) == total_supply;

op transfer(from: address, to: address, amount: u256) {
    require amount <= balance[from] else InsufficientBalance;
    balance[from] -= amount;
    balance[to] += amount;
}

op mint(to: address, amount: u256) {
    require amount <= max_u256 - total_supply else Overflow;
    require amount != 0 else ZeroAmount;
    total_supply += amount;
    balance[to] += amount;
}

op burn(from: address, amount: u256) {
    require amount <= balance[from] else InsufficientBalance;
    balance[from] -= amount;
    total_supply -= amount;
}
