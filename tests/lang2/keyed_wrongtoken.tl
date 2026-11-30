// lang2 feature (d): keyed invariants (per-entry bounds, keyed sums).
ledger keyed;

state registered: map[address] u256;
state balance: map[address][address] u256;
state pool: map[address] u256;
state supply: map[address] u256;

invariant one[a: address]: registered[a] <= 1;
invariant cons[t: address]: sum(balance[t]) + pool[t] == supply[t];

op register(a: address) {
    require registered[a] == 0 else Taken;
    registered[a] += 1;
}

op unregister(a: address) {
    require registered[a] == 1 else Missing;
    registered[a] -= 1;
}

op deposit(t: address, u: address, from: address, amount: u256) {
    require amount <= balance[t][from] else Insufficient;
    require amount <= max_u256 - pool[u] else Overflow;
    balance[t][from] -= amount;
    pool[u] += amount;
}

op withdraw(t: address, to: address, amount: u256) {
    require amount <= pool[t] else Insufficient;
    require amount <= max_u256 - balance[t][to] else Overflow;
    pool[t] -= amount;
    balance[t][to] += amount;
}

op mint(t: address, to: address, amount: u256) {
    require amount <= max_u256 - supply[t] else Overflow;
    supply[t] += amount;
    balance[t][to] += amount;
}
