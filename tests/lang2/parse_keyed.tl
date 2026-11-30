// lang2 keyed invariants: per-entry bounds and keyed conservation (KSum).
ledger keyed;

const T0: address = 1;

state registered: map[address] u256;
state balance: map[address][address] u256;
state fm_balance: map[address] u256;
state supply: map[address] u256;
state live: map[address] bool;

invariant one[a: address]: registered[a] <= 1;
invariant cons[t: address]: sum(balance[t]) + fm_balance[t] == supply[t];
invariant fixed: sum(balance[T0]) * 2 / 2 <= max_u256;
invariant owned[a: address]: live[a] && supply[T0] <= supply[a] * 3;

op register(a: address) {
    require registered[a] == 0 else Dup;
    registered[a] = 1;
}
