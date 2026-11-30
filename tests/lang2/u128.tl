// lang2 feature (e): u128 cells and parameters.
ledger pools;

state reserve: map[address] u128;
state total: u128;

op deposit(who: address, amount: u128) {
    require amount <= max_u128 - reserve[who] else Overflow;
    reserve[who] += amount;
}

op set_total(v: u128) {
    total = v;
}

op add_total(v: u256) {
    require v <= max_u128 - total else Overflow;
    total += v;
}
