// lang2 u128 values: states, maps, externs and params.
ledger u128s;

state total: u128;
state bal: map[address] u128;
extern price: u128;

op credit(a: address, x: u128) {
    require x <= max_u128 - bal[a] else Overflow;
    bal[a] += x;
    total += x;
}
