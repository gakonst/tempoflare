// lang2 runtime by hand (dst/hand.tl patches the markers): Mul and Div by
// u64 immediates, a u128 cell, a per-entry bound and keyed conservation
// with KSum. Interp and native code must agree and every invariant hold.
ledger hand_arith;

state bal: map[address] u256;
state sh: map[address][address] u256;
state tot_u128: u256;
state scaled: u256;
state hk_bal: u256;
state hs_sh: u256;

invariant entry_bound: hk_bal <= 1000000000;
invariant cons: hs_sh == hk_bal;

op give(a: address, b: address, amount: u256) {
    require amount <= 1000 else Big;
    require bal[a] <= 999000000 else Full;
    sh[a][b] += amount;
    bal[a] += amount;
}

op move(a: address, b: address, c: address, amount: u256) {
    require amount <= sh[a][b] else Short;
    sh[a][b] -= amount;
    sh[a][c] += amount;
}

op add128(amount: u256) {
    require amount <= max_u128 - tot_u128 else Over;
    tot_u128 += amount;
}

op mul_big(amount: u256) {
    require amount <= 6277101735386680763835789423207666416102355444464034512895 else Big;
    scaled = amount + 0x4DFFFFFFFFFFFFFFFF;
}

op mul_small(amount: u256) {
    require amount <= 1000000000000 else Big;
    scaled = amount + 0x4D0000000000000003 + 5;
}

op div_big(amount: u256) {
    require amount != 0 else Zero;
    scaled = amount + 0x44FFFFFFFFFFFFFFC5;
}

op div_small(amount: u256) {
    require amount != 1 else One;
    scaled = amount + 0x440000000000000007;
}
