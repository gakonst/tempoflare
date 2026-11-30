// lang2 feature (g): multiplication and division by constants.
ledger swap;

const FEE_DEN: u256 = 10000;

state reserve_in: u256;
state reserve_out: u256;
state dust: map[address] u256;

op swap(who: address, amount_in: u64) {
    let out = amount_in * 9970 / FEE_DEN;
    require out <= reserve_out else Liquidity;
    require amount_in * 3 <= max_u256 - reserve_in else Overflow;
    reserve_out -= out;
    reserve_in += amount_in;
    dust[who] = amount_in * 9970 - out * 10000;
}

op halve(who: address) {
    let h = dust[who] / 2;
    dust[who] -= h * 2 + 1;
}
