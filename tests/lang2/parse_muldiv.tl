// lang2 Mul and Div by constants, binding tighter than + and -.
ledger muldiv;

const BPS: u256 = 10000;
const FEE: u64 = 30;

state pool: u256;
state fees: map[address] u256;

op swap(a: address, x: u256) {
    let fee = x * FEE / BPS;
    require fee <= x else Bad;
    require pool <= max_u256 - x else Overflow;
    pool += x - fee * 1;
    fees[a] += (x - fee) / 2 + fee * 3 / 4;
}
