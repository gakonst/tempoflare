// lang3 mutant of gas_fee.tl: the gas price bound is dropped, so
// gas_limit * gas_price can exceed u256 (rejected, with a counterexample).
ledger gas;

const MAX_GAS: u256 = 30000000;
const MAX_PRICE: u256 = 1000000000000000000000000;

state balance: map[address] u256;
state collected: u256;

op charge(payer: address, gas_limit: u256, gas_price: u256) {
    require gas_limit <= MAX_GAS else GasLimitTooHigh;
    let fee = gas_limit * gas_price;
    require fee <= balance[payer] else InsufficientBalance;
    require fee <= max_u256 - collected else Overflow;
    balance[payer] -= fee;
    collected += fee;
}
