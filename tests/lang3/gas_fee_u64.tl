// lang3: the factors' types alone bound the product: a u64 gas limit times
// a u128 price is below 2^192, so no require is needed.
ledger gas;

state balance: map[address] u256;
state collected: u256;

op charge(payer: address, gas_limit: u64, gas_price: u128) {
    let fee = gas_limit * gas_price;
    require fee <= balance[payer] else InsufficientBalance;
    require fee <= max_u256 - collected else Overflow;
    balance[payer] -= fee;
    collected += fee;
}
