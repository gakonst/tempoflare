// lang3: checked multiplication of two variables. The transaction fee is
// gas_limit * gas_price; the bounds on both factors keep the product inside
// u256 (30_000_000 * 10^24 < 2^256), so the checker discharges the
// multiplication's overflow obligation from the two requires.
ledger gas;

const MAX_GAS: u256 = 30000000;
const MAX_PRICE: u256 = 1000000000000000000000000;

state balance: map[address] u256;
state collected: u256;

op charge(payer: address, gas_limit: u256, gas_price: u256) {
    require gas_limit <= MAX_GAS else GasLimitTooHigh;
    require gas_price <= MAX_PRICE else GasPriceTooHigh;
    let fee = gas_limit * gas_price;
    require fee <= balance[payer] else InsufficientBalance;
    require fee <= max_u256 - collected else Overflow;
    balance[payer] -= fee;
    collected += fee;
}

// The refund of unused gas: (gas_limit - gas_used) * gas_price.
op refund(payer: address, gas_limit: u256, gas_used: u256, gas_price: u256) {
    require gas_limit <= MAX_GAS else GasLimitTooHigh;
    require gas_price <= MAX_PRICE else GasPriceTooHigh;
    require gas_used <= gas_limit else GasUsed;
    let back = (gas_limit - gas_used) * gas_price;
    require back <= collected else Accounting;
    require back <= max_u256 - balance[payer] else Overflow;
    collected -= back;
    balance[payer] += back;
}
