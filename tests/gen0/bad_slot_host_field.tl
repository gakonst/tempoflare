// gen0 rejects it (tests/gen0/run.sh): a host load and store on a field
// cell (a packed word's bytes, not a whole word the host loads).

ledger bad_slot_host_field;

state balance: map[address] u256;
state total_supply: u256;
state cap: u256;

invariant supply_bound: total_supply <= max_u128;
invariant conserve: sum(balance) == total_supply;

op transfer(from: address, to: address, amount: u256) {
    let fb = balance[from];
    require amount <= fb else InsufficientBalance;
    balance[from] = fb - amount;
    balance[to] += amount;
}

op mint(to: address, amount: u256) {
    require amount <= max_u128 - total_supply else SupplyCapExceeded;
    require amount <= cap else SupplyCapExceeded;
    total_supply += amount;
    balance[to] += amount;
}

node account t_acct;
node slot total_supply = 8 host t_ld t_st;
node slot balance = 9 host t_ld t_st;
node slot cap = 13 field 16 16 host t_ld t_st;
node abi_group bad_slot_host_field;
node abi transfer = 0xa9059cbb caller from mut;
node entry transfer metered arg amount word;
node entry mint metered seed total_supply arg amount word;
node revert InsufficientBalance = 0x832f98b5 (balance from, amount, account);
node revert SupplyCapExceeded = 0xf58f733a;
