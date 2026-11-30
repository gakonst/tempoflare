// gen0 unit test (tests/gen0/run.sh): cells with host loads and stores
// ("node slot CELL = N host LD ST"), as TIP-20's balances in their fee
// delta windows: a metered access of balance or total_supply calls the
// host for np_sload or np_sstore, an unmetered one stays hd_sload, a seed
// cell's reads are the seed's until the op writes it, and a host's failure
// is the call's status.

ledger slot_host;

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
node slot cap = 13;
node abi_group slot_host;
node abi transfer = 0xa9059cbb caller from mut;
node entry transfer metered arg amount word;
node entry mint metered seed total_supply arg amount word;
node revert InsufficientBalance = 0x832f98b5 (balance from, amount, account);
node revert SupplyCapExceeded = 0xf58f733a;
