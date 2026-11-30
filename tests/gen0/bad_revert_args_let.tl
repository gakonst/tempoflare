// gen0 rejects it (tests/gen0/run.sh): a let among several revert
// arguments (a let is a revert's one argument).

ledger bad_revert_args_let;

state balance: map[address] u256;
state total_supply: u256;

invariant supply_bound: total_supply <= max_u128;
invariant conserve: sum(balance) == total_supply;

op transfer(from: address, to: address, amount: u256) {
    require amount <= balance[from] else InsufficientBalance;
    balance[from] -= amount;
    balance[to] += amount;
}

node account t_acct;
node slot total_supply = 8;
node slot balance = 9;
node abi_group bad_revert_args_let;
node abi transfer = 0xa9059cbb caller from mut;
node entry transfer metered arg amount word;
node revert InsufficientBalance = 0x832f98b5 (let x, amount);
