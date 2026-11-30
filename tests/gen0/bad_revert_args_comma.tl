// gen0 rejects it (tests/gen0/run.sh): a revert's argument list with an
// empty argument.

ledger bad_revert_args_comma;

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
node abi_group bad_revert_args_comma;
node abi transfer = 0xa9059cbb caller from mut;
node entry transfer metered arg amount word;
node revert InsufficientBalance = 0x832f98b5 (amount, , account);
