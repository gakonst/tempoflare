// Proposed syntax (does not compile): docs/HILLCLIMB.md sections 3.1-3.3, 3.6.
// The op is examples/tip20_core.tl's transfer, unchanged. The lines after
// "facts" are what tlc facts derives; written in source they become
// checked claims, so a spec change that breaks a performance assumption
// fails the build instead of the bench.

ledger tip20_core;

state balance: map[address] u256;
state total_supply: u256;
state supply_cap: u256;
extern invalid_recipient: map[address] bool;

invariant cap_bound: supply_cap <= max_u128;
invariant supply_bound: total_supply <= supply_cap;
invariant conserve: sum(balance) == total_supply;

op transfer(from: address, to: address, amount: u256)
    facts {
        // 3.1: every key is a function of calldata (depth 0), so admission
        // computes and prefetches them, and eth_footprint is generated.
        footprint depth 0: balance[from], balance[to], invalid_recipient[to];
        // 3.2: both balances are deltas; the debit's window is its guard.
        algebra balance[from] delta window amount;
        algebra balance[to] delta;
        // 3.3: the resource vector; checked once at admission, no metering inside.
        cost sload 1, sstore 2, keccak 2;
        // 3.6: from cap_bound, supply_bound and conserve: 2-limb arithmetic.
        width balance u128;
    }
{
    require !invalid_recipient[to] else InvalidRecipient;
    require amount <= balance[from] else InsufficientBalance;
    balance[from] -= amount;
    balance[to] += amount;
}

// What a broken claim looks like. Adding a value read of the recipient
// (say, a cap on any one balance) makes balance[to] exact:
//
//     require balance[to] + amount <= HOLDER_CAP else HolderCap;
//
//   error[facts]: transfer: balance[to] is exact (value read at line N),
//   stated delta: every transfer to one recipient now conflicts; drop the
//   claim or keep the read out of the op
