// hillclimb facts: shapes the other cases leave out (facts_mutate found
// them unpinned). A window that is a product, a value read inside a sum
// (a plain read: no windows), and a key two cells deep (depth 2, the inner
// pointer in the footprint though no statement reads it alone), and a
// guard whose other side reads another cell of the same state (no window:
// both pool cells are exact).
ledger facts_ok_shapes;

state balance: map[address] u256;
state total_supply: u256;
state ring: map[u64] address;
state ring_ptr: u256;
state seen: map[address] u256;
const LO: u64 = 1;
const HI: u64 = 2;
state pool: map[u64] u256;

invariant supply_cap: total_supply <= 1000000000;
invariant conserve: sum(balance) == total_supply;
invariant ptr_fits: ring_ptr <= 18446744073709551615;
invariant pool_cap: sum(pool) <= 1000000000;

op pay_double(from: address, to: address, amount: u256)
    facts {
        footprint depth 0: balance[from], balance[to];
        algebra balance[from] delta window amount * 2;
        algebra balance[to] delta;
    }
{
    require amount <= 1000000000 else TooMuch;
    require amount * 2 <= balance[from] else InsufficientBalance;
    balance[from] -= amount;
    balance[to] += amount;
}

op mirror(a: address)
    facts {
        footprint depth 0: balance[a], seen[a];
        algebra balance[a] read;
        algebra seen[a] exact;
    }
{
    seen[a] = balance[a] + 1;
}

op seen_last()
    facts {
        footprint depth 2: ring_ptr, ring[ring_ptr], seen[ring[ring_ptr]];
        algebra seen[ring[ring_ptr]] read;
    }
{
    require seen[ring[ring_ptr]] == 0 else Seen;
}

op split(amount: u256)
    facts {
        footprint depth 0: pool[LO], pool[HI];
        algebra pool[LO] exact;
        algebra pool[HI] exact;
    }
{
    require amount <= 1000000000 else TooMuch;
    require amount + pool[LO] <= pool[HI] else Short;
    pool[HI] -= amount;
    pool[LO] += amount;
}
