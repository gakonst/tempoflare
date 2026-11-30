// hillclimb facts over a for loop (each element a calldata key: depth 0)
// and a walk (its cursor read from state, link after link: depth
// unbounded). Neither states a cost (tlc cost does not cover loops).
ledger facts_ok_loops lang2;

state member: map[address] bool;
state count: u256;
state head: u128;
state nxt: map[u128] u128;
state val: map[u128] u256;
state total: u256;

invariant count_bound: count <= 1000000;

op add_all(xs: address[8])
    facts {
        footprint depth 0: member[x];
        algebra member[x] exact;
    }
{
    for x in xs {
        member[x] = true;
    }
}

op sum_list()
    facts {
        footprint depth unbounded: head, nxt[v], val[v], total;
        algebra head read;
        algebra nxt[v] read;
        algebra val[v] read;
    }
{
    walk v from head next nxt {
        total = val[v];
    }
}
