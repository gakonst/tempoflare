// A walk that writes and requires, in an op that is not rollback (rejected).
ledger walk_rae;

state head: map[u64] u128;
state next: map[u128] u128;
state amt: map[u128] u256;
state frozen: map[u128] bool;
state total: u256;

invariant total_bound: total <= 1000000;

op link(id: u128, nx: u128) {
    next[id] = nx;
}

op set_head(list: u64, id: u128) {
    head[list] = id;
}

op set_amt(id: u128, a: u256) {
    require a <= 1000 else Big;
    amt[id] = a;
}

op freeze(id: u128) {
    frozen[id] = true;
}

op tally(list: u64) {
    walk v from head[list] next next {
        require !frozen[v] else Frozen;
    }
    total = 0;
    walk v from head[list] next next {
        require amt[v] <= 1000 else Big;
        if total <= 999000 {
            total += amt[v];
        }
    }
}
