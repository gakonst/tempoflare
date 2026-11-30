// lang3 walks over a linked list (parse.tl walk_stmt, check.tl run_case):
// a read-only walk of checks before the first write, then a walk that
// writes as the op's last statement. The checker checks each walk's body
// as an entry of its own from any state the invariants admit, the cursor a
// fresh u128 parameter, so total_bound holds at every link.
ledger walk;

state head: map[u64] u128;
state next: map[u128] u128;
state amt: map[u128] u256;
state frozen: map[u128] bool;
state total: u256;
// the next link a walk's body read (a scalar NEXT)
state link_next: u128;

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
        if amt[v] <= 1000 && total <= 999000 {
            total += amt[v];
        }
    }
}

// the same sum, the body setting its next link itself (next link_next)
op tally_set(list: u64) {
    total = 0;
    walk v from head[list] next link_next {
        link_next = next[v];
        if amt[v] <= 1000 && total <= 999000 {
            total += amt[v];
        }
    }
}
