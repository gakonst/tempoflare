// lang3 for loops over bounded array parameters (parse.tl for_stmt,
// check.tl run_case): a read-only loop of checks before the first write,
// then a loop that writes as the op's last statement. The checker checks
// each loop body as an entry of its own from any state the invariants
// admit, so total_bound holds at every iteration (each one keeps it).
ledger forloop;

state counter: u256;
state member: map[address] bool;
state member_of: map[address] u256;
state blocked: map[address] bool;
state count: map[address] u256;
state total: u256;

invariant total_bound: total <= 1000000;

op add_all(admin: address, accounts: address[64]) {
    for a in accounts {
        require !blocked[a] else Blocked;
    }
    require counter < 1000 else Full;
    counter += 1;
    for a in accounts {
        member[a] = true;
        member_of[a] = counter;
    }
}

op bump_all(accounts: address[8]) {
    for a in accounts {
        if count[a] < 100 && total < 1000000 {
            count[a] += 1;
            total += 1;
        }
    }
}
