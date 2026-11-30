ledger rollback;
// lang3: a rollback op may require after a state write. A revert rolls
// every write back (the post-state is the pre-state) while the gas of the
// writes done stays spent; the op's obligations hold on its success path,
// and the invariants hold on a revert because the state is the pre-state.
state cnt: u256;
state kind: map[u64] u256;
state mem: map[address] bool;

invariant cnt_bound: cnt <= 1000;

op create(t: u64, xs: address[4]) rollback {
    require cnt < 1000 else Full;
    cnt += 1;
    kind[t] = cnt;
    for x in xs {
        mem[x] = true;
        require t < 2 else BadType;
    }
}

op bump(t: u64) rollback {
    require cnt < 1000 else Full;
    cnt += 1;
    require t < 2 else BadType;
    kind[t] = cnt;
}

// The write breaks cnt_bound unless the require after it passes: the
// revert path leaves the pre-state, so only the success path is checked.
op set(t: u256) rollback {
    cnt = t;
    require t <= 1000 else BadType;
}
