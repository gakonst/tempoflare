ledger prop_step_once;
// Rejected: retype overwrites a kind that was already set.
state kind: map[u64] u256;

invariant kind_once[id: u64]: kind[id] == old(kind[id]) when old(kind[id]) >= 1;

op set(id: u64, k: u256) {
    require k >= 1 else BadKind;
    kind[id] = k;
}
