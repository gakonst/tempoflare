ledger rollback_inv;
// Rejected: rollback does not excuse the success path; the write breaks
// the invariant when the require passes.
state cnt: u256;

invariant cnt_bound: cnt <= 10;

op bump(t: u64) rollback {
    cnt = 11;
    require t < 2 else BadType;
}
