ledger rollback_off;
// Rejected: without 'rollback', a require after a write is an error.
state cnt: u256;

op bump(t: u64) {
    cnt = 1;
    require t < 2 else BadType;
}
