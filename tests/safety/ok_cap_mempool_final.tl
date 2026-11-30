// @effect: the fixed version of reject_cap_mempool_verify.tl: only the
// finalization hook (and what it calls with the same @effect) drops a
// block's transactions from the mempool.
// Runs: exit 7
var pool: [u64; 8];
@effect(final) fn mp_seen(s: u64) -> u64 {
    if s < 8 {
        pool[s] = 0;
    }
    return 0;
}
@effect(final) fn fin_commit(s: u64) -> u64 {
    return mp_seen(s);
}
@grant(final) fn node_finalized(s: u64) -> u64 {
    return fin_commit(s);
}
fn vt_apply(s: u64) -> u64 {
    return s;
}
fn main() -> u64 {
    pool[1] = 7;
    if vt_apply(1) != 1 {
        return 0;
    }
    return pool[1];
}
@legacy;
