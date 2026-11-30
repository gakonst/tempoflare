// @effect: a block's transactions leave the mempool when it is verified, not
// when it is finalized; a verified block may still be nullified, and its
// transactions are then lost (node/voter.tl's vt_apply called mp_seen).
// Expected: tl0c: error 90 line 19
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
    return mp_seen(s);
}
fn main() -> u64 {
    pool[1] = 7;
    vt_apply(1);
    return node_finalized(1) + pool[1];
}
@legacy;
