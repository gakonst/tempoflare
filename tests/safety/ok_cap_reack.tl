// @effect: the fixed version of reject_cap_reack.tl: every ack goes out from
// a function that checked the dealing (a fresh one kept, or the held one
// again).
// Runs: exit 2
var got: [u64; 4];
var held: [u64; 4];
@effect(ack) fn put_ack(d: u64) -> u64 {
    return d + 1;
}
@grant(ack) fn reack(d: u64, m: u64) -> u64 {
    if d >= 4 || held[d] != m {
        return 0;
    }
    return put_ack(d);
}
@grant(ack) fn fresh(d: u64, m: u64) -> u64 {
    if d >= 4 {
        return 0;
    }
    got[d] = 1;
    held[d] = m;
    return put_ack(d);
}
fn on_msg(d: u64, m: u64) -> u64 {
    if d >= 4 {
        return 0;
    }
    if got[d] == 1 {
        return reack(d, m);
    }
    return fresh(d, m);
}
fn main() -> u64 { return on_msg(1, 5) + on_msg(1, 6); }
@legacy;
