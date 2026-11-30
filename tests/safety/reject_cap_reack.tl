// @effect: a message from a dealer whose dealing we hold gets our ack again
// without checking that it is the same dealing (consensus/dkg.tl's
// dk_on_msg before the ack moved behind the check).
// Expected: tl0c: error 90 line 21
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
fn on_msg(d: u64, m: u64) -> u64 {
    if d >= 4 {
        return 0;
    }
    if got[d] == 1 {
        return put_ack(d);
    }
    got[d] = 1;
    held[d] = m;
    return put_ack(d);
}
fn main() -> u64 { return on_msg(1, 5) + reack(1, 6); }
@legacy;
