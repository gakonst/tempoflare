// @ensures with old(): a counter that must never move backwards is
// decremented.
// Expected: tl0c: error 130 line 10: @ensures(seq >= old(seq)) not proven at this return
var seq: u64;

@ensures(seq >= old(seq))
fn bump(k: u64) -> u64 {
    if seq > k {
        seq = seq - k;
        return 1;
    }
    seq = seq + 1;
    return 0;
}

fn main() -> u64 {
    return bump(0);
}
