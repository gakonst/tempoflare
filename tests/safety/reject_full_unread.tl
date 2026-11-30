// Past bug class (d): unhandled Full, as reject_full_drop.tl but the result
// is bound to a local that is never read, which handles nothing either.
// Expected: tl0c: error 64 line 22 (let r = q_push(); r is never read)
const CAP_FULL = 18446744073709551615;
const Q_CAP = 4;
var q_ids: [u64; Q_CAP];
var q_head: u64;
@capacity(Q_CAP, full) var q_len: u64;

// Reserve the queue's next slot, or CAP_FULL (ring_push of src-tl/lib/cap.tl).
@must fn q_push() -> u64 {
    if q_len >= Q_CAP {
        return CAP_FULL;
    }
    let s = (q_head + q_len) % Q_CAP;
    q_len = q_len + 1;
    return s;
}

@run fn on_response(id: u64) -> u64 {
    let tail = (q_head + q_len) % Q_CAP;
    let r = q_push(); // <- error
    q_ids[tail] = id;
    return 0;
}

fn main() -> u64 {
    let i = 0;
    while i < 6 fuel 6 {
        on_response(i);
        i = i + 1;
    }
    return q_len;
}
@legacy;
