// Past bug class (d): unhandled Full, as reject_full_unread.tl but a loop
// follows the unread result. The loop names other locals (i, n, id), never r,
// so its next iteration reads nothing r holds.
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

@run fn on_burst(id: u64, n: u64) -> u64 {
    let r = q_push(); // <- error
    let i = 0;
    while i < n fuel Q_CAP {
        q_ids[i] = id + i;
        i = i + 1;
    }
    return i;
}

fn main() -> u64 {
    on_burst(7, 3);
    return q_len;
}
@legacy;
