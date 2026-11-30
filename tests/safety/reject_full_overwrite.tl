// Past bug class (d): unhandled Full, the subtler forms. The queue-full
// result is held in a local and then lost before anyone reads it: compared
// and thrown away, overwritten, or hidden by a new let of the same name.
// Expected: tl0c: error 64 line 19 (check0 also lists lines 21 and 23)
const CAP_FULL = 18446744073709551615;
const Q_CAP = 4;
@capacity(Q_CAP, full) var q_len: u64;

// Reserve a slot, or CAP_FULL (ring_push of src-tl/lib/cap.tl).
@must fn q_push() -> u64 {
    if q_len >= Q_CAP {
        return CAP_FULL;
    }
    q_len = q_len + 1;
    return q_len - 1;
}

@run fn on_response(id: u64) -> u64 {
    let s = q_push();
    s = id;
    let r = q_push();
    let r = 0;
    q_push() == CAP_FULL;
    return wadd(s, r);
}

fn main() -> u64 {
    return on_response(7);
}
@legacy;
