// The fixed versions of reject_full_branch.tl and reject_full_onepath.tl:
// each result is read on every path before it is overwritten or dropped.
// Runs: exit 3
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


@run fn on_two(c: u64) -> u64 {
    let r = q_push();
    if r == CAP_FULL {
        return 0;
    }
    if c > 1 {
        r = q_push();
    }
    if r == CAP_FULL {
        return 0;
    }
    let s = q_push();
    if c > 0 {
        if s == CAP_FULL {
            return 0;
        }
    } else if s == CAP_FULL {
        return 0;
    }
    return 1;
}

fn main() -> u64 {
    on_two(3);
    return q_len;
}
@legacy;
