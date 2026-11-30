// Past bug class (d), fixed: load shedding. A response that finds the
// queue full is counted and dropped; the queued ones are never overwritten.
// Runs: exit 34 (6 responses into 4 slots: 2 shed, ids 0..3 kept; after one
// pop, one ping fits and one more is shed).
const CAP_FULL = 18446744073709551615;
const Q_CAP = 4;
var q_ids: [u64; Q_CAP];
var q_head: u64;
@capacity(Q_CAP, full) var q_len: u64;
var shed: u64;

// Reserve the queue's next slot, or CAP_FULL (ring_push of src-tl/lib/cap.tl).
@must fn q_push() -> u64 {
    if q_len >= Q_CAP {
        return CAP_FULL;
    }
    let s = (q_head + q_len) % Q_CAP;
    q_len = q_len + 1;
    return s;
}

@run @bound(100) fn on_response(id: u64) -> u64 {
    let s = q_push();
    if s == CAP_FULL {
        shed = shed + 1;
        return 0;
    }
    q_ids[s] = id;
    return 1;
}

// A probe that only asks whether there was room.
@run @bound(100) fn on_ping() -> u64 {
    if q_push() == CAP_FULL {
        shed = shed + 1;
    }
    return 0;
}

fn main() -> u64 {
    let i = 0;
    while i < 6 fuel 6 {
        on_response(i);
        i = i + 1;
    }
    if q_ids[0] != 0 || q_ids[3] != 3 {
        return 1;
    }
    q_len = q_len - 1;
    on_ping();
    on_ping();
    return shed * 10 + q_len;
}
@legacy;
