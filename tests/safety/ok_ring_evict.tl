// A ring with the evict policy: a full ring drops its oldest record (the
// tail moves, the count drops) before the insert, so the slot written is
// proven dead.
const RING = 4;
var r_rec: [u64; RING];
var r_t: u64;
@capacity(RING, evict) var r_n: u64;

fn ring_put(v: u64) -> u64 {
    if r_n == RING {
        r_t = (r_t + 1) % RING;
        r_n = r_n - 1;
    }
    r_rec[(r_t + r_n) % RING] = v;
    r_n = r_n + 1;
    return 0;
}

fn main() -> u64 {
    ring_put(1);
    ring_put(2);
    return r_n;
}

@legacy;
