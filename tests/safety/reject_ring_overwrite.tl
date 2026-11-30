// Past bug class (a ring that overwrote a live record): the RPC's block
// ring wrapped and wrote over records it still indexed. A ring declared
// with the evict policy must drop its oldest record before it writes into a
// full ring; an insert that only wraps the head writes a live slot.
// Expected: tl0c: error 73 line 16 (the slot (t + n) % N is live: n + 1 is
// not proven <= RING) and 74 (no eviction in the inserting function)
const RING = 4;
var r_rec: [u64; RING];
var r_t: u64;
@capacity(RING, evict) var r_n: u64;

fn ring_put(v: u64) -> u64 {
    let k = v;
    r_rec[(r_t + r_n) % RING] = k;
    r_t = r_t;
    r_n = r_n + 1; // <- error
    return 0;
}

fn main() -> u64 {
    ring_put(1);
    return r_n;
}

@legacy;
