// hillclimb facts: a new op that bumps a counter used as a key (the
// expiring nonce ring pointer's shape) states it is a delta: it is an
// order point. Expect error[facts]: ring_ptr is order (used as a key).
ledger facts_reject_ring;

state ring: map[u64] bytes32;
state ring_ptr: u256;

invariant ptr_fits: ring_ptr <= 18446744073709551615;

op mark(h: bytes32)
    facts {
        footprint depth 1: ring_ptr, ring[ring_ptr];
        algebra ring_ptr delta;
    }
{
    require ring_ptr < 18446744073709551615 else Full;
    ring[ring_ptr] = h;
    ring_ptr += 1;
}
