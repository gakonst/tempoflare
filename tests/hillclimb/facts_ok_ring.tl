// hillclimb facts, move 1's acceptance test (docs/HILLCLIMB.md section 8):
// an op that bumps a counter and uses it as a key, the expiring nonce ring
// pointer's shape (#546), is an order point: every mark serializes on
// ring_ptr. tlc facts prints it as order; the clause states it.
ledger facts_ok_ring;

state ring: map[u64] bytes32;
state seen: map[bytes32] u256;
state ring_ptr: u256;

invariant ptr_fits: ring_ptr <= 18446744073709551615;

op mark(h: bytes32, expiry: u256)
    facts {
        footprint depth 1: seen[h], ring_ptr, ring[ring_ptr];
        algebra seen[h] exact;
        algebra ring_ptr order;
        algebra ring[ring_ptr] exact;
        cost sload 4, sstore 3, keccak 2;
        width ring_ptr u64;
    }
{
    require seen[h] == 0 else Replay;
    require ring_ptr < 18446744073709551615 else Full;
    seen[h] = expiry;
    ring[ring_ptr] = h;
    ring_ptr += 1;
}

// The same ring keyed by the caller's witness of the pointer (the shape
// nonce.tl uses): the ring cell's key is calldata, but the pointer is still
// read (its witness check) and bumped, so it is still an order point.
op mark_at(h: bytes32, idx: u64)
    facts {
        footprint depth 0: ring_ptr, ring[idx];
        algebra ring_ptr order;
        algebra ring[idx] exact;
    }
{
    require idx == ring_ptr else WitnessMismatch;
    require ring_ptr < 18446744073709551615 else Full;
    ring[idx] = h;
    ring_ptr += 1;
}
