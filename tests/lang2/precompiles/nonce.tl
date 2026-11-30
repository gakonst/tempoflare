// Nonce (2D nonces and expiring-nonce replay protection) as a tl-ledger
// program: the state-changing surface of Tempo's reference node,
// crates/precompiles/src/nonce/mod.rs in tempoxyz/tempo at 18679029 (latest
// fork: T11+, so the expiring-nonce window is 300 s and the ring holds
// 3,000,000 entries).
//
// The precompile's ABI (dispatch.rs) has only a view, getNonce. Both state
// changes are internal, called by the node's transaction handler:
//   increment_nonce                -> mod.rs:NonceManager::increment_nonce
//   check_and_mark_expiring_nonce  -> mod.rs:NonceManager::check_and_mark_expiring_nonce
//
// Conventions (as in examples/tip20.tl): each op lists its checks in the
// reference's order, so the first failing check names the reference's error
// variant; events (NonceIncremented) are not state.
//
// Modelling:
//   - nonces[account][nonce_key] is u64 in the reference; here a u256 cell
//     whose increment carries the reference's checked_add as an explicit
//     'require ... < U64_MAX else NonceOverflow'. The nonce key is a U256 in
//     the reference; a 32-byte word (bytes32) here.
//   - valid_before is a u64 in the ABI; a u256 here (the window check
//     bounds it near now), so random tests can draw it near the timestamp.
//   - 'now' is the block timestamp (extern). The reference's window check
//     'valid_before <= now || valid_before > now.saturating_add(MAX)' is two
//     requires naming the same error (conditions are conjunctions); with
//     valid_before > now first, valid_before - now <= MAX is the same test,
//     saturation included, since valid_before is a u64.
//   - 'seen != 0 && seen > now' is 'seen > now' (now >= 0).
//   - the ring slot is expiring_nonce_ring[expiring_nonce_ring_ptr], read at
//     the pointer's pre-state value; the pointer moves after the writes. The
//     evicted hash's expiry is seen[ring[ptr]], a key two cells deep (lang2
//     KEY_NODE over KEY_SCALAR), so the op takes no witness.
//
// lang2 version (docs/ARCHITECTURE.md): checked by the tl0 tlc built from lane/lang2
// once its check.tl lands; examples/precompiles/nonce.tl is the version the
// frozen Rust tlc checks (with the ring slot as a WITNESS parameter).

// Left out: initialize (storage layout only); gas; the fork-dependent
// constants of earlier forks (pre-T11 capacity 300,000).

ledger nonce;

const U64_MAX: u256 = 18446744073709551615;
// expiring_nonce_max_expiry_secs() and expiring_nonce_set_capacity() at T11+.
const MAX_EXPIRY_SECS: u256 = 300;
const CAPACITY: u256 = 3000000;

state nonces: map[address][bytes32] u256;
state expiring_nonce_seen: map[bytes32] u256;
state expiring_nonce_ring: map[u64] bytes32;
state expiring_nonce_ring_ptr: u256;

// self.storage.timestamp(), as the op runs.
extern block_timestamp: u256;

// The ring pointer stays in [0, CAPACITY) (it wraps at CAPACITY, not u32::MAX).
invariant ptr_bound: expiring_nonce_ring_ptr < 3000000;

// Only a nonzero nonce key's nonce moves (lang2 carries a bytes32 != 0
// require as a path fact).
guard nonzero_key: nonce_key != 0 before nonces;
// Only an in-window expiring nonce marks or evicts anything.
guard in_window: valid_before > block_timestamp before expiring_nonce_seen, expiring_nonce_ring, expiring_nonce_ring_ptr;

op increment_nonce(account: address, nonce_key: bytes32) {
    require nonce_key != 0 else InvalidNonceKey;
    require nonces[account][nonce_key] < U64_MAX else NonceOverflow;
    nonces[account][nonce_key] += 1;
}

op check_and_mark_expiring_nonce(hash: bytes32, valid_before: u256) {
    require valid_before > block_timestamp else InvalidExpiringNonceExpiry;
    require valid_before - block_timestamp <= MAX_EXPIRY_SECS else InvalidExpiringNonceExpiry;
    require expiring_nonce_seen[hash] <= block_timestamp else ExpiringNonceReplay;
    if expiring_nonce_ring[expiring_nonce_ring_ptr] != 0 {
        require expiring_nonce_seen[expiring_nonce_ring[expiring_nonce_ring_ptr]] <= block_timestamp else ExpiringNonceSetFull;
        expiring_nonce_seen[expiring_nonce_ring[expiring_nonce_ring_ptr]] = 0;
    }
    expiring_nonce_ring[expiring_nonce_ring_ptr] = hash;
    expiring_nonce_seen[hash] = valid_before;
    if expiring_nonce_ring_ptr + 1 < CAPACITY {
        expiring_nonce_ring_ptr += 1;
    } else {
        expiring_nonce_ring_ptr = 0;
    }
}
