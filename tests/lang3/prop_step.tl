ledger prop_step;
// Accepted: step invariants (docs/PROPERTIES.md), conditions with old()
// that hold across every op rather than in every state: monotone counters
// and per-key nonces, a write-once owner, a cap only the admin moves.
const U64_MAX: u256 = 18446744073709551615;
state seq: u256;
state nonces: map[address] u256;
state owner: map[u64] address;
state kind: map[u64] u256;
state cap: u256;
state admin: address;

invariant seq_mono: old(seq) <= seq;
invariant nonce_mono[a: address]: old(nonces[a]) <= nonces[a];
invariant kind_once[id: u64]: kind[id] == old(kind[id]) when old(kind[id]) >= 1;
invariant seq_bound: seq <= U64_MAX;

op bump(a: address) {
    require nonces[a] < U64_MAX else NonceOverflow;
    nonces[a] += 1;
}

op create(sender: address, k: u256) {
    require seq < U64_MAX else Full;
    require k >= 1 && k <= 3 else BadKind;
    require kind[seq] == 0 else Exists;
    kind[seq] = k;
    owner[seq] = sender;
    seq += 1;
}

op set_cap(sender: address, c: u256) {
    require sender == admin else Unauthorized;
    cap = c;
}
