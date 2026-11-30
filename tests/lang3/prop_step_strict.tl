ledger prop_step_strict;
// Rejected: a step invariant must hold for keys the op leaves alone, and
// old(n[a]) < n[a] fails there (it is not reflexive).
const U64_MAX: u256 = 18446744073709551615;
state nonces: map[address] u256;

invariant nonce_up[a: address]: old(nonces[a]) < nonces[a];

op bump(a: address) {
    require nonces[a] < U64_MAX else NonceOverflow;
    nonces[a] += 1;
}
