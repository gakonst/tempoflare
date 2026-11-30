ledger prop_step_reset;
// Rejected: reset moves a per-key nonce backwards (replay).
const U64_MAX: u256 = 18446744073709551615;
state nonces: map[address] u256;
state admin: address;

invariant nonce_mono[a: address]: old(nonces[a]) <= nonces[a];

op bump(a: address) {
    require nonces[a] < U64_MAX else NonceOverflow;
    nonces[a] += 1;
}

op reset(sender: address, a: address) {
    require sender == admin else Unauthorized;
    nonces[a] = 0;
}
