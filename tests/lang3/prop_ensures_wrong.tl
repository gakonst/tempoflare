ledger prop_ensures_wrong;
// Rejected: the op adds 1 and states 2.
const U64_MAX: u256 = 18446744073709551615;
state nonces: map[address] u256;

op increment_nonce(account: address)
    ensures nonces[account] == old(nonces[account]) + 2
{
    require nonces[account] < U64_MAX else NonceOverflow;
    nonces[account] += 1;
}
