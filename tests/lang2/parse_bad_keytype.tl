// rejected: an address map keyed by a u256 cell.
ledger bad;
state idx: map[address] u256;
state owner_of: map[address] u256;
op f(a: address) {
    owner_of[idx[a]] = 1;
}
