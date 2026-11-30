ledger prop_step2;
// Accepted: two-variable step invariants (docs/PROPERTIES.md) over every
// pair of keys: a burned witness stays burned (no replay) and a revoked
// key stays revoked (no resurrection).
state witnesses: map[address][bytes32] bool;
state revoked: map[address][address] bool;
state expiry: map[address][address] u256;
extern now: u256;

invariant burned_once[a: address][w: bytes32]: witnesses[a][w] when old(witnesses[a][w]);
invariant revoked_once[a: address][k: address]: revoked[a][k] when old(revoked[a][k]);

op burn(sender: address, w: bytes32) {
    require !witnesses[sender][w] else AlreadyBurned;
    witnesses[sender][w] = true;
}

op authorize(sender: address, key: address, exp: u256) {
    require exp > now else ExpiryInPast;
    require expiry[sender][key] == 0 else KeyExists;
    require !revoked[sender][key] else KeyRevoked;
    expiry[sender][key] = exp;
    revoked[sender][key] = false;
}

op revoke(sender: address, key: address) {
    require expiry[sender][key] != 0 else KeyNotFound;
    expiry[sender][key] = 0;
    revoked[sender][key] = true;
}
