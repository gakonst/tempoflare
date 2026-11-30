ledger prop_step2_resurrect;
// Rejected: authorize no longer checks the revoked flag, so it brings a
// revoked key back (key resurrection).
state revoked: map[address][address] bool;
state expiry: map[address][address] u256;
extern now: u256;

invariant revoked_once[a: address][k: address]: revoked[a][k] when old(revoked[a][k]);

op authorize(sender: address, key: address, exp: u256) {
    require exp > now else ExpiryInPast;
    require expiry[sender][key] == 0 else KeyExists;
    expiry[sender][key] = exp;
    revoked[sender][key] = false;
}

op revoke(sender: address, key: address) {
    require expiry[sender][key] != 0 else KeyNotFound;
    expiry[sender][key] = 0;
    revoked[sender][key] = true;
}
