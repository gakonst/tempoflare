ledger prop_reverts;
// Rejected: reverts when P (docs/PROPERTIES.md): no path where P held in
// the pre-state completes. revoke lost its existence check, so revoking a
// key that was never authorized succeeds (the reference reverts
// KeyNotFound).
state expiry: map[address][address] u256;
state revoked: map[address][address] bool;

op revoke(sender: address, key: address)
    reverts when expiry[sender][key] == 0
{
    expiry[sender][key] = 0;
    revoked[sender][key] = true;
}
