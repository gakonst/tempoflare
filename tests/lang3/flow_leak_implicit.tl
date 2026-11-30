// lang3 flow (rejected): an implicit leak. No secret value is assigned, but
// a public flag is set only when a zone balance is large, so the flag
// reveals it; the else branch counts too.
ledger zone_implicit;

const LIMIT: u256 = 1000000;

state zbalance: map[address] u256 secret(za);
state whale: map[address] bool;
state small: u256;

op mark(who: address) zone(za) {
    if zbalance[who] >= LIMIT {
        whale[who] = true;
    } else {
        small = 1;
    }
}
