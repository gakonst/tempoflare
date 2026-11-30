// lang3 flow (rejected): explicit leaks. A zone-private amount copied into
// public state, directly and through a local, and a secret recipient used
// as a public map's key (which entry changed reveals it).
ledger zone_leak;

state zbalance: map[address] u256 secret(za);
state zsupply: u256 secret(za);
state last_amount: u256;
state seen: map[address] bool;

invariant conserve: sum(zbalance) == zsupply;

op ztransfer(from: address, to: address, amount: u256 secret(za)) zone(za) {
    require amount <= zbalance[from] else Insufficient;
    zbalance[from] -= amount;
    zbalance[to] += amount;
}

op record(amount: u256 secret(za)) zone(za) {
    last_amount = amount;
}

op snapshot(who: address) zone(za) {
    let b = zbalance[who];
    last_amount = b;
}

op touch(to: address secret(za)) zone(za) {
    seen[to] = true;
}
