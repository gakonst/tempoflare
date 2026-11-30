// lang3 flow (rejected): a require on a secret balance reverts the whole
// op, so a public counter written in the same op shows whether the zone
// balance covered the amount.
ledger zone_revert;

state zbalance: map[address] u256 secret(za);
state zsupply: u256 secret(za);
state transfers: u256;

invariant conserve: sum(zbalance) == zsupply;

op ztransfer(from: address, to: address, amount: u256) zone(za) {
    require transfers < max_u256 else Overflow;
    require amount <= zbalance[from] else Insufficient;
    transfers += 1;
    zbalance[from] -= amount;
    zbalance[to] += amount;
}
