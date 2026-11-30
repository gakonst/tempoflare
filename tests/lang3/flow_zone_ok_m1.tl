// lang3 flow mutant of flow_zone_ok.tl (withdraw without declassify: its public credit reveals the zone balance check): must be rejected.
// Tempo Zones keep it: the amount and address of each deposit and
// withdrawal stay public; balances, transfers and fees inside the zone are
// secret(za). The fee is a secret fee-oracle input of the zone.
ledger zone_portal;

const TREASURY: address = 0x7e5;

state balance: map[address] u256;
state supply: u256;
state zbalance: map[address] u256 secret(za);
state zfees: u256 secret(za);
extern zfee: u256 secret(za);

invariant conserve: sum(balance) + sum(zbalance) + zfees == supply;

op mint(to: address, amount: u256) {
    require amount <= max_u256 - supply else Overflow;
    supply += amount;
    balance[to] += amount;
}

// Public amount in, secret balance up: raising a label is allowed.
op deposit(who: address, amount: u256) zone(za) {
    require amount <= balance[who] else Insufficient;
    balance[who] -= amount;
    zbalance[who] += amount;
}

// A zone-private transfer: recipient, amount and fee are secret(za), and
// so is whether it reverts; it writes only secret(za) state.
op ztransfer(from: address, to: address secret(za), amount: u256 secret(za)) zone(za) {
    require zfee <= zbalance[from] else Insufficient;
    require amount <= zbalance[from] - zfee else Insufficient;
    let charge = amount + zfee;
    zbalance[from] -= charge;
    zbalance[to] += amount;
    zfees += zfee;
}

// A withdrawal reveals that the balance covered it, on purpose.
op withdraw(who: address, amount: u256) declassifier(za) {
    require amount <= zbalance[who] else Insufficient;
    zbalance[who] -= amount;
    balance[who] += amount;
}

// A declassified aggregate: the zone's fees since the last settlement, not
// any one transfer's.
op settle_fees() declassifier(za) {
    let total = declassify(zfees);
    balance[TREASURY] += total;
    zfees -= total;
}
