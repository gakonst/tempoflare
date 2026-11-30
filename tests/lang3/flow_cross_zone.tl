// lang3 flow (rejected): a cross-zone read. An op of zone za reads zone
// zb's balances in a require, and writes za's secret into zb's state; a
// public op reads a zone's balance.
ledger two_zones;

state abal: map[address] u256 secret(za);
state bbal: map[address] u256 secret(zb);
state total: u256;

op bridge(who: address, amount: u256) zone(za) {
    require amount <= bbal[who] else Insufficient;
    require amount <= abal[who] else Insufficient;
    abal[who] -= amount;
    bbal[who] = abal[who];
}

op audit(who: address) {
    require abal[who] <= total else Bad;
}
