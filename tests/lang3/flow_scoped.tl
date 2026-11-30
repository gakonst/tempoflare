// lang3 flow (rejected): scope rules. A secret(za) parameter on a public op,
// and a guard (a proof obligation, not a runtime check) that declassifies.
ledger zone_scoped;

state zbalance: map[address] u256 secret(za);
state cap: u256;

guard under_cap: declassify(amount) <= cap before zbalance;

op credit(who: address, amount: u256 secret(za)) {
    cap = 1;
}

op zcredit(who: address, amount: u256) zone(za) {
    require amount <= cap else OverCap;
    require amount <= max_u256 - zbalance[who] else Overflow;
    zbalance[who] += amount;
}
