// Zone canary (must be rejected): a public fee estimate computed from a
// zone's private gas use. Public fee readers would learn zone activity.
ledger zone_fee_estimate_leak;

state zgas_used: u256 secret(za);
state base_fee: u256;

op zone_block(gas: u256) zone(za) {
    require gas <= max_u256 - zgas_used else Overflow;
    zgas_used += gas;
}

op update_base_fee() {
    base_fee = zgas_used;
}
