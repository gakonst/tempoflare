// Zone canary (accepted): the public fee estimate reads only public usage;
// a zone's gas use leaves its zone only as a declassified aggregate at
// settlement.
ledger zone_fee_estimate_scoped;

state zgas_used: u256 secret(za);
state public_gas_used: u256;
state settled_zone_gas: u256;
state base_fee: u256;

op public_block(gas: u256) {
    require gas <= max_u256 - public_gas_used else Overflow;
    public_gas_used += gas;
}

op zone_block(gas: u256) zone(za) {
    require gas <= max_u256 - zgas_used else Overflow;
    zgas_used += gas;
}

op update_base_fee() {
    base_fee = public_gas_used;
}

op settle() declassifier(za) {
    let total = declassify(zgas_used);
    require total <= max_u256 - settled_zone_gas else Overflow;
    settled_zone_gas += total;
    zgas_used -= total;
}
