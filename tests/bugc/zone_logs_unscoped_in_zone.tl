// Zone canary (must be rejected): a zone-side log query whose zero-topic fast path
// returns before the caller scope check, copying another account's private
// log count into a public result.
ledger zone_logs_unscoped;

state zlog_count: map[address] u256 secret(za);
state result: map[address] u256;

op zone_emit(owner: address) zone(za) {
    require zlog_count[owner] < max_u256 else Overflow;
    zlog_count[owner] += 1;
}

op query(caller: address, owner: address, topic0: u256) zone(za) {
    if topic0 == 0 {
        result[caller] = zlog_count[owner];
    }
}
