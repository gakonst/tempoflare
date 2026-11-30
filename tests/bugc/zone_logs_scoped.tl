// Zone canary (accepted): every path of the log query goes through the
// zone's declassifier, which only releases the caller's own count.
ledger zone_logs_scoped;

state zlog_count: map[address] u256 secret(za);
state result: map[address] u256;

op zone_emit(owner: address) zone(za) {
    require zlog_count[owner] < max_u256 else Overflow;
    zlog_count[owner] += 1;
}

op query(caller: address, topic0: u256) declassifier(za) {
    result[caller] = declassify(zlog_count[caller]);
}
