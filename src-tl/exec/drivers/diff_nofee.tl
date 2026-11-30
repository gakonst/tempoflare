// tl-exec differential: the fee hook of the plain statedump / diffgen builds
// (dump.tl dp_run): no fee settlement, so nothing to set up or count.
fn dp_fee_before() -> u64 {
    return 0;
}

@total fn dp_fee_logs() -> u64 {
    return 0;
}

// Plain exec has no handler-appended fee receipt log.
@total fn dp_fee_dump_logs() -> u64 {
    return 0;
}
