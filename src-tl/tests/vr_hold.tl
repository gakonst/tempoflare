// node/vr_hold.tl: the ready-count hold trusts the consensus process's
// published in-flight count only while it is fresh and no larger than the
// pending subpool. Cases: fresh (the count is subtracted), a count that lags
// past VRH_STALE_MS, one never published, one from a clock ahead of the
// reader's, one larger than pending (each: every pending entry counts, so
// the RPC holds at least as early as without the count), and the hold's
// hysteresis (hold at n, release below three quarters of n). Exit 0 when
// every case holds, else the failing case's number.

fn vh_case(k: u64, got: u64, want: u64) -> u64 {
    if got != want {
        put_num(k);
        put(' ');
        put_num(got);
        put(' ');
        put_num(want);
        put('\n');
        flush();
        return k;
    }
    return 0;
}

fn main() -> u64 {
    let now = 1000000;
    // fresh: 60,000 pending, 30,000 in flight counted 100 ms ago -> 30,000 ready
    let e = vh_case(1, vrh_count(60000, 30000, now - 100, now), 30000);
    // at the edge of fresh (exactly VRH_STALE_MS old) still trusted
    if e == 0 { e = vh_case(2, vrh_count(60000, 30000, now - VRH_STALE_MS, now), 30000); }
    // lagging past VRH_STALE_MS: all 60,000 count
    if e == 0 { e = vh_case(3, vrh_count(60000, 30000, now - VRH_STALE_MS - 1, now), 60000); }
    // never published
    if e == 0 { e = vh_case(4, vrh_count(60000, 30000, 0, now), 60000); }
    // published by a clock ahead of the reader's
    if e == 0 { e = vh_case(5, vrh_count(60000, 30000, now + 5, now), 60000); }
    // a count larger than pending (a lagging count from before a finalization
    // emptied the pool): all pending count
    if e == 0 { e = vh_case(6, vrh_count(20000, 30000, now - 10, now), 20000); }
    if e == 0 { e = vh_case(7, vrh_count(30000, 30000, now - 10, now), 0); }
    // a lagging count never makes the hold release earlier than the total
    // would: with n = 24,000, 60,000 pending and a stale 50,000 in flight it holds
    if e == 0 { e = vh_case(8, vrh_want(vrh_count(60000, 50000, now - 900, now), 24000, 0), 1); }
    // hysteresis: holds at n, keeps holding down to three quarters of n
    if e == 0 { e = vh_case(9, vrh_want(24000, 24000, 0), 1); }
    if e == 0 { e = vh_case(10, vrh_want(23999, 24000, 0), 0); }
    if e == 0 { e = vh_case(11, vrh_want(18000, 24000, 1), 1); }
    if e == 0 { e = vh_case(12, vrh_want(17999, 24000, 1), 0); }
    if e != 0 {
        return 1;
    }
    put('o');
    put('k');
    put('\n');
    flush();
    return 0;
}
