// EIP-7702 authorization scratch (tx.tl tz_apply_auths): the r || s it
// hands to ecrecover stays inside tx.tl's scratch block, so the word after
// it (authorization 0's chain id, the next arena block) is unchanged. Exit
// 0 ok, 1 when that word changed.

// The word past the scratch block: tz_init allocates tz_auth right after
// tz_t's 32 * 16 bytes, so it is authorization 0's chain id.
@trusted("tz_auth is the 32 * 6 * TZ_MAXAUTH-byte block tz_init made (its only assignment), at least 32 bytes; halts unless it starts where tz_t's 512-byte scratch block ends") @span(return, 32) fn as_guard() -> u64 {
    if tz_t == 0 || tz_auth != tz_t + 512 { rt_fatal(99); return 0; }
    return tz_auth;
}

fn main() -> u64 {
    exec_init();
    let a = tz_auth;
    w_zero(a);                       // chain id 0: any chain
    w_zero(a + 32);
    w_zero(a + 64);                  // nonce 0
    w_zero(a + 96);                  // y parity 0
    w_set64(a + 128, 1);             // r
    w_set64(a + 160, 1);             // s (below n / 2)
    tz_nauth = 1;
    let k = 0;
    let before = 0;
    while k < 32 fuel 32 {
        before = wadd(before, wmul(span_ld8(as_guard(), 32, k), k + 1));
        k = k + 1;
    }
    tz_apply_auths();
    let after = 0;
    k = 0;
    while k < 32 fuel 32 {
        after = wadd(after, wmul(span_ld8(as_guard(), 32, k), k + 1));
        k = k + 1;
    }
    if after != before {
        return 1;
    }
    return 0;
}
