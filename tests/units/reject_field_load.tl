// tl0c: error 112 line 15. A record's fields typed once at their offsets
// ("field K: U;"): load64(E + K) is a K's unit wherever it goes, so the
// block environment's timestamp passed as its gas limit is 112.
unit Gas;
unit Timestamp;
const BE_TIMESTAMP = 8;
const BE_GAS_LIMIT = 16;
field BE_TIMESTAMP: Timestamp;
field BE_GAS_LIMIT: Gas;
fn limit_ok(g: Gas) -> u64 {
    return g > 21000;
}
fn check(env: u64) -> u64 {
    let lim = load64(env + BE_GAS_LIMIT);
    return limit_ok(lim) + limit_ok(load64(env + BE_TIMESTAMP));
}
fn main() -> u64 {
    return 0;
}
@legacy;
