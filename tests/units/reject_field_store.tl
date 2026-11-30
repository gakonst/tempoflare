// tl0c: error 110 line 12. store64 into a typed field takes its unit: a
// timestamp written into the gas-limit word.
unit Gas;
unit Timestamp;
const BE_TIMESTAMP = 8;
const BE_GAS_LIMIT = 16;
field BE_TIMESTAMP: Timestamp;
field BE_GAS_LIMIT: Gas;
var be: [u8; 64];
fn set(ts: Timestamp, g: Gas) -> u64 {
    store64(bufaddr(be) + BE_TIMESTAMP, ts);
    store64(bufaddr(be) + BE_GAS_LIMIT, ts);
    return g - g;
}
fn main() -> u64 {
    return set(1, 2);
}
@legacy;
