// Typed record fields: loads carry their unit, stores take it, plain
// values mix, and K + E names the field too. Runs: exit 0.
unit Gas;
unit Timestamp;
const BE_TIMESTAMP = 8;
const BE_GAS_LIMIT = 16;
field BE_TIMESTAMP: Timestamp;
field BE_GAS_LIMIT: Gas;
var be: [u8; 64];
fn limit_ok(g: Gas) -> u64 {
    return g >= 21000;
}
fn main() -> u64 {
    let e = bufaddr(be);
    let ts: Timestamp = 7;
    store64(e + BE_TIMESTAMP, ts);
    store64(e + BE_GAS_LIMIT, 30000);
    let g = load64(BE_GAS_LIMIT + e);
    let t: Timestamp = load64(e + BE_TIMESTAMP);
    let used: Gas = g - 9000;
    return limit_ok(used) - 1 + (t - 7);
}
@legacy;
