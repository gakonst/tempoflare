// expect: reject
// expect: PENDING
const W_SLOTS = 4;
const W_LIMBS = W_SLOTS * 8;
const MIX = ((W_LIMBS << 2) | 3) ^ 1 & 255;
const BIG = (1 << 63) - 1 + (1 << 63);
struct S { a: [u8; W_SLOTS - 1], b: [u64; LATER], c: u64, }
var buf: [u8; W_LIMBS + 2];
var words: [u64; (W_SLOTS - 1) * 2];
var s: S;
fn main() -> u64 {
    let t: [u8; (W_SLOTS)] = 0;
    write(1, buf, 0, W_LIMBS + 2);
    words[5] = 7;
    s.a[2] = 1;
    if BIG != 18446744073709551615 { return 1; }
    return MIX + words[5] + LATER + s.a[2] + t;
}
const LATER = 1;
var after: [u8; LATER];
@legacy;
