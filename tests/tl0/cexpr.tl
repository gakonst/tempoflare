// expect: exit 138
// expect: stdout "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"

const W_SLOTS = 4;
const W_LIMBS = W_SLOTS * 8;
const MIX = ((W_LIMBS << 2) | 3) ^ 1 & 255;
const BIG = (1 << 63) - 1 + (1 << 63);
var buf: [u8; W_LIMBS + 2];
var words: [u64; (W_SLOTS - 1) * 2];
fn main() -> u64 {
    write(1, buf, 0, W_LIMBS + 2);
    words[5] = 7;
    if BIG != 18446744073709551615 { return 1; }
    if 100 % 7 != 2 { return 2; }
    return MIX + words[5] + LATER;
}
const LATER = 1;
var after: [u8; LATER];
@legacy;
