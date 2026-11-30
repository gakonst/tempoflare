// sugar: _ separators (tl0 had them), u64/u8 suffixes, u64::MAX and u8::MAX.
// Runs: exit 0.
const BIG = 1_000_000;
const MASK = 0xff;
const TOP = 18446744073709551615;
fn main() -> u64 {
    let a = 42;
    let b = 7;
    let c = 0x10_00 + 1_2;
    if a + b != 49 || c != 4108 || BIG != 1000000 || MASK != 255 {
        return 1;
    }
    if TOP - 18_446_744_073_709_551_614 != 1 || 255 + 1 != 256 {
        return 2;
    }
    return 0;
}
@legacy;
