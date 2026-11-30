// sugar: _ separators (tl0 had them), u64/u8 suffixes, u64::MAX and u8::MAX.
// Runs: exit 0.
const BIG = 1_000_000u64;
const MASK = 0xffu64;
const TOP = u64::MAX;
fn main() -> u64 {
    let a = 42u64;
    let b = 7u8;
    let c = 0x10_00u64 + 1_2u8;
    if a + b != 49 || c != 4108 || BIG != 1000000 || MASK != u8::MAX {
        return 1;
    }
    if TOP - 18_446_744_073_709_551_614 != 1 || u8::MAX + 1 != 256 {
        return 2;
    }
    return 0;
}
#![legacy]
