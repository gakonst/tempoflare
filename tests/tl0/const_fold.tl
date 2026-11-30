// expect: exit 42
// Constant operands fold (K1 op K2: + - & | ^ >> and the comparisons) to
// the value the runtime op gives; one that would trap still traps (see
// const_fold_trap.tl); x + 0, x - 0, x | 0 and x ^ 0 emit nothing.
const A = 134217728;
const B = 16;
fn main() -> u64 {
    let x = A - B;
    if x != 134217712 { return 1; }
    if (A + B) != 134217744 || (A & 0xff) != 0 || (A | 1) != 134217729 || (5 ^ 3) != 6 { return 2; }
    if (A >> 20) != 128 || (7 >> 64 - 63) != 3 { return 3; }
    if (3 < 4) != 1 || (4 <= 3) != 0 || (5 == 5) != 1 || (5 != 5) != 0 || (9 > 8) != 1 || (8 >= 9) != 0 { return 4; }
    if 100 < 99 || 160 >= 0xa0 == 0 { return 5; }
    let y = 40;
    if (y + 0) != 40 || (y - 0) != 40 || (y | 0) != 40 || (y ^ 0) != 40 { return 6; }
    // a large right constant: 2^63 + 1 - 1
    if (1 + 9223372036854775807) != 9223372036854775808 { return 7; }
    return 2 + y + 0;
}
@legacy;
