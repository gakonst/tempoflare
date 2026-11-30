// expect: exit 42
// Small globals (at most 1 MiB, tl0c/parse.tl GV_SMALL) are laid out ahead of
// the large ones whatever the declaration order, so a 3 GiB array declared
// first leaves them below 2 GiB, where each read is one [disp32] operand of
// the add. Laid out in declaration order the 16 scalars sat past 3 GiB, each
// read a movabs and a load through it, and sum16 took over twice its budget.
var big: [u8; 3221225472];
var x0: u64;
var x1: u64;
var x2: u64;
var x3: u64;
var x4: u64;
var x5: u64;
var x6: u64;
var x7: u64;
var x8: u64;
var x9: u64;
var x10: u64;
var x11: u64;
var x12: u64;
var x13: u64;
var x14: u64;
var x15: u64;

@insns(48)
fn sum16() -> u64 {
    return x0 + x1 + x2 + x3 + x4 + x5 + x6 + x7 +
        x8 + x9 + x10 + x11 + x12 + x13 + x14 + x15;
}

fn main() -> u64 {
    big[3221225471] = 2;
    x0 = 2;
    x1 = 2;
    x2 = 2;
    x3 = 2;
    x4 = 2;
    x5 = 2;
    x6 = 2;
    x7 = 2;
    x8 = 2;
    x9 = 2;
    x10 = 2;
    x11 = 2;
    x12 = 2;
    x13 = 2;
    x14 = 2;
    x15 = 10;
    return sum16() + big[3221225471];
}
