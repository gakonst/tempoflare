// expect: exit 42
// Globals over 1 MiB are laid out by size class after the small ones
// (tl0c/parse.tl layout_vars), so a 4 MiB array declared after a 3 GiB one
// still lands below 2 GiB, where each element read is one [disp32 + index]
// operand. Laid out in declaration order it sat past 3 GiB, each read a
// movabs of its base first, and sum8 took over its budget.
var big: [u8; 3221225472];
var mid: [u64; 524288];

@insns(76)
fn sum8(i: u64) -> u64 {
    if i >= 524280 {
        return 0;
    }
    return mid[i] + mid[i + 1] + mid[i + 2] + mid[i + 3] +
        mid[i + 4] + mid[i + 5] + mid[i + 6] + mid[i + 7];
}

fn main() -> u64 {
    big[3221225471] = 2;
    let k = 0;
    while k < 8 fuel 8 {
        mid[1000 + k] = 5;
        k = k + 1;
    }
    return sum8(1000) + big[3221225471];
}
