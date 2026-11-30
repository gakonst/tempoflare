// tl0c: error 128 line 15. #460: a full probe table fell through. The
// probe also stops when n reaches TB_N, with tb[i] a live cell, and the
// store then overwrites it: the full-table halt is missing.
const TB_N = 8;
var tb: [u64; TB_N];
fn tb_put(k: u64) -> u64 {
    let i = k & (TB_N - 1);
    let n = 0;
    while n < TB_N && tb[i] != 0 fuel TB_N {
        n = n + 1;
        i = (i + 1) & (TB_N - 1);
    }
    // the old code: no "if n == TB_N { exit(97); }" here
    let z = 0;
    tb[i] = k + z;
    return 0;
}
fn main() -> u64 {
    tb_put(3);
    return 0;
}
