// A probe table's insert after the full-table halt: the store writes an
// empty cell (the probe stopped at T[I] == 0, since n < N is proven).
// Runs: exit 0.
const TB_N = 8;
var tb: [u64; TB_N];
fn tb_put(k: u64) -> u64 {
    let i = k & (TB_N - 1);
    let n = 0;
    while n < TB_N && tb[i] != 0 fuel TB_N {
        n = n + 1;
        i = (i + 1) & (TB_N - 1);
    }
    if n == TB_N {
        exit(97);
    }
    tb[i] = k;
    return 0;
}
fn main() -> u64 {
    tb_put(3);
    tb_put(11);
    if tb[3] != 3 || tb[4] != 11 {
        return 1;
    }
    return 0;
}
