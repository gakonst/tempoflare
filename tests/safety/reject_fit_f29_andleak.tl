const MAXV = 18446744073709551615;
@total fn f(x: u64, y: u64, c: u64) -> u64 {
    if x <= y && c > 5 {
        return 0;
    }
    return y - x;
}
fn main() -> u64 { return f(1, 2, 3) & 1; }
