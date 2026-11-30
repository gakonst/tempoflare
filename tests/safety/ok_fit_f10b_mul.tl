const MAXV = 18446744073709551615;
@total fn stop() -> u64 { return 0; }
@total fn f(x: u64, y: u64, c: u64) -> u64 {
    if y == 0 { return 0; }
    if x > MAXV / y { return 0; }
    return y * x;
}
fn main() -> u64 { return f(1, 2, 3) & 1; }
