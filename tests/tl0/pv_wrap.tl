// expect: exit 42
// wadd wraps (no carry check to drop), and a proven loop step next to it
// still counts: (2^64 - 1) + 43 wraps to 42.
fn main() -> u64 {
    let s = 0;
    let i = 0;
    while i < 43 fuel 43 {
        s = wadd(s, 18446744073709551615);
        i = i + 1;
    }
    return wadd(s, 85);
}
