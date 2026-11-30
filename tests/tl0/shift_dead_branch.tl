// expect: exit 7
// A shift by a local in a branch its own condition rules out: the safety
// pass's interval for s there is empty (lo > hi), which tl0c/safety.tl's
// << transfer used as a shift count, trapping the compiler itself.
fn f(a: u64) -> u64 {
    let s = 100;
    if s == 0 {
        return a << s;
    }
    if s {
    } else {
        return a << s;
    }
    return a + 6;
}
fn main() -> u64 { return f(1); }
@legacy;
