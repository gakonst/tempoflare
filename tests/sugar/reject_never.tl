// tl0c: error 183: fn f() -> ! must never return (capck.tl's rule: a
// top-level exit, a call of a function that never returns, or a trap);
// this one returns when x is 0.
fn stop(x: u64) -> ! {
    if x != 0 {
        exit(x);
    }
    return 0;
}
fn main() -> u64 {
    stop(0);
    return 0;
}
@legacy;
