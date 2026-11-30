// A @rec depth is the first parameter as the caller passed it. A local of
// its name (down) or a store to it (back) would make the "r - 1" at the
// call a fresh value: both are 69, else main traps at its depth guard.
@rec(4) @pre(r >= 1) fn down(r: u64, n: u64) -> u64 {
    if n == 0 { return 0; }
    if n > 0 {
        let r = 1000000000;
        return down(r - 1, n - 1);
    }
    return 0;
}
@rec(4) @pre(r >= 1) fn back(r: u64, n: u64) -> u64 {
    r = 1000000000;
    if n == 0 { return 0; }
    return back(r - 1, n - 1);
}
fn main() -> u64 {
    let a = down(4, 100000000);
    return a | back(4, 100000000);
}
