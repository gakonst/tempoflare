// sugar: fn f() -> ! is fn f() -> u64 whose body never returns (exit, a
// call of such a function, a trap), checked by capck.tl's rule (183).
// Runs: exit 7.
fn die(code: u64) -> u64 {
    exit(code);
}
fn fail() -> u64 {
    die(7);
}
fn main() -> u64 {
    let x = 3;
    if x == 3 {
        fail();
    }
    return 0;
}
@legacy;
