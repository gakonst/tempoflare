// expect: trap
// K - x still traps when x > K, with K loaded after the right operand.
fn f(x: u64) -> u64 { return x + 1; }
fn main() -> u64 {
    return 3 - f(5);
}
@legacy;
