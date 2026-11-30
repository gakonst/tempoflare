// expect: exit 42
// A number or const on the left of an operator whose right operand is not
// simple comes back after the right operand (no push and pop): the same
// values and traps for every operator, the comparisons swapped.
const K = 100;
fn f(x: u64) -> u64 { return x + 1; }
fn main() -> u64 {
    let a = 4;
    if (K + f(a)) != 105 || (K - f(a)) != 95 || (K * f(a)) != 500 { return 1; }
    if (K / f(a)) != 20 || (K % f(a * 2)) != 1 || (7 & f(a)) != 5 { return 2; }
    if (8 | f(a)) != 13 || (1 ^ f(a)) != 4 || (1 << f(a)) != 32 || (K >> f(a)) != 3 { return 3; }
    if (5 == f(a)) == 0 || (5 != f(a)) || (4 < f(a)) == 0 || (5 < f(a)) { return 4; }
    if (5 <= f(a)) == 0 || (6 <= f(a)) || (6 > f(a)) == 0 || (5 >= f(a)) == 0 { return 5; }
    if (3 * f(f(a))) != 18 || (1000000 * f(a)) != 5000000 { return 6; }
    return 37 + f(a) - 5 + (0 * f(a)) + 5;
}
@legacy;
