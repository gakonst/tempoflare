// expect: exit 42
// Constant chains fold to one immediate (gen.tl t0_cx_d): as operands of a
// comparison, of arithmetic and leading an expression, with parentheses
// and precedence kept.
const A = 100;
const B = 16;
const S = 1000000000000;
fn f(x: u64) -> u64 {
    if x >= A - B {
        return 1;
    }
    if x < (A - B) / 2 + 1 {
        return 2 + x * 0;
    }
    return 3;
}
fn main() -> u64 {
    let x = 40;
    let r = f(84) + f(43) * 10 + f(42) * 100;
    if r != 1 + 30 + 200 {
        return 1;
    }
    let y = A - B * 2 + x;
    if y != 108 || A - B - 4 != 80 || 2 * 3 + 4 * 5 != 26 || (1 << 4) + 1 != 17 {
        return 2;
    }
    let z = x + (S - 1);
    if z != 1000000000039 || (x & (A | B)) != 32 || x - (B - 1) != 25 || 18446744073709551615 - (S - 1) != 18446743073709551616 {
        return 3;
    }
    return x + 2;
}
