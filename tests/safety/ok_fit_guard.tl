// A guard x > K - y (or x > K / y) that fails bounds x + y (x * y) by K,
// so the sum and the product after it fit in a u64; and a deep @rec with
// fan-out 2, whose cost is past the u64 range, still proves its depth.
// Runs: exit 0.
const MAXV = 18446744073709551615;
@total fn stop() -> u64 {
    return 0;
}
@total fn add_checked(a: u64, b: u64) -> u64 {
    if a > MAXV - b {
        return stop();
    }
    return a + b;
}
@total fn mul_checked(a: u64, b: u64) -> u64 {
    if b == 0 {
        return 0;
    }
    if a > MAXV / b {
        return stop();
    }
    return a * b;
}
@total fn digits(v: u64, d: u64) -> u64 {
    if v > MAXV / 10 {
        return 0;
    }
    let m = v * 10;
    if m > MAXV - d {
        return 0;
    }
    return m + d;
}
@rec(4000) @total fn tree(dep: u64, n: u64) -> u64 {
    if dep == 0 {
        return 0;
    }
    if n < 2 {
        return n;
    }
    return wadd(tree(dep - 1, n - 1), tree(dep - 1, n - 2));
}
fn main() -> u64 {
    return add_checked(1, 2) + mul_checked(2, 3) + digits(4, 5) + tree(4000, 3) - 56;
}
@legacy;
