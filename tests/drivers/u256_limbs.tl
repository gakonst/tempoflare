// u256 limb driver (rt.tl u256.tl tests/drivers/u256_limbs.tl): per
// pseudo-random pair a, b prints a, b, a + b with its carry, a - b with its
// borrow, cmp(a, b) and a * 10 + 7 with its overflow flag. Frozen from
// tests/selfhost_parse.rs against tempolang::num as tests/golden/u256.
var x: u64;
fn next() -> u64 {
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    return x;
}
fn rand(d: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        let r = next() % 4;
        let v = 0;
        if r == 1 { v = U64_MAX; }
        if r >= 2 { v = next(); }
        limb[d * 4 + i] = v;
        i = i + 1;
    }
    return 0;
}
fn line(a: u64, f: u64) -> u64 {
    u_put(a);
    put(' ');
    put_num(f);
    put('\n');
    return 0;
}
fn main() -> u64 {
    x = 88172645463325252;
    let k = 0;
    while k < 2000 fuel 2000 {
        rand(0);
        rand(1);
        line(0, 0);
        line(1, 0);
        line(2, u_add(2, 0, 1));
        line(3, u_sub(3, 0, 1));
        put_num(u_cmp(0, 1));
        put('\n');
        u_copy(4, 0);
        line(4, u_mul_small_add(4, 10, 7));
        k = k + 1;
    }
    flush();
    return 0;
}
@legacy;
