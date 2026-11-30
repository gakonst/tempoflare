// expect: exit 42
// if mulhi(a, b) != 0 branches on mul's carry, and a let x = wmul(a, b)
// right after a then block that leaves reuses the low word (gen.tl
// t0_mulhi_if).
const SC = 1000000000000;
fn spend(g: u64, p: u64) -> u64 {
    if mulhi(g, p) != 0 {
        return 18446744073709551615;
    }
    let x = wmul(g, p);
    if x > 18446744073709551615 - (SC - 1) {
        return 18446744073709551615;
    }
    return (x + (SC - 1)) / SC;
}
fn hi(g: u64, p: u64) -> u64 {
    let r = 0;
    if mulhi(g, p) != 0 {
        r = 1;
    }
    let x = wmul(g, p);
    return r * 2 + (x & 1);
}
fn main() -> u64 {
    if spend(21000, 2000000000) != 42 || spend(4294967296, 4294967296) != 18446744073709551615 {
        return 1;
    }
    if spend(4294967295, 4294967297) != 18446744073709551615 || spend(0, 5) != 0 || spend(3, 333333333333) != 1 {
        return 2;
    }
    if hi(4294967296, 4294967297) != 2 || hi(3, 5) != 1 || hi(18446744073709551615, 3) != 3 {
        return 3;
    }
    return 42;
}
