// expect: exit 3
// An inferred overflow need is not checked against its worst case on
// entry: f's v + g needs room for g's largest value (7, set() may store
// it), which main's call does not give (v = 2^64 - 4). The need keeps the
// sum's carry check (tl0c/safety.tl sf_pv_taint), and at run time g is 0,
// so the sum does not wrap and f returns. (Reduced from fuzz_tlc run seed
// 2119630982.)
var g: u64;
fn set() -> u64 {
    if g == 1 {
        g = 7;
    }
    return 0;
}
fn f(v: u64) -> u64 {
    let w: u64 = (v + g || 0) <= 0;
    return 3 + w;
}
fn main() -> u64 {
    set();
    return f(18446744073709551612);
}
@legacy;
