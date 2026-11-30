// mulhi(a, b), the high word of a * b, is at most floor(A * B / 2^64) for
// a <= A and b <= B. With any a and k6's constant 2^32 + 977 it is below
// 2^33, so the reduction's h * 2^31 fits in 64 bits and @range(2^33 - 1)
// holds h; with both factors below 2^40 it is below 2^16 and indexes a
// 65536-entry table.
// Runs: exit 0.
@range(8589934591) var top: u64;
var tab: [u64; 65536];
@total fn fold(a: u64) -> u64 {
    let h = mulhi(a, 4294968273);
    top = h;
    return h * 2147483648;
}
@total @pre(a < 1099511627776 && b < 1099511627776) fn pick(a: u64, b: u64) -> u64 {
    return tab[mulhi(a, b)];
}
fn main() -> u64 {
    tab[1] = 7;
    if fold(18446744073709551615) != 9223374132798816256 { return 1; }
    if top != 4294968272 { return 2; }
    if pick(1099511627775, 1099511627775) != 0 { return 3; }
    return pick(4294967296, 4294967296) - 7;
}
@legacy;
