// expect: exit 0
// mulhi against a 32-bit-digit schoolbook product, adc/sbb against wadd/wsub
// and comparisons, rotl/rotr against shifts, not against xor, on 4000
// SplitMix64 inputs plus edge values.
const M32 = 4294967295;
const MAX = 18446744073709551615;
var rng: u64;

fn next() -> u64 {
    rng = wadd(rng, 11400714819323198485);
    let z = rng;
    z = wmul(z ^ (z >> 30), 13787848793156543929);
    z = wmul(z ^ (z >> 27), 10723151780598845931);
    return z ^ (z >> 31);
}

fn school_hi(a: u64, b: u64) -> u64 {
    let a0 = a & M32;
    let a1 = a >> 32;
    let b0 = b & M32;
    let b1 = b >> 32;
    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;
    let mid = (p00 >> 32) + (p01 & M32) + (p10 & M32);
    return p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
}

fn check(a: u64, b: u64, c: u64, n: u64) -> u64 {
    if mulhi(a, b) != school_hi(a, b) { return 1; }
    let s = wadd(wadd(a, b), c);
    let cy = wadd(a, b) < a || s < wadd(a, b);
    if adc(a, b, c) != s || carry() != cy { return 2; }
    let d = wsub(wsub(a, b), c);
    let bw = b > a || (b == a && c == 1);
    if sbb(a, b, c) != d || carry() != bw { return 3; }
    let l = a;
    let rr = a;
    if n != 0 {
        l = (a << n) | (a >> (64 - n));
        rr = (a >> n) | (a << (64 - n));
    }
    if rotl(a, n) != l || rotr(a, n) != rr { return 4; }
    if not(a) != a ^ MAX { return 5; }
    return 0;
}

fn main() -> u64 {
    rng = 7;
    let i = 0;
    while i < 4000 fuel 4000 {
        let a = next();
        let b = next();
        let x = next();
        // Small and large operands too: mask some draws.
        if x & 3 == 1 { a = a & M32; }
        if x & 12 == 4 { b = b >> (x >> 58); }
        let e = check(a, b, (x >> 8) & 1, (x >> 16) & 63);
        if e != 0 { return e; }
        i = i + 1;
    }
    let e = check(MAX, MAX, 1, 63);
    if e != 0 { return 10 + e; }
    e = check(0, MAX, 1, 0);
    if e != 0 { return 20 + e; }
    e = check(MAX, 0, 0, 1);
    if e != 0 { return 30 + e; }
    return 0;
}
@legacy;
