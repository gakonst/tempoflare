// Report-only (violations expected: autototal marks each fn @total).
// Fuel caps: a loop that steps n by one top-level "n = n + 1;" passes its
// head at most fuel + 1 times, so n stays at most 80 there. digits_ok's
// d81[n] is proven; digits_short's d80[n] is not (n may be 80 when the
// body runs off the end of its fuel). A step written twice adds both
// (sf_gain_ok): digits_twice's n stays at most 2 * 40 = 80, so its d81[n]
// is proven too.
var d81: [u8; 81];
var d80: [u8; 80];

fn digits_ok(x: u64) -> u64 {
    let n = 0;
    let v = x;
    while 1 fuel 80 {
        d81[n] = '0' + v % 10;
        v = v / 10;
        n = n + 1;
        if v == 0 {
            return n;
        }
    }
    return n;
}

fn digits_short(x: u64) -> u64 {
    let n = 0;
    let v = x;
    while 1 fuel 80 {
        d80[n] = '0' + v % 10;
        v = v / 10;
        n = n + 1;
        if v == 0 {
            return n;
        }
    }
    return n;
}

fn digits_twice(x: u64) -> u64 {
    let n = 0;
    let v = x;
    while 1 fuel 40 {
        d81[n] = '0' + v % 10;
        v = v / 100;
        n = n + 1;
        n = n + 1;
        if v == 0 {
            return n;
        }
    }
    return n;
}

fn main() -> u64 {
    return digits_ok(12345) + digits_short(678) + digits_twice(9);
}
