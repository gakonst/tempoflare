// expect: exit 0
// expect: stdout "75025\n21\n333833500\n6\n4\n"

var obuf: [u8; 32];
fn print(v: u64) -> u64 {
    let n = 0;
    let t = v;
    while 1 fuel 21 {
        n = n + 1;
        t = t / 10;
        if t == 0 { break; }
    }
    let i = n;
    while i > 0 fuel 21 {
        i = i - 1;
        obuf[i] = '0' + v % 10;
        v = v / 10;
    }
    obuf[n] = '\n';
    write(1, obuf, 0, n + 1);
    return 0;
}

fn fib(n: u64) -> u64 {
    if n < 2 { return n; }
    return fib(n - 1) + fib(n - 2);
}
fn gcd(a: u64, b: u64) -> u64 {
    while b != 0 fuel 1000 {
        let t = a % b;
        a = b;
        b = t;
    }
    return a;
}
fn main() -> u64 {
    print(fib(25));
    print(gcd(1071, 462));
    let s = 0;
    let i = 1;
    while i <= 1000 fuel 1000 { s = s + i * i; i = i + 1; }
    print(s);
    print((1 << 40) >> 38 | 3 ^ 1 & 7);
    print(!0 + !5 + (2 < 3) + (3 <= 3) + (4 > 5) + (5 >= 6) + (1 == 1) + (1 != 1));
    return 0;
}
@legacy;
