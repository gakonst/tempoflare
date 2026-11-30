// expect: exit 0
// expect: stdout "1\n18446744073709551614\n4294967296\n1\n18446744073709551611\n2\n18446744073709551612\n4\n18446744073709551615\n1\n0\n1\n0\n0\n"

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

fn main() -> u64 {
    let m = 18446744073709551615;
    print(wadd(m, 2));
    print(wsub(1, 3));
    print(wmul(4294967296, 4294967297));
    print(wmul(m, m));
    print(neg(5));
    print(wadd(neg(5), 7));
    print(sar(neg(16), 2));
    print(sar(16, 2));
    print(sar(neg(1), 63));
    print(slt(neg(1), 0));
    print(slt(0, neg(1)));
    print(slt(3, 4));
    print(slt(4, 4));
    print(neg(0));
    return 0;
}
@legacy;
