// expect: exit 0
// expect: stdout "9592\n99991\n"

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

const N = 100000;
var composite: [u8; N];
var primes: [u64; 10000];
fn main() -> u64 {
    let count = 0;
    let i = 2;
    while i < N fuel N {
        if composite[i] == 0 {
            primes[count] = i;
            count = count + 1;
            let j = i * i;
            while j < N fuel N { composite[j] = 1; j = j + i; }
        }
        i = i + 1;
    }
    print(count);
    print(primes[count - 1]);
    return 0;
}
@legacy;
