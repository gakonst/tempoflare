// expect: exit 0
// expect: stdin "ab\ncd\n\nxyz"
// expect: stdout "10\n3\n"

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

var buf: [u8; 4096];
fn main() -> u64 {
    let bytes = 0;
    let lines = 0;
    while 1 fuel 100000000 {
        let r = read(0, buf, 0, 4096);
        if r == 0 { break; }
        let i = 0;
        while i < r fuel 4097 {
            if buf[i] == '\n' { lines = lines + 1; }
            i = i + 1;
        }
        bytes = bytes + r;
    }
    print(bytes);
    print(lines);
    return 0;
}
@legacy;
