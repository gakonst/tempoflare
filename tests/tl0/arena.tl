// expect: exit 0
// expect: stdout "8\n0\n0\n123456789\n255\n500500\n7\n0\n9\n"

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
    let a = arena_alloc(3);
    let b = arena_alloc(16);
    print(b - a);
    print(a % 8);
    print(load64(b) + load64(b + 8) + load8(a));
    store64(b, 123456789);
    store8(a, 255);
    print(load64(b));
    print(load8(a));
    // a list of 1000 nodes (value, next), summed by walking it
    let head = 0;
    let i = 1;
    while i <= 1000 fuel 1000 {
        let n = arena_alloc(16);
        store64(n, i);
        store64(n + 8, head);
        head = n;
        i = i + 1;
    }
    let s = 0;
    while head != 0 fuel 1001 {
        s = s + load64(head);
        head = load64(head + 8);
    }
    print(s);
    let big = arena_alloc(500000000);
    store8(big + 499999999, 7);
    print(load8(big + 499999999));
    let m = mmap(8192);
    print(load64(m + 8184));
    store64(m + 8184, 9);
    print(load64(m + 8184));
    return 0;
}
@legacy;
