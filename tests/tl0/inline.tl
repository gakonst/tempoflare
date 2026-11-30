// expect: exit 0
// expect: stdout "1\n2\n3\n123\n6\n5\n9\n5\n3\n2\n6\n45\n242\n1041\n77\n42\n4\n1140\n1\n1\n0\n1\n102\n7\n"
// Calls tl0c inlines (src-tl/tl0c/gen.tl, inlining) behave as calls:
// arguments run once each, in order (note prints its argument); a
// parameter bound to the caller's local, one the body assigns, early
// returns, a loop in the body, nested inlining (twice, quad), a real call
// inside an inlined body (note's print), globals the body reads and
// writes while the caller has a local of the same name, a bounds check in
// the body, and an inlined result with several returns used as a
// condition and as a bound.

var obuf: [u8; 32];
var g: u64;
var arr: [u64; 8];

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

fn note(v: u64) -> u64 { print(v); return v; }
fn add3(a: u64, b: u64, c: u64) -> u64 { return a * 100 + b * 10 + c; }
fn first(a: u64, b: u64) -> u64 { return a; }
fn bump(a: u64) -> u64 { a = a + 1; return a; }
fn clamp(x: u64, hi: u64) -> u64 { if x > hi { return hi; } return x; }
fn sum_to(n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel 100 { s = s + i; i = i + 1; }
    return s;
}
fn twice(x: u64) -> u64 { return add3(0, x, x); }
fn quad(x: u64) -> u64 { return twice(twice(x)); }
fn getg() -> u64 { return g; }
fn setg(v: u64) -> u64 { g = v; return 0; }
fn at(i: u64) -> u64 { return arr[i]; }
fn addg(x: u64) -> u64 { g = g + x; }
fn lt3(x: u64) -> u64 { if x == 0 { return 1; } return x < 3; }
fn small(x: u64) -> u64 { if x == 0 { return 7; } return x & 1; }

fn main() -> u64 {
    print(add3(note(1), note(2), note(3)));
    let x = 5;
    print(bump(x));
    print(x);
    print(first(x, note(9)));
    print(clamp(7, 3));
    print(clamp(2, 3));
    print(clamp(x, 10) + clamp(x, 1));
    print(sum_to(10));
    print(quad(2));
    setg(41);
    let g = 1000;
    print(getg() + g);
    arr[3] = 77;
    print(at(3));
    addg(1);
    print(getg());
    print(add3(twice(1), note(4), quad(0)));
    if clamp(x, 3) == 3 { print(1); } else { print(0); }
    if lt3(0) { print(1); } else { print(0); }
    if lt3(5) { print(1); } else { print(0); }
    if lt3(2) { print(1); } else { print(0); }
    let i = 0;
    let t = 0;
    while i < 8 fuel 8 {
        arr[i] = i;
        t = t + at(i) * clamp(i, 4);
        i = i + 1;
    }
    print(t);
    print(arr[small(0)]);
    return 0;
}
@legacy;
