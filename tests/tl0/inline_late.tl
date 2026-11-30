// expect: exit 0
// expect: stdout "1\n2\n3\n123\n6\n5\n9\n5\n3\n2\n8\n45\n242\n1041\n77\n42\n1\n0\n4\n1100\n1\n0\n1\n0\n7\n"
// Calls of @total functions on no call-graph cycle defined later in the
// source, which tl0c inlines in the caller's own body (src-tl/tl0c/gen.tl,
// il_order), behave as calls: arguments run once each, in order (note
// prints its argument); a parameter bound to the caller's local, one the
// body assigns, early returns, a loop in the body, nested inlining of a
// later function whose body calls later ones, globals the body reads and
// writes while the caller has a local of the same name, a bounds check in
// the body, results used as conditions; ev and od, a cycle, stay calls.

var obuf: [u8; 32];
var g: u64;
var arr: [u64; 8];

fn main() -> u64 {
    print(add3(note(1), note(2), note(3)));
    let x = 5;
    print(bump(x));
    print(x);
    print(first(x, note(9)));
    print(clamp(7, 3));
    print(clamp(2, 3));
    print(clamp(x, 10) + clamp(x, 1) + clamp(2, 2));
    print(sum_to(10));
    print(quad(2));
    setg(41);
    let g = 1000;
    print(getg() + g);
    arr[3] = 77;
    print(at(3));
    addg(1);
    print(getg());
    if lt3(2) { print(1); } else { print(0); }
    if lt3(5) { print(1); } else { print(0); }
    print(add3(twice(1), note(4), quad(0)) - 4 * 10 + 0);
    print(ev(10));
    print(ev(7));
    print(od(9));
    print(od(4));
    print(arr[small(0)]);
    return 0;
}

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
fn ev(n: u64) -> u64 { if n == 0 { return 1; } return od(n - 1); }
@total fn quad(x: u64) -> u64 { return twice(twice(x)); }
@total fn twice(x: u64) -> u64 { return add3(0, x, x); }
@total fn add3(a: u64, b: u64, c: u64) -> u64 { return wadd(wadd(wmul(a, 100), wmul(b, 10)), c); }
@total fn first(a: u64, b: u64) -> u64 { return a; }
@total fn bump(a: u64) -> u64 { a = wadd(a, 1); return a; }
@total fn clamp(x: u64, hi: u64) -> u64 { if x > hi { return hi; } return x; }
@total @pre(n <= 100) fn sum_to(n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel 100 { s = wadd(s, i); i = i + 1; }
    return s;
}
@total fn getg() -> u64 { return g; }
@total fn setg(v: u64) -> u64 { g = v; return 0; }
@total @pre(i < 8) fn at(i: u64) -> u64 { return arr[i]; }
@total fn addg(x: u64) -> u64 { g = wadd(g, x); }
@total fn lt3(x: u64) -> u64 { if x == 0 { return 1; } return x < 3; }
fn od(n: u64) -> u64 { if n == 0 { return 0; } return ev(n - 1); }
@total fn small(x: u64) -> u64 { if x == 0 { arr[7] = 7; return 7; } return x & 1; }
@legacy;
