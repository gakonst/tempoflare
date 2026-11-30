// tvx: loop-free scalar code, checked arithmetic, ifs, globals, arrays,
// calls (inlined and opaque). Unchecked (@legacy) so every trap is in the
// code: tvx must match each one.
var g: u64;
var gb: u8;
var ga: [u64; 16];
var gc: [u8; 8];
const K = 7;

fn add(a: u64, b: u64) -> u64 {
    return a + b;
}

fn arith(a: u64, b: u64, c: u64) -> u64 {
    let x = a * 3 + b - c;
    let y = (x << 2) | (a & 255) ^ K;
    return y >> 1;
}

fn cmp(a: u64, b: u64) -> u64 {
    if a < b && b != 9 || a == 3 {
        return 1;
    } else if a >= b {
        return 2;
    }
    return !a;
}

fn glob(i: u64, v: u64) -> u64 {
    g = g + v;
    ga[i] = v;
    gc[i & 7] = 200;
    gb = v;
    return ga[i] + g + gc[1];
}

fn calls(a: u64) -> u64 {
    let s = add(a, 1);
    return glob(s, a) + add(s, s);
}

fn intr(a: u64, b: u64) -> u64 {
    store64(a, b);
    store8(a + 8, b & 255);
    let x = load64(a) + load8(a + 9);
    return wadd(x, wmul(a, b)) ^ wsub(b, a) ^ bufaddr(gc);
}

fn quit(a: u64) -> u64 {
    if a == 0 {
        exit(3);
    }
    return a;
}

fn main() -> u64 {
    return calls(argc()) + arith(1, 2, 3) + cmp(argc(), 2) + intr(bufaddr(gc), 5) + quit(argc());
}
@legacy;
