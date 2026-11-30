// expect: exit 0
// Global arrays, structs, struct field arrays and struct array elements pass
// their address to a function, which reads and writes through it.
struct S { n: u64, arr: [u64; 4], b: [u8; 8], }
const C = 3;
var g: [u64; 8];
var bytes: [u8; 16];
var s: S;
var ss: [S; 3];

fn fill(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 100 {
        store64(p + 8 * i, i * i);
        i = i + 1;
    }
    return 0;
}

fn sum(p: u64, n: u64) -> u64 {
    let i = 0;
    let t = 0;
    while i < n fuel 100 {
        t = t + load64(p + 8 * i);
        i = i + 1;
    }
    return t;
}

fn bfill(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 100 {
        store8(p + i, 200 + i);
        i = i + 1;
    }
    return load8(p);
}

fn setn(p: u64, v: u64) -> u64 {
    store64(p, v);
    return p;
}

fn id(x: u64) -> u64 { return x; }

fn main() -> u64 {
    fill(g, 8);
    if g[7] != 49 || g[3] != 9 { return 1; }
    if sum(g, 8) != 140 { return 2; }
    if bfill(bytes, 16) != 200 || bytes[15] != 215 { return 3; }
    fill(s.arr, 4);
    if s.arr[3] != 9 || s.n != 0 { return 4; }
    bfill(s.b, 8);
    if s.b[7] != 207 { return 5; }
    setn(s, 42);
    if s.n != 42 || s.arr[0] != 0 { return 6; }
    setn(ss[1], 77);
    if ss[1].n != 77 || ss[0].n != 0 || ss[2].n != 0 { return 7; }
    fill(ss[2].arr, 4);
    if ss[2].arr[2] != 4 { return 8; }
    if id(g) != bufaddr(bytes) - 64 { return 9; }
    // Scalars stay values: a local or const of the same name, g[i], s.n.
    let g = 5;
    if id(g) != 5 || id(C) != 3 || id(s.n) != 42 || id(bytes[1]) != 201 { return 10; }
    return 0;
}
@legacy;
