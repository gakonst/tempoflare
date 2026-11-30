// expect: exit 51

fn f(p: u64, n: u64, k: u64) -> u64 {
    let x = n * 10;
    let r = call2(p, x, k);
    return r + n;
}
fn main() -> u64 {
    let p = mmap(4096);
    store8(p, 72); store8(p + 1, 141); store8(p + 2, 4); store8(p + 3, 55); store8(p + 4, 195);
    mprotect(p, 4096, 5);
    return f(p, 1, 2) + f(p, 3, 4) + call2(p, 0, 1);
}
@legacy;
