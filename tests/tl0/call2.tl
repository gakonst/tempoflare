// expect: exit 5

fn main() -> u64 {
    let p = mmap(4096);
    store8(p, 72); store8(p + 1, 141); store8(p + 2, 4); store8(p + 3, 55); store8(p + 4, 195);
    mprotect(p, 4096, 5);
    return call2(p, 2, 3);
}
@legacy;
