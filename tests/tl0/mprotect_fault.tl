// expect: exit 139
fn main() -> u64 { let p = mmap(4096); mprotect(p, 4096, 5); store8(p, 1); return 0; }
@legacy;
