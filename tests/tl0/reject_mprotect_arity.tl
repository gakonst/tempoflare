// expect: reject
fn main() -> u64 { return mprotect(1, 2, 3, 4); }
@legacy;
