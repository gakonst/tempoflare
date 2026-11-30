// expect: reject
struct S { b: [u8; M], } const M = 3; var s: S; fn main() -> u64 { return 0; }
@legacy;
