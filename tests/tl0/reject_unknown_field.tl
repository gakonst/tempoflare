// expect: reject
struct P { x: u64, } var p: P; fn main() -> u64 { return p.y; }
@legacy;
