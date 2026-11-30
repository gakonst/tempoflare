// expect: reject
// A while body that is not a block (tl0c once trapped scanning for its "}").
fn main() -> u64 { let v = 0; while 1 fuel 2 v = v + 1; return 0; }
@legacy;
