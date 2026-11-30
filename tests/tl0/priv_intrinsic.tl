// expect: reject
// A file-private function may not take an intrinsic's name either (error 19).
priv fn mulhi(a: u64, b: u64) -> u64 { return 0; }
fn main() -> u64 { return mulhi(2, 3); }
@legacy;
