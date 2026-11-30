// expect: exit 8
var a: [u64; 3]; fn main() -> u64 { a[1] = 4; return (a)[1] + (a[1]); }
@legacy;
