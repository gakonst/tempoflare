// expect: exit 15
var a: [u64; 4]; fn main() -> u64 { let i = 3; a[i] = 9; return a[i] + 18446744073709551606 - 18446744073709551600; }
@legacy;
