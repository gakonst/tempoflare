// expect: reject
// Aggregates pass by address only to a program's own functions.
var g: [u64; 4];
fn main() -> u64 { return load64(g); }
@legacy;
