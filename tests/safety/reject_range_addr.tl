// @range: passing a @range array by address lets a @span writer store
// out of range. tl0c: error 71 line 12.
var a: [u64; 4];
@range(3) var r: [u8; 16];
@span(p, n) fn fill(p: u64, n: u64) -> u64 {
if n > 0 {
store8(p, 200);
}
return 0;
}
fn f() -> u64 {
fill(r, 16);
return a[r[0]];
}
@trusted("harness") fn main() -> u64 {
return f();
}
