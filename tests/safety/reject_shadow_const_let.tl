// 117: a let may not name a const. Here f's let K = 1000 would shadow the
// const K = 1 that bounds the loop's step, so the checks would read 1 where
// the code adds 1000 (a[i] out of range).
const K = 1;
var a: [u64; 8];
fn f() -> u64 {
let K = 1000;
let i = 0;
let s = 0;
while s < 3 fuel 3 {
i = i + K;
s = s + 1;
}
return a[i];
}
@trusted("harness") fn main() -> u64 {
return f();
}
