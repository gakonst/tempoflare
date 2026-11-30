// 117: a parameter may not name a const: f(K) would shadow the const K = 1
// that the loop's step reads.
const K = 1;
var a: [u64; 8];
fn f(K: u64) -> u64 {
let i = 0;
let s = 0;
while s < 3 fuel 3 {
i = i + K;
s = s + 1;
}
return a[i];
}
@trusted("harness") fn main() -> u64 {
return f(1000);
}
