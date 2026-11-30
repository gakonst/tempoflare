// 117: a let may not shadow the const a fuel cap or guard bound reads
// (K = 1000 here, the local K = 1).
const K = 1000;
fn f() -> u64 {
let K = 1;
let i = 0;
while i < 1000 fuel 3 {
i = i + K;
}
return i;
}
@trusted("harness") fn main() -> u64 {
return f();
}
