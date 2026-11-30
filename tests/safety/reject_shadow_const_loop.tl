// 117: nor may a let inside a loop body: the step K would read the const
// K = 1 while the code adds the local 1000.
const K = 1;
var a: [u64; 8];
fn f() -> u64 {
let i = 0;
let s = 0;
while s < 3 fuel 3 {
let K = 1000;
i = i + K;
s = s + 1;
}
return a[i];
}
@trusted("harness") fn main() -> u64 {
return f();
}
