// expect: exit 42
var a: [u64; 16];
fn main() -> u64 {
    let i = 3;
    a[11] = 42;
    i = i + 8;
    return a[i];
}
@legacy;
