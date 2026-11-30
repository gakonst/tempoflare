// expect: trap
// The inner loop changes the outer loop's bounded index.
var a: [u64; 4];
fn main() -> u64 {
    let i = 3; let s = 0;
    while i < 4 fuel 10 {
        let j = 0;
        while j < 2 fuel 5 { s = s + a[i]; i = i + 1; j = j + 1; }
    }
    return s;
}
@legacy;
