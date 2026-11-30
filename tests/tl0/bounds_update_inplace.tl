// expect: trap
// A local updated in place (x = x op E) loses the bound its earlier
// assignment gave it, so the index check after it still runs.
var a: [u64; 8];
fn main() -> u64 {
    let i = 3;
    i = i + 5;
    return a[i];
}
@legacy;
