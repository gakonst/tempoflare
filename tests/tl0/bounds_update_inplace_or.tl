// expect: trap
var a: [u64; 16];
fn main() -> u64 {
    let i = 1;
    if i < 4 {
        i = i | 16;
        a[i] = 7;
    }
    return 0;
}
@legacy;
