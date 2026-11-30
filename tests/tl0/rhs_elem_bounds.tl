// expect: trap
// An out-of-range index of a global element right operand still traps.
var a: [u64; 4];
fn idx(x: u64) -> u64 { return x; }
fn main() -> u64 {
    let k = idx(4);
    let s = 1;
    return (s * 2) + a[k];
}
@legacy;
