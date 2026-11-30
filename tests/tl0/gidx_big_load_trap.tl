// expect: trap
// A load one past the end of a global array that reaches past 2^31.
var w: [u64; 536870912];

fn main() -> u64 {
    let z = argc() >> 4;
    return w[(z + 536870911) + 1];
}
@legacy;
