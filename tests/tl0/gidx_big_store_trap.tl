// expect: trap
// A store of a computed value one past the end of a global array that
// reaches past 2^31.
var w: [u64; 536870912];

fn main() -> u64 {
    let z = argc() >> 4;
    w[(z << 2) + 536870912] = w[z] + 1;
    return 0;
}
@legacy;
