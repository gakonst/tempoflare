// expect: trap
// A u8 store of a lone value one past the end of a global array that
// reaches past 2^31.
var b: [u8; 3221225472];

fn main() -> u64 {
    let z = argc() >> 4;
    b[(z + 3221225471) + 1] = 1;
    return 0;
}
@legacy;
