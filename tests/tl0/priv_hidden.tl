// expect: reject
// A priv function is not visible from another file (separated by 0x1c).
priv fn helper() -> u64 {
    return 1;
}
@legacy;

fn main() -> u64 {
    return helper();
}
@legacy;
