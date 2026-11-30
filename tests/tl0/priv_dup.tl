// expect: reject
// Two priv items of one name in one file collide as public ones do.
priv var x: u64;
priv var x: u64;
fn main() -> u64 {
    return 0;
}
@legacy;
