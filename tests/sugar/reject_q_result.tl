// tl0c: error 181: ? returns 0 (or nothing) on a failed token, so the
// function must return u64, a unit or nothing; this one returns u8.
fn get(x: u64) -> u64 {
    return x;
}
fn small(x: u64) -> u8 {
    let v = get(x)?;
    return 1;
}
fn main() -> u64 {
    return small(1);
}
@legacy;
