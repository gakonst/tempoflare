// expect: exit 7
// Without separators the input is one file: priv changes nothing, and two
// files' separators may be absent (old build scripts).
priv const A = 3;
priv fn four() -> u64 {
    return 4;
}
fn main() -> u64 {
    return A + four();
}
@legacy;
