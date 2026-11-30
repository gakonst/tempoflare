// expect: reject
// main cannot be file-private.
priv fn main() -> u64 {
    return 0;
}
@legacy;
