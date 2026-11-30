// expect: reject
// The same inside a loop: the outer loop's "}" is the first one found.
fn main() -> u64 {
    let v = 0;
    while v < 5 fuel 5 {
        while 1 fuel 2 v = v + 1;
        v = 2;
    }
    return v;
}
@legacy;
