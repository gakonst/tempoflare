// tl0c: error 180: for NAME in A..B { (here the range has no end).
fn main() -> u64 {
    let s = 0;
    for i in 0.. {
        s = s + i;
    }
    return s;
}
@legacy;
