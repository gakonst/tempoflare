// tl0c: error 113 line 5.
unit Gas;
unit Timestamp;
fn deadline(t: Timestamp) -> Gas {
    return t + 12;
}
fn main() -> u64 {
    return deadline(1);
}
@legacy;
