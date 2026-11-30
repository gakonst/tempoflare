// expect: reject
// A duplicate fn is error 21 at its own line (5), not at the next item's
// (src-tl/tests/tlc.run checks the message).
fn f() -> u64 { return 0; }
fn f() -> u64 {
    return 1;
}

fn main() -> u64 {
    return 0;
}
@legacy;
