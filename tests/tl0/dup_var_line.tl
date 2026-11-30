// expect: reject
// A duplicate var is error 22 at its own line (5), not at the end of the
// program (src-tl/tests/tlc.run checks the message).
var x: u64;
var x: u64;
fn main() -> u64 {
    return 0;
}
@legacy;
