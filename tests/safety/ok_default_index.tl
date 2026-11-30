// The fix of reject_default_index.tl: the length is checked against the
// buffer first, so every trap site is proven and the file compiles with
// checks on by default. Runs: exit 0.
const MSG_CAP = 64;
var msg: [u8; MSG_CAP];

fn body_last() -> u64 {
    let n = msg[0];
    if n >= MSG_CAP {
        return 0;
    }
    return msg[n];
}

fn main() -> u64 {
    return body_last();
}
