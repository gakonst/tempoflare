// Past bug class (e), as reject_total_index.tl but with no attribute: a
// message's declared length used as an index without checking it against
// the buffer. Checks are on by default, so the unproven a[i] is an error.
// Expected: tl0c: error 65 line 10 (msg[n] with n up to 255 >= MSG_CAP)
const MSG_CAP = 64;
var msg: [u8; MSG_CAP];

fn body_last() -> u64 {
    let n = msg[0];
    return msg[n]; // <- error
}

fn main() -> u64 {
    return body_last();
}
