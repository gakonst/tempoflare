// Past bug class (e): a reachable trap in consensus code. A message's
// declared body length was used as an index without checking it against
// the buffer, so a crafted length read out of bounds and crashed the node.
// Expected: tl0c: error 65 line 11 (msg[n] with n up to 255 >= MSG_CAP)
const MSG_CAP = 64;
var msg: [u8; MSG_CAP];

// The last byte of the body, whose length is the header byte msg[0].
@total fn body_last() -> u64 {
    let n = msg[0];
    return msg[n]; // <- error
}

fn main() -> u64 {
    msg[0] = 5;
    msg[5] = 77;
    return body_last();
}
@legacy;
