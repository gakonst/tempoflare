// Past bug class (a): decoder without a bound. An RLP decoder recursed into
// nested lists with no depth limit, so a peer's message of deeply nested
// lists (c1 c1 c1 ...) took stack and time proportional to its length.
// Expected: tl0c: error 63 line 9 (the @bound decoder is recursive)
const MSG_CAP = 256;
var msg: [u8; MSG_CAP];

// The number of single-byte leaves in [pos, end) (short lists only).
@bound(20000) fn count_leaves(pos: u64, end: u64) -> u64 { // <- error
    let n = 0;
    while pos < end fuel MSG_CAP {
        let b = msg[pos];
        if b >= 0xc0 {
            let len = b - 0xc0;
            n = n + count_leaves(pos + 1, pos + 1 + len);
            pos = pos + 1 + len;
        } else {
            n = n + 1;
            pos = pos + 1;
        }
    }
    return n;
}

fn main() -> u64 {
    // [[1], [], 2]
    msg[0] = 0xc4;
    msg[1] = 0xc1;
    msg[2] = 0x01;
    msg[3] = 0xc0;
    msg[4] = 0x02;
    return count_leaves(0, 5);
}
@legacy;
