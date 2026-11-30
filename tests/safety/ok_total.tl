// Past bug class (e), fixed: each value is checked before it is used, so
// every trap site is proven unreachable and the functions are @consensus.
// Runs: exit 109 (77 + 7 + 25; an oversized length, an over-refund and an
// empty block all give 0).
const MSG_CAP = 64;
var msg: [u8; MSG_CAP];

// The last byte of the body, whose length is the header byte msg[0], or 0
// when the length runs past the buffer.
@consensus fn body_last() -> u64 {
    let n = msg[0];
    if n >= MSG_CAP {
        return 0;
    }
    return msg[n];
}

@consensus fn fee_refund(paid: u64, used: u64) -> u64 {
    if used < paid {
        return paid - used;
    }
    return 0;
}

@consensus fn avg_fee(total: u64, count: u64) -> u64 {
    if count == 0 {
        return 0;
    }
    return total / count;
}

fn main() -> u64 {
    msg[0] = 200;
    if body_last() != 0 || fee_refund(3, 10) != 0 || avg_fee(100, 0) != 0 {
        return 1;
    }
    msg[0] = 5;
    msg[5] = 77;
    return body_last() + fee_refund(10, 3) + avg_fee(100, 4);
}
@legacy;
