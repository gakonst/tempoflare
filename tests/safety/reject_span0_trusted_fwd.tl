// A @trusted body still binds its callers: an 8-byte array passed to a
// @trusted forwarder's @span0 of 16.
// Expected: tl0c: error 65 line 13
var buf: [u8; 8];

@trusted("test: reads p's 16 bytes when p is not 0") @span0(p, 16) fn tf(p: u64) -> u64 {
    if p == 0 {
        return 0;
    }
    return load8(p + 15);
}

@total fn main() -> u64 { return tf(buf) & 1; }
