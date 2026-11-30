// A parallel-execution record of an address: px_b(p, n) now carries
// @span(p, n), so appending 20 address bytes from a 16-byte buffer (a caller
// whose a20 is not a 20-byte span) is rejected.
// Expected: tl0c: error 65 line 16 (the call px_b(a, 20))
var rec: [u8; 64];
var a: [u8; 16];

@span(p, n) fn px_b(p: u64, n: u64) -> u64 {
    if n < 1 {
        return 0;
    }
    return load8(p);
}

fn main() -> u64 {
    return px_b(rec, 64) + px_b(a, 20);
}
