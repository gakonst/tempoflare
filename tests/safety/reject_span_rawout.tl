// A crypto precompile entry with a raw out pointer: pc_x_sha256_to's shape
// (exec/precompile.tl), which stores a 32-byte digest at out. Its
// @span(p, len, out, 32) rejects a checked caller whose out is not a span
// of 32 bytes (here an 8-byte array).
// Expected: tl0c: error 65 line 18 (the call x_hash(inp, 16, out))
var inp: [u8; 16];
var out: [u8; 8];

@trusted("stores the 32-byte digest of the len-byte span p at the 32-byte span out") @span(p, len, out, 32) fn x_hash(p: u64, len: u64, out: u64) -> u64 {
    store64(out, len);
    store64(out + 8, 0);
    store64(out + 16, 0);
    store64(out + 24, 0);
    return 0;
}

fn main() -> u64 {
    return x_hash(inp, 16, out);
}
