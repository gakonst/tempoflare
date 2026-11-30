// A raw forwarder: hex() hands its raw dst on to hex_s as a 2048-byte span
// (the old na_hex). Checked, hex gets hex_s's span requirement on dst, so
// the raw call hex(1, 1) is an unproven site; callers use hex_s with their
// buffer's real length.
// Expected: tl0c: error 65 line 19 (the call hex(1, 1))
var out: [u8; 32];

@span(dst, dn) fn hex_s(i: u64, dst: u64, dn: u64) -> u64 {
    if dn < 1 {
        return 0;
    }
    store8(dst, i & 255);
    return 1;
}

// the old na_hex
fn hex(i: u64, dst: u64) -> u64 { return hex_s(i, dst, 2048); }

fn main() -> u64 { return hex_s(1, out, 32) + hex(1, 1); }
