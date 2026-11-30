// A header's extra data as a span: ep_hdr(b, n) now carries @span(b, n), so
// a header parsed from an address with no span behind it (a raw value, as
// the unspanned ep_hdr accepted) is rejected.
// Expected: tl0c: error 65 line 15 (the call hdr(4096, 32))
var buf: [u8; 32];

@span(b, n) fn hdr(b: u64, n: u64) -> u64 {
    if n < 2 {
        return 0;
    }
    return load8(b + 1);
}

fn main() -> u64 {
    return hdr(buf, 32) + hdr(4096, 32);
}
