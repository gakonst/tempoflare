// A raw address forged into rlp_copy's source: rlp_copy (rlp.tl) used to be
// a trusted raw copy of n bytes between caller buffers; it now declares
// @span(dst, n, src, n), so its callers prove both buffers. A raw value
// is no 8-byte span, so rlp_copy(buf, 1, 8) is an unproven site.
// Expected: tl0c: error 65 line 16 (the call rlp_copy(buf, 1, 8))
var buf: [u8; 8];
var src: [u8; 8];

@trusted("copies n bytes: dst and src are n-byte spans that callers prove") @span(dst, n, src, n) fn rlp_copy(dst: u64, src: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 8 { store8(dst + i, load8(src + i)); i = i + 1; }
    return n;
}

fn main() -> u64 { let ok = rlp_copy(buf, src, 8);
    return rlp_copy(buf, 1, 8) + ok; }
