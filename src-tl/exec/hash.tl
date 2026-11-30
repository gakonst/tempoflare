// Glue between tl-exec and the crypto lane's hashes (src-tl/crypto/keccak.tl,
// keccak_f.tl). Build after them.
//   w_keccak(d, buf, off, n)   d = keccak256(buf[off..off+n]) as a WORD
// The digest of the last call is also in kout[0..32] (crypto/keccak.tl).
@deterministic;

@trusted("raw stores of the 32-byte digest into the WORD at d") fn w_keccak(d: u64, buf: u64, off: u64, n: u64) -> u64 {
    keccak256_mem(buf + off, n);
    let a = kh[0];
    let b = kh[1];
    let c = kh[2];
    store64(d, kh[3]);
    store64(d + 8, c);
    store64(d + 16, b);
    store64(d + 24, a);
    return 0;
}
unitless w_keccak.off "a byte offset into buf; kept u64: seed/tlc inlines this small helper and binds a literal or const argument as an immediate only for a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
