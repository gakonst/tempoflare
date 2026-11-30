// Precompile 0x100 P256VERIFY (EIP-7951, Osaka): crypto/p256.tl's
// p256_verify_precompile does every EIP-7951 check (input of exactly 160
// bytes hash || r || s || qx || qy, r and s in [1, n), key on the curve, no
// low-s rule); output is the 32-byte word 1 on success, else empty. Gas is
// charged either way (pc_call).

@deterministic;
@span(buf, len) fn pc_p256(buf: u64, off: Off, len: Len) -> u64 {
    pc_out_len = p256_verify_precompile(pc_inp(buf, off, len), len, pc_outp());
    return 0;
}
