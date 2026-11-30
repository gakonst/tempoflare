// A slot getter's return span is all its callers get: w(k) says its
// result has 32 bytes (@span(return, 32)) and points at slot k of a
// 1024-byte buffer, so z(t + 32, 12) writes slot 1, past w(0)'s 32 bytes,
// though still inside the buffer. tl0c once gave the caller the rest of
// the buffer (the callee's inferred return region) from 512 bytes on.
// Expected: tl0c: error 65 line 13 (the call z(t + 32, 12))
var b: [u8; 1024];

@total @span(return, 32) @pre(k <= 7) fn w(k: u64) -> u64 { return bufaddr(b) + 32 * k; }

@total @span(a, n) @pre(n <= 64) fn z(a: u64, n: u64) -> u64 { let i = 0; while i < n fuel 64 { store8(a + i, 0); i = i + 1; } return 0; }

@total fn g() -> u64 { let t = w(0); z(t + 32, 12); return 0; }

fn main() -> u64 { return g(); }
