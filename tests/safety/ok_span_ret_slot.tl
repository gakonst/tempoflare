// The fixed version of reject_span_ret_slot_*: the caller writes only the
// 32 bytes w(k)'s @span(return, 32) gives it, each slot through its own
// getter. Runs: exit 0.
var b: [u8; 4096];

@total @span(return, 32) @pre(k <= 7) fn w(k: u64) -> u64 { return bufaddr(b) + 32 * k; }

@total @span(a, n) @pre(n <= 64) fn z(a: u64, n: u64) -> u64 { let i = 0; while i < n fuel 64 { store8(a + i, 0); i = i + 1; } return 0; }

@total fn g() -> u64 { let t = w(0); z(t + 20, 12); z(w(1), 12); return 0; }

fn main() -> u64 { return g(); }
