// A let with no form clears the form an earlier let of the same name (in
// a disjoint scope) left: in the else branch e is a number loaded from b, so
// z(e, 12) has no span to prove it.
// Expected: tl0c: error 65 line 20 (the call z(e, 12) in the else branch)
var b: [u8; 256];

@total @span(return, 32) @pre(k <= 7) fn w(k: u64) -> u64 { return bufaddr(b) + 32 * k; }

@total @span(a, n) @pre(n <= 64) fn z(a: u64, n: u64) -> u64 { let i = 0; while i < n fuel 64 { store8(a + i, 0); i = i + 1; } return 0; }

@total fn g(a: u64, k: u64) -> u64 {
    if k > 7 {
        return 0;
    }
    if a == 0 {
        let e = w(k);
        z(e, 12);
    } else {
        let e = load64(bufaddr(b));
        z(e, 12);
    }
    return 0;
}

fn main() -> u64 { return g(1, 2); }
