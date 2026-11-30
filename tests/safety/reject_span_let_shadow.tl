// A let that shadows a live let of the same name (here in a nested block)
// leaves the name with no form: after the block, e is the outer 32-byte
// w(0) again, so z(e + 32, 12) writes past it. A form kept per name would
// still be the inner let's 64 bytes.
// Expected: tl0c: error 65 line 22 (the call z(e + 32, 12) after the block)
var b: [u8; 256];

@total @span(return, 32) @pre(k <= 7) fn w(k: u64) -> u64 { return bufaddr(b) + 32 * k; }

@total @span(return, 64) @pre(k <= 3) fn w2(k: u64) -> u64 { return bufaddr(b) + 64 * k; }

@total @span(a, n) @pre(n <= 64) fn z(a: u64, n: u64) -> u64 { let i = 0; while i < n fuel 64 { store8(a + i, 0); i = i + 1; } return 0; }

@total fn g(a: u64) -> u64 {
    let e = w(0);
    if a == 0 {
        let e = w2(0);
        if e == 0 {
            return 1;
        }
    }
    z(e + 32, 12);
    return 0;
}

fn main() -> u64 { return g(0); }
