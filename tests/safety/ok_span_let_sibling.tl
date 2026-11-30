// A let-bound span result keeps its form when the same name is declared
// again in a disjoint scope (an if's two branches, a loop body after an
// earlier block): each let sets the name's form afresh. tl0c once counted
// every let of a name in the function and gave a name declared twice no
// form at all, so e's stores below were unproven (error 65). Runs: exit 7.
var b: [u8; 256];

@total @span(return, 32) @pre(k <= 7) fn w(k: u64) -> u64 { return bufaddr(b) + 32 * k; }

@total @span(a, n) @pre(n <= 64) fn z(a: u64, n: u64) -> u64 { let i = 0; while i < n fuel 64 { store8(a + i, 7); i = i + 1; } return 0; }

@total fn g(a: u64, k: u64) -> u64 {
    if k > 7 {
        return 0;
    }
    if a == 0 {
        let e = w(k);
        store8(e + 31, 1);
        z(e + 20, 12);
    } else {
        let e = w(k);
        return load8(e + 31);
    }
    let i = 0;
    while i < 8 fuel 8 {
        let e = w(i);
        store8(e, 3);
        i = i + 1;
    }
    let e = w(k);
    return load8(e + 31);
}

fn main() -> u64 { g(0, 2); return g(1, 2); }
