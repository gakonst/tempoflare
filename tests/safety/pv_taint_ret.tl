// Taint (tl0c/safety.tl sf_pv_taint), rule 3 stops at a callee whose
// only region contract is its @span(return, ...): tcall (@trusted)
// passes sum8 a pointer with no span (rule 1), and sum8 calls tail16,
// which assumes nothing sum8 proves, so tail16's q + 9 and q + 16 (on
// chunk's 64 bytes) are proven with no jb trap, while sum8's p + i keeps
// its trap. pv_taint_callee.tl: a callee with a @span of a parameter is
// marked. Runs: exit 42.
const SPAN_MAX = 140737488355328;
var buf: [u8; 64];
var cbuf: [u8; 64];

@trusted("test: a 64-byte buffer") @span(return, 64) fn chunk() -> u64 {
    return bufaddr(cbuf);
}

@total @span(return, 16) fn tail16() -> u64 {
    let q = chunk();
    store8(q + 9, 5);
    return q + 16;
}

@total @span(p, n) fn sum8(p: u64, n: u64) -> u64 {
    let t = tail16();
    let s = load8(t);
    let i = 0;
    while i < n fuel SPAN_MAX {
        s = s | load8(p + i);
        i = i + 1;
    }
    return s;
}

@trusted("test: a pointer with no span") fn tcall(a: u64) -> u64 {
    return sum8(a, 64);
}

fn main() -> u64 {
    return tcall(bufaddr(buf)) ^ 42;
}
