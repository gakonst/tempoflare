// Taint (tl0c/safety.tl sf_pv_taint), rules 2 and 4: tcall (@trusted)
// passes give8 a pointer with no span, so give8 is marked (rule 1), and
// the region tcall's walk gave give8's result rests on nothing, whoever
// calls tcall (rule 2): tcall's x + 7 keeps its jb trap, and so does
// mid's y + 6, a caller of tcall, which gives results a region (rule 4).
// direct proves give8's @span(p, 16) itself: give8's region facts hold on
// that call, so the 8 bytes it returns do, and direct's z + 5 is proven
// with no trap, though give8 is marked. Runs: exit 42.
var buf: [u8; 64];
var buf2: [u8; 64];

@total @span(p, 16, return, 8) fn give8(p: u64) -> u64 {
    store8(p + 15, 7);
    return p;
}

@trusted("test: a pointer with no span") @span(return, 8) fn tcall(a: u64) -> u64 {
    let x = give8(a);
    store8(x + 7, 1);
    return x;
}

@total fn mid() -> u64 {
    let y = tcall(bufaddr(buf));
    return load8(y + 6);
}

@total fn direct() -> u64 {
    let q = bufaddr(buf2);
    let z = give8(q);
    return load8(z + 5);
}

fn main() -> u64 {
    return mid() ^ direct() ^ 42;
}
