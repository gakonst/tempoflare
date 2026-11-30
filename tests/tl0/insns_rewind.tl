// expect: exit 0
// A peephole that drops code gen.tl just emitted (t0_rewind) moves the
// cost events recorded past the new end back with it (tl0c/cost.tl
// ic_rewind), so each event stays on an instruction boundary of the code
// (ic_align checks it: error 138 otherwise). Each function here drops code
// at an inlined body's end or right after it: the jmp to the body's end
// after a folded if's return (s_pick: the return's event was left past the
// code), the body's mov eax, imm32 that a store to a local or a multiply
// takes as its immediate (s_seven, s_four2), a store's value in a
// statement (s_put: inlined return store64(...)), a comparison's setcc that
// a branch takes (s_lt, s_and). Each budget is the static bound, and
// single-stepped on the calls below (user instructions of one call, entry
// to ret, the most over its calls): s_put 22, s_pick 14, s_lt 15, s_seven
// 14, s_four 14, s_four2 14, s_and 22, the static bounds exactly. Decoded
// out of step before, s_pick counted 16, s_seven 20 and s_four2 15.
const K = 3;
var gbuf: [u8; 16];

fn put(p: u64, v: u64) -> u64 {
    return store64(p, v);
}

fn pick(x: u64) -> u64 {
    if K > 2 {
        return wadd(x, 1);
    }
    return x;
}

fn lt(a: u64, b: u64) -> u64 {
    return a < b;
}

fn seven() -> u64 {
    return 7;
}

fn four() -> u64 {
    return 4;
}

// Calls, not inlined: main comes before the functions it calls.
fn main() -> u64 {
    s_put(gbuf);
    let r = 0;
    if s_pick(1) != 3 {
        r = 1;
    }
    if s_lt(1, 2) != 1 || s_lt(2, 1) != 2 {
        r = 2;
    }
    if s_seven(3) != 7 {
        r = 3;
    }
    if s_four(5) != 20 || s_four2(5) != 20 || s_four2(2000) != 0 {
        r = 4;
    }
    if s_and(1, 2) != 1 || s_and(9, 10) != 2 || s_and(2, 9) != 3 || s_and(3, 1) != 2 {
        r = 5;
    }
    return r;
}

@insns(22) @span(p, 16)
fn s_put(p: u64) -> u64 {
    put(p, 5);
    put(p + 8, 6);
    return 0;
}

@insns(14)
fn s_pick(x: u64) -> u64 {
    let y = pick(x);
    return pick(y);
}

@insns(15)
fn s_lt(a: u64, b: u64) -> u64 {
    if lt(a, b) {
        return 1;
    }
    return 2;
}

@insns(14)
fn s_seven(a: u64) -> u64 {
    let z = a;
    z = seven();
    return z;
}

@insns(14)
fn s_four(a: u64) -> u64 {
    if a > 1000 {
        return 0;
    }
    return a * four();
}

@insns(14)
fn s_four2(a: u64) -> u64 {
    if a > 1000 {
        return 0;
    }
    return four() * a;
}

@insns(22)
fn s_and(a: u64, b: u64) -> u64 {
    if lt(a, b) && lt(b, 9) {
        return 1;
    }
    if lt(b, a) || lt(9, b) {
        return 2;
    }
    return 3;
}
