// expect: exit 0
// Constant arguments of inlined calls (gen.tl il_call, t0_kfold, t0_kif):
// a lone number or const passed to an inlined function's u64 parameter is
// bound as a const for its body, and an if comparing constants compiles
// only the branch that runs (X op Y && rest keeps the if on the rest). A
// nested inlined body (gl) sees the global n, not the caller's bound n.
var n: u64;

@total fn gl() -> u64 {
    return n;
}

@total fn pick(n: u64, x: u64) -> u64 {
    if n == 1 {
        return x ^ 10;
    } else if n == 2 {
        return x ^ 20;
    } else if n > 100 && x > 5 {
        return x ^ gl();
    }
    return x ^ n;
}

@total fn fwd(k: u64, x: u64) -> u64 {
    return pick(k, x);
}

const THREE = 3;
const MODE = 2;

fn mode(x: u64) -> u64 {
    if MODE == 1 {
        return x;
    }
    if MODE != 2 {
        return 0;
    } else if x > 0 {
        return x ^ 1;
    }
    return 99;
}

fn main() -> u64 {
    n = 7;
    let x = argc() & 1;
    let bad = 0;
    if pick(1, x) != 11 {
        bad = bad + 1;
    }
    if pick(2, x) != 21 {
        bad = bad + 2;
    }
    if pick(THREE, x) != 2 {
        bad = bad + 4;
    }
    if pick(200, x | 8) != 14 {
        bad = bad + 8;
    }
    if pick(200, x) != 201 {
        bad = bad + 16;
    }
    if fwd(2, x) != 21 || fwd(x, x) != 11 {
        bad = bad + 32;
    }
    if pick(x | 2, x) != 2 {
        bad = bad + 64;
    }
    if mode(x) != 0 || mode(0) != 99 {
        bad = bad + 128;
    }
    return bad;
}
