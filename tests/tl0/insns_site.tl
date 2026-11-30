// expect: exit 42
// A parameter of an inlined body that keeps its value is the argument its
// call passed (tl0c/cost.tl ic_arg_res): a constant or a proven bound at
// the outer call reaches the calls and the loops the body makes with it
// (or with p + c, c + p, p * c, c * p, p - x, p / x, p % x), through every
// inlined level, and a size of the caller stays symbolic (its multiple M p
// + A). z8's call of w8 at s10 costs w8 at 10, not at z8's @pre (1 MiB).
// Each budget here is the static bound; single-stepped (ptrace, user
// instructions of one call, entry to ret): s10 63, s7 49, s24 79, sl20 60,
// slin(30) 97.
var buf: [u64; 1024];

// Wrappers, inlined at the sites below (each comes before them).
@pre(n <= 1048576) fn z8(n: u64) -> u64 {
    return w8(n);
}

@pre(n <= 1000000) fn zz(n: u64) -> u64 {
    return z8(n + 2);
}

@pre(n <= 1000) fn zm(n: u64) -> u64 {
    return z8(n * 8);
}

@pre(n <= 1048576) fn zl(n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel 1048576 {
        s = wadd(s, buf[(i / 8) & 1023]);
        i = i + 8;
    }
    return s;
}

@pre(n <= 1048576) fn zl2(n: u64) -> u64 {
    return zl(n);
}

// main comes before the sites: they are called, not inlined.
fn main() -> u64 {
    let k = 0;
    while k < 1024 fuel 1024 {
        buf[k] = 1;
        k = k + 1;
    }
    if s10() != 2 || s7() != 1 || s24() != 3 || sl20() != 3 || slin(30) != 4 {
        return 1;
    }
    return 42;
}

// w8 at 10 (one level)
@insns(64)
fn s10() -> u64 {
    return z8(10);
}

// w8 at 5 + 2 (two levels, p + c)
@insns(50)
fn s7() -> u64 {
    return zz(5);
}

// w8 at 3 * 8 (p * c)
@insns(80)
fn s24() -> u64 {
    return zm(3);
}

// zl's loop at 20, two levels down
@insns(60)
fn sl20() -> u64 {
    return zl2(20);
}

// slin's own n through two levels: w8 at n + 2
@insns(57 + 15 * n / 8)
@pre(n <= 1000)
fn slin(n: u64) -> u64 {
    return zz(n);
}

// Called (it comes after its callers).
@insns(33 + 15 * n / 8)
@trusted("sums the words at each 8th byte below n: traps past its fuel")
fn w8(n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel 1048576 {
        s = wadd(s, buf[(i / 8) & 1023]);
        i = i + 8;
    }
    return s;
}
