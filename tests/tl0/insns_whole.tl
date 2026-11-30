// expect: exit 42
// A loop's whole trips at a call site (tl0c/cost.tl ic_ss*): beside its
// rounded form, a callee keeps an exact one, X + R p + B floor((p + r) /
// K) per loop of body B whose trips are (p + r) / K (K > 1; up to 4 such
// terms, whole coefficients R for the rest), so a call at a number h
// counts B floor((h + r) / K) whole trips, not ceil(B h / K) + ceil(B r /
// K): w136 at 135 counts no block, not 135 / 136 of one. Terms add (two
// of one loop shape add their bodies), an if's arms take each part's
// larger (arms: one term in each), a loop of numeric bound m multiplies
// them (rep), and a call passes them on (yb: w136 at n + 1, rest r + 1).
// Each budget here is the static bound; single-stepped (ptrace, user
// instructions of one call, entry to ret): b0 34, b135 34, b136 56, b271
// 56, b272 78, t135 295, t272 594, r135 108, a135 110, all 2,134, yb135
// 73.
var buf: [u64; 1024];

@pre(n <= 1048576) fn z136(n: u64) -> u64 {
    return w136(n + 1);
}

// main comes before the sites: they are called, not inlined.
fn main() -> u64 {
    let k = 0;
    while k < 1024 fuel 1024 {
        buf[k] = 1;
        k = k + 1;
    }
    if b0() != 0 || b135() != 0 || b136() != 1 || b271() != 1 || b272() != 2 {
        return 1;
    }
    if t135() != 17 || t272() != 36 || r135() != 0 || a135() != 2 || all() != 138 {
        return 2;
    }
    if yb135() != 1 {
        return 3;
    }
    return 42;
}

@insns(35)
fn b0() -> u64 {
    return w136(0);
}

@insns(35)
fn b135() -> u64 {
    return w136(135);
}

@insns(57)
fn b136() -> u64 {
    return w136(136);
}

@insns(57)
fn b271() -> u64 {
    return w136(271);
}

@insns(79)
fn b272() -> u64 {
    return w136(272);
}

// two loops: 136-byte blocks and 8-byte words
@insns(296)
fn t135() -> u64 {
    return two(135);
}

@insns(595)
fn t272() -> u64 {
    return two(272);
}

@insns(109)
fn r135() -> u64 {
    return rep(135);
}

@insns(149)
fn a135() -> u64 {
    return wadd(arms(135, 0), arms(135, 1));
}

@insns(2140)
fn all() -> u64 {
    return wadd(w64(4096), w136(1360));
}

@insns(75)
fn yb135() -> u64 {
    return yb(135);
}

// Called (they come after their callers).
@insns(41 + 11 * n / 68)
@pre(n <= 100000)
fn yb(n: u64) -> u64 {
    return z136(n);
}

@insns(23 + 29 * n / 64)
@trusted("sums two words per 64 bytes below n: traps past its fuel")
fn w64(n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n && i + 64 <= n fuel 1048576 {
        s = wadd(s, buf[(i / 64) & 1023]);
        s = wadd(s, buf[(i / 64 + 1) & 1023]);
        i = i + 64;
    }
    return s;
}

@insns(22 + 11 * n / 68)
@trusted("counts the 136-byte blocks of n bytes: traps past its fuel")
fn w136(n: u64) -> u64 {
    let s = 0;
    let off = 0;
    while n - off >= 136 fuel 1048576 {
        s = wadd(s, buf[(off / 136) & 1023]);
        off = off + 136;
    }
    return s;
}

@insns(42 + 277 * n / 136)
@trusted("136-byte blocks, then the rest's 8-byte words: traps past its fuel")
fn two(n: u64) -> u64 {
    let s = 0;
    let off = 0;
    while n - off >= 136 fuel 1048576 {
        s = wadd(s, buf[(off / 136) & 1023]);
        off = off + 136;
    }
    let i = 0;
    while i < n fuel 1048576 {
        s = wadd(s, buf[(i / 8) & 1023]);
        i = i + 8;
    }
    return s;
}

@insns(96 + 11 * n / 17)
@trusted("w136 four times: traps past its fuel")
fn rep(n: u64) -> u64 {
    let s = 0;
    let k = 0;
    while k < 4 fuel 4 {
        s = wadd(s, w136(n));
        k = k + 1;
    }
    return s;
}

@insns(28 + 9 * n / 32)
@trusted("136-byte blocks or 64-byte blocks: traps past its fuel")
fn arms(n: u64, f: u64) -> u64 {
    let s = 0;
    let off = 0;
    if f != 0 {
        while n - off >= 136 fuel 1048576 {
            s = wadd(s, buf[(off / 136) & 1023]);
            off = off + 136;
        }
    } else {
        while n - off >= 64 fuel 1048576 {
            s = wadd(s, buf[(off / 64) & 1023]);
            off = off + 64;
        }
    }
    return s;
}
