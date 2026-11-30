// expect: exit 42
// A loop whose counter steps by a constant K counts its body B times its
// trips, (p + r) / K of its size p (tl0c/cost.tl ic_lin_set): x < p from
// x >= 0 runs ceil(p / K) <= (p + K - 1) / K times, x <= p floor(p / K) +
// 1 <= (p + K) / K, p - x >= C (x + C <= p) at most (p + K - C) / K, and x
// stepping down from at most p while x >= E (x > E), E >= e, at most
// (p + K - e) / K ((p + K - 1 - e) / K); a later conjunct of the same size
// as tight at every size counts instead of the first. The form's
// coefficient is the fraction B / K (a budget says K * p / D), its
// constant ceil(B r / K); a call at a constant argument rounds each term
// up, and a caller's own size stays symbolic whatever position it holds.
// Single-stepped (ptrace, each function called at every size 0..300, rest4
// at (n + 1, 1)): every call is within its form, the least slack 1 to 6
// instructions.
var buf: [u64; 1024];

@insns(40 + 2 * n)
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

@insns(40 + n / 2)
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

@insns(40 + n / 4)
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

@insns(50 + 2 * n)
@trusted("counts 8-byte steps up to n inclusive: traps past its fuel")
fn le8(n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i <= n fuel 1048576 {
        s = wadd(s, buf[(i / 8) & 1023]);
        i = i + 8;
    }
    return s;
}

@insns(40 + n)
@trusted("counts 16-byte steps down from n: traps past its fuel")
fn dn16(n: u64) -> u64 {
    let s = 0;
    let j = n;
    while j >= 16 fuel 1048576 {
        j = j - 16;
        s = wadd(s, buf[(j / 16) & 1023]);
    }
    return s;
}

@insns(40 + n)
@trusted("counts 8-byte steps down from n while above 7: traps past its fuel")
fn dn8(n: u64) -> u64 {
    let s = 0;
    let j = n;
    while j > 7 fuel 1048576 {
        j = j - 8;
        s = wadd(s, 1);
    }
    return s;
}

@insns(50 + 4 * n)
@trusted("counts 4-byte steps below n - k: traps past its fuel")
fn rest4(n: u64, k: u64) -> u64 {
    let rem = n - k;
    let s = 0;
    let i = 0;
    while i < rem fuel 1048576 {
        s = wadd(s, buf[(i / 4) & 1023]);
        i = i + 4;
    }
    return s;
}

@insns(40 + n / 2)
@trusted("w64 over its second argument")
fn second(a: u64, n: u64) -> u64 {
    return wadd(a, w64(n));
}

@insns(2500)
fn all() -> u64 {
    return wadd(w64(4096), w136(1360));
}

fn main() -> u64 {
    let k = 0;
    while k < 1024 fuel 1024 {
        buf[k] = 1;
        k = k + 1;
    }
    if w8(64) != 8 || w8(65) != 9 || w8(0) != 0 {
        return 1;
    }
    if w64(127) != 2 || w64(128) != 4 || w64(63) != 0 {
        return 2;
    }
    if w136(271) != 1 || w136(272) != 2 || w136(135) != 0 {
        return 3;
    }
    if le8(16) != 3 || le8(15) != 2 || le8(0) != 1 {
        return 4;
    }
    if dn16(32) != 2 || dn16(47) != 2 || dn16(15) != 0 {
        return 5;
    }
    if dn8(8) != 1 || dn8(15) != 1 || dn8(16) != 2 || dn8(7) != 0 {
        return 6;
    }
    if rest4(10, 2) != 2 || rest4(9, 0) != 3 {
        return 7;
    }
    if second(40, 130) != 44 || all() != 138 {
        return 8;
    }
    return 42;
}
