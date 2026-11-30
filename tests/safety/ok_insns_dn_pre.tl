// A down-counter from a size counts its trips symbolically even where the
// size also has a numeric bound (@pre), and its start may come through
// decrements elsewhere in the function (tl0c/cost.tl ic_lin_dn,
// ic_lin_def): j = n then j -= K anywhere keeps j <= n, so while j >= E
// (j > E), E >= e, it runs at most (n + K - e) / K ((n + K - 1 - e) / K)
// times. Such a bound counts only when no other conjunct gives one, and
// only when at the size's bound on entry it is within 1/64 of the trips
// the loop's numeric bound gives (dtail's byte tail, at most 7 trips after
// its 8-byte loop, keeps its 7). mv is a block move's shape: 8-byte steps
// up then a byte tail continuing from them (x >= 0: ceil(n / K)), or
// 8-byte steps down from n then a byte tail down from where they stopped
// (j <= n); a call at a constant size costs the form there.
// Single-stepped (ptrace, each function called at every size 0..300, mv
// in both directions): every call is within its form, the least slack 1
// to 29 instructions.
// Runs: exit 42.
var buf: [u8; 1024];
var w: [u64; 64];

@insns(30 + n)
@trusted("counts 16-byte steps down from n: traps past its fuel")
@pre(n <= 1048576) fn dpre(n: u64) -> u64 {
    let s = 0;
    let j = n;
    while j >= 16 fuel 1048576 {
        j = j - 16;
        s = wadd(s, w[(j / 16) & 63]);
    }
    return s;
}

@insns(60 + 2 * n)
@trusted("8-byte steps down from n, then single steps down from there: traps past its fuel")
@pre(n <= 1048576) fn dtail(n: u64) -> u64 {
    let s = 0;
    let j = n;
    while j >= 8 fuel 1048576 {
        j = j - 8;
        s = wadd(s, w[(j / 8) & 63]);
    }
    while j > 0 fuel 1048576 {
        j = j - 1;
        s = wadd(s, 1);
    }
    return s;
}

@insns(30 + 10 * n)
@trusted("single steps down from n while above half of n: traps past its fuel")
@pre(n <= 1048576) fn dhalf(n: u64) -> u64 {
    let s = 0;
    let j = n;
    while j > n / 2 fuel 1048576 {
        j = j - 1;
        s = wadd(s, 1);
    }
    return s;
}

@insns(30 + 12 * n)
@trusted("single steps up to n less one, the bound a local one below n: traps past its fuel")
@pre(n <= 1048576) fn upm(n: u64) -> u64 {
    let m = n;
    if m > 0 {
        m = m - 1;
    }
    let s = 0;
    let i = 0;
    while i < m fuel 1048576 {
        s = wadd(s, w[i & 63]);
        i = i + 1;
    }
    return s;
}

@insns(60 + 16 * n)
@span(d, n, s, n) @pre(n <= 1048576) fn mv(d: u64, s: u64, n: u64) -> u64 {
    if d == s || n == 0 {
        return 0;
    }
    if d < s || d >= wadd(s, n) {
        let i = 0;
        while i < n fuel 1048576 {
            if n - i < 8 {
                break;
            }
            store64(d + i, load64(s + i));
            i = i + 8;
        }
        while i < n fuel 1048576 {
            store8(d + i, load8(s + i));
            i = i + 1;
        }
        return 0;
    }
    let j = n;
    while j >= 8 fuel 1048576 {
        j = j - 8;
        if j >= n || n - j < 8 {
            break;
        }
        store64(d + j, load64(s + j));
    }
    if j > n {
        return 0;
    }
    while j > 0 fuel 1048576 {
        j = j - 1;
        if j >= n {
            break;
        }
        store8(d + j, load8(s + j));
    }
    return 0;
}

@insns(1000)
fn m20() -> u64 {
    let b = bufaddr(buf);
    mv(b + 108, b + 100, 20);
    return mv(b, b + 64, 32);
}

fn main() -> u64 {
    let k = 0;
    while k < 64 fuel 64 {
        w[k] = 1;
        k = k + 1;
    }
    if dpre(32) != 2 || dpre(47) != 2 || dpre(15) != 0 {
        return 1;
    }
    if dtail(19) != 5 || dtail(16) != 2 || dtail(7) != 7 || dtail(0) != 0 {
        return 2;
    }
    if dhalf(16) != 8 || dhalf(17) != 9 || dhalf(0) != 0 {
        return 3;
    }
    if upm(10) != 9 || upm(0) != 0 {
        return 4;
    }
    let b = bufaddr(buf);
    k = 0;
    while k < 256 fuel 256 {
        buf[k] = k;
        k = k + 1;
    }
    m20();
    if buf[108] != 100 || buf[127] != 119 || buf[8] != 72 || buf[31] != 95 || buf[32] != 32 {
        return 5;
    }
    mv(b + 1, b, 100);
    if buf[1] != 64 || buf[100] != 99 {
        return 6;
    }
    return 42;
}
