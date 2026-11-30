// Counting loops: "while x > T fuel N" (or x >= T) whose body steps x
// down once per iteration, "x = x - K;" at its top level, runs at most
// ceil((hi(x) - lo(T)) / K) times (floor + 1 for >=), so the fuel is proven;
// x keeps [lo(T) + 1, hi(x)] in the body and lo(T) after. A tracked global
// counter (counting up or down) qualifies even when the body calls a
// function, if no call can store it: every store to it is in this
// function, which no call cycle reenters.
// Runs: exit 15
const N = 8;
const STEP = 4;
var buf: [u64; N];
var g_i: u64;

fn last_set() -> u64 {
    let i = N;
    while i > 0 fuel N {
        i = i - 1;
        if buf[i] != 0 {
            return i;
        }
    }
    return N;
}

fn above(lo: u64) -> u64 {
    if lo > 3 {
        return 0;
    }
    let i = 7;
    let c = 0;
    while i > lo fuel 7 {
        if buf[i] != 0 {
            c = i;
        }
        i = i - 1;
    }
    if c == 0 {
        return i;
    }
    return c;
}

fn quarters() -> u64 {
    let b = 16;
    while b >= STEP fuel 4 {
        b = b - STEP;
    }
    return b;
}

fn noop() -> u64 {
    return 0;
}

fn count() -> u64 {
    g_i = 0;
    while g_i < 6 fuel 6 {
        g_i = g_i + 1;
        noop();
    }
    return g_i;
}

fn main() -> u64 {
    buf[5] = 1;
    // 5, 5, 0 and 6: 0b1111.
    let r = 0;
    if last_set() == 5 {
        r = r | 1;
    }
    if above(1) == 5 {
        r = r | 2;
    }
    if quarters() == 0 {
        r = r | 4;
    }
    if count() == 6 {
        r = r | 8;
    }
    return r;
}
