// Report-only (violations expected: autototal marks each fn @total).
// Global mod summaries: a call puts back to its range only the tracked
// globals its callee (or anything it reaches) may store. keep_ok's
// buf[g_n] stays proven across note(), which stores only g_seen; lose's
// does not, since bump() reaches g_n through step().
var buf: [u64; 16];
var g_n: u64;
var g_seen: u64;

fn note() -> u64 {
    g_seen = 1;
    return 0;
}

fn step() -> u64 {
    g_n = 99;
    return 0;
}

fn bump() -> u64 {
    return step();
}

fn keep_ok() -> u64 {
    if g_n < 16 {
        note();
        buf[g_n] = 1;
    }
    return 0;
}

fn lose() -> u64 {
    if g_n < 16 {
        bump();
        buf[g_n] = 1;
    }
    return 0;
}

fn main() -> u64 {
    keep_ok();
    lose();
    return 0;
}
