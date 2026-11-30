// Report-only (violations expected: autototal marks each fn @total).
// A call in the right operand of && / || or inside an if puts back to
// their range only the globals its callee may store (sf_gh_span), not every
// tracked global. keep_and's and keep_if's buf[g_n] stay proven across
// note(), which stores only g_seen; lose_and's and lose_if's do not, since
// bump() stores g_n.
var buf: [u64; 16];
var g_n: u64;
var g_seen: u64;

fn note() -> u64 {
    g_seen = 1;
    return 0;
}

fn bump() -> u64 {
    g_n = 99;
    return 0;
}

fn keep_and() -> u64 {
    if g_n < 16 {
        let a = g_seen == 0 && note() == 0;
        buf[g_n] = a;
    }
    return 0;
}

fn keep_if() -> u64 {
    if g_n < 16 {
        if g_seen == 0 {
            note();
        }
        buf[g_n] = 1;
    }
    return 0;
}

fn lose_and() -> u64 {
    if g_n < 16 {
        let a = g_seen == 0 || bump() == 0;
        buf[g_n] = a;
    }
    return 0;
}

fn lose_if() -> u64 {
    if g_n < 16 {
        if g_seen == 0 {
            bump();
        }
        buf[g_n] = 1;
    }
    return 0;
}

fn main() -> u64 {
    keep_and();
    keep_if();
    lose_and();
    lose_if();
    return 0;
}
