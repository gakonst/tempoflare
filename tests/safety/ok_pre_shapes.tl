// Each @pre operator proven at a call from the caller's facts: >=, ==, !=
// and > (rule mutations that weakened these went unnoticed). Runs: exit 0.
@pre(x >= 4) fn g_ge(x: u64) -> u64 {
    return x - 4;
}

@pre(x == 4) fn g_eq(x: u64) -> u64 {
    return x - 4;
}

@pre(x != 4) fn g_ne(x: u64) -> u64 {
    return x;
}

@pre(x > 3) fn g_gt(x: u64) -> u64 {
    return x - 4;
}

fn f(y: u64) -> u64 {
    let s = 0;
    if y >= 4 {
        s = s ^ g_ge(y);
    }
    if y == 4 {
        s = s ^ g_eq(y);
    }
    if y > 4 {
        s = s ^ g_ne(y);
    }
    if y > 3 {
        s = s ^ g_gt(y);
    }
    return s;
}

fn main() -> u64 {
    return (f(4) ^ f(5)) & 0;
}
