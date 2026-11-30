// @ensures past a while loop: the way out of a loop (no iteration, or
// the condition failing at the head) holds the head's state, not the
// body's. "r = five(i);" in the body opens five's when-clause on r, but
// with n == 0 the body never runs and r is still 3 at "return r;", so
// result == 5 is not proven there.
// Expected: tl0c: error 130 line 24: @ensures(result == 5) not proven at this return
@ensures(result == 5 when result != 0)
fn five(c: u64) -> u64 {
    if c == 0 {
        return 0;
    }
    return 5;
}

@ensures(result == 5)
fn f(n: u64) -> u64 {
    let r = 3;
    let i = 0;
    while i < n && i < 4 fuel 4 {
        r = five(i);
        i = i + 1;
    }
    if r != 0 {
        return r;
    }
    return 5;
}

fn main() -> u64 {
    return f(syscall6(39, 0, 0, 0, 0, 0, 0)) - 5;
}
