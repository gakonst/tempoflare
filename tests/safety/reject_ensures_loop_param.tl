// @ensures past a while loop: a when-clause whose C names the callee's
// parameter ("result == c when result != 0", c bound to 7) opened in the
// body is not the clause of r after the loop: with n == 0, r is 3.
// Expected: tl0c: error 130 line 22: @ensures(result == 7) not proven at this return
@ensures(result == c when result != 0)
fn same(c: u64) -> u64 {
    if c == 9 {
        return 0;
    }
    return c;
}

@ensures(result == 7)
fn f(n: u64) -> u64 {
    let r = 3;
    let i = 0;
    while i < n && i < 4 fuel 4 {
        r = same(7);
        i = i + 1;
    }
    if r != 0 {
        return r;
    }
    return 7;
}

fn main() -> u64 {
    return f(syscall6(39, 0, 0, 0, 0, 0, 0)) - 7;
}
