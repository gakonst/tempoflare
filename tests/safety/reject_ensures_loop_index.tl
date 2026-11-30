// A when-clause past a while loop, in a function with no clauses of its
// own: "r = small(i);" in the body opens small's "result < 8 when result
// != 0" on r, but with n == 0 the body never runs and r is still x, so
// t[r] is not proven in bounds (the walk proved it, and the built program
// read past t).
// Expected: tl0c: error 65 line 25
var t: [u64; 8];

@ensures(result < 8 when result != 0)
fn small(c: u64) -> u64 {
    if c == 0 {
        return 0;
    }
    return 3;
}

fn f(n: u64, x: u64) -> u64 {
    let r = x;
    let i = 0;
    while i < n && i < 4 fuel 4 {
        r = small(i);
        i = i + 1;
    }
    if r != 0 {
        return t[r];
    }
    return 0;
}

fn main() -> u64 {
    return f(0, syscall6(39, 0, 0, 0, 0, 0, 0));
}
