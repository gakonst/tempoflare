// A when-clause the then block opened, on the else path of an if, in a
// function with no clauses of its own: the else path holds r from before
// the if (x), not small's "result < 8 when result != 0", so t[r] is not
// proven in bounds there.
// Expected: tl0c: error 65 line 22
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
    if n == 1 {
        r = small(n);
    } else {
        if r != 0 {
            return t[r];
        }
    }
    return 0;
}

fn main() -> u64 {
    return f(0, syscall6(39, 0, 0, 0, 0, 0, 0));
}
