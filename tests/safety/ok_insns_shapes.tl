// Loop shapes only @insns reads (tl0c/cost.tl ic_cj5, ic_lin_up,
// ic_lin_dn; they change nothing the checker or the code generator
// decide): x + c <= T with x stepping up (x <= T), P - x >= C with x
// stepping up (x <= P: the "-" traps on underflow), and x > E with x
// stepping down. A local declared once as P, P - y, P / y or P % y is at
// most P, so a loop with no numeric bound that such a local bounds (tail),
// or whose counter steps down from one (back), counts P's coefficient.
// Each budget is linear in n (the loops trap past their fuel, so they are
// @trusted); all's constant arguments give a number.
// Runs: exit 0 (argc() is 1: every count is 0).
@insns(40 + 10 * n)
@trusted("counts the words of n bytes: traps past its fuel")
fn words(n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i + 8 <= n fuel 1048576 {
        s = wadd(s, 1);
        i = i + 8;
    }
    return s;
}

@insns(40 + 12 * n)
@trusted("counts the 16-byte blocks of n bytes: traps past its fuel")
fn blocks(n: u64) -> u64 {
    let s = 0;
    let off = 0;
    while n - off >= 16 fuel 1048576 {
        s = wadd(s, 1);
        off = off + 16;
    }
    return s;
}

@insns(40 + 12 * n)
@trusted("counts n - k: traps past its fuel")
fn tail(n: u64, k: u64) -> u64 {
    let rem = n - k;
    let s = 0;
    let i = 0;
    while i < rem fuel 1048576 {
        s = wadd(s, 1);
        i = i + 1;
    }
    return s;
}

@insns(40 + 12 * n)
@trusted("counts n - 3 k down: traps past its fuel")
fn back(n: u64, k: u64) -> u64 {
    let j = n - k;
    let s = 0;
    while j > 2 * k fuel 1048576 {
        j = j - 1;
        s = wadd(s, 1);
    }
    return s;
}

@insns(3000)
fn all() -> u64 {
    return wadd(wadd(words(64), blocks(64)), wadd(tail(20, 2), back(20, 2)));
}

fn main() -> u64 {
    let a = argc();
    let s = wadd(wadd(words(a), blocks(a)), wadd(tail(a, 1), back(a, 1)));
    if s != 0 {
        return s;
    }
    return 0 * all();
}
