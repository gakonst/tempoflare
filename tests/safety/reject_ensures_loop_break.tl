// @ensures past a while loop with a break: the way out at the head (no
// iteration, or the condition failing) and at the break holds no
// when-clause the body opened after the break ("r = five(i);"): with
// n == 0, or a break at i == 2 after r = five(1), r may still be 3.
// Expected: tl0c: error 130 line 26: @ensures(result == 5) not proven at this return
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
        i = i + 1;
        if i == 2 {
            break;
        }
        r = five(i);
    }
    if r != 0 {
        return r;
    }
    return 5;
}

fn main() -> u64 {
    return f(syscall6(39, 0, 0, 0, 0, 0, 0)) - 5;
}
