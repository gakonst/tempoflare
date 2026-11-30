// @ensures across an if's branches: the else path starts from the state
// before the then block, so the then block's change to g is not g's
// change there, and a copy's increment on one branch only is not the
// change after the if.
// Expected: tl0c: error 130 line 17: @ensures(g == old(g) + 1) not proven at this return
var g: u64;

@ensures(g == old(g) + 1)
fn f(c: u64) -> u64 {
    if g >= 1000 {
        exit(3);
    }
    if c == 0 {
        g = g + 1;
        return 0;
    } else {
        return 1;
    }
}

@ensures(g == old(g) + 1)
fn h(c: u64) -> u64 {
    if g >= 1000 {
        exit(3);
    }
    let j = g;
    if c == 0 {
        g = j + 1;
    }
    return 0;
}

fn main() -> u64 {
    g = syscall6(39, 0, 0, 0, 0, 0, 0);
    f(syscall6(39, 1, 0, 0, 0, 0, 0));
    return h(syscall6(39, 2, 0, 0, 0, 0, 0));
}
