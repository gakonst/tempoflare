// @ensures across while loops (tl0c/ensures.tl): the way out of a loop
// holds the head's state, so what holds there still proves. A when-clause
// the body opens holds in the same iteration; an exact change made after
// a loop that never stores g holds; a global the loop never stores keeps
// g == old(g); and a global no store or call in the loop moves keeps
// the when-clause a call before the loop opened on it.
var g: u64;
var h: u64;

@ensures(result == 5 when result != 0)
fn five(c: u64) -> u64 {
    if c == 0 {
        return 0;
    }
    return 5;
}

@ensures(h == 7 when result == 0)
fn seth(c: u64) -> u64 {
    if c == 0 {
        h = 7;
        return 0;
    }
    return 1;
}

@ensures(result == 5)
fn first(n: u64) -> u64 {
    let i = 0;
    while i < n && i < 4 fuel 4 {
        let r = five(i);
        if r != 0 {
            return r;
        }
        i = i + 1;
    }
    return 5;
}

@ensures(g == old(g) + 1 && h == old(h))
fn bump(n: u64) -> u64 {
    if g >= 1000 {
        exit(4);
    }
    let i = 0;
    while i < n && i < 4 fuel 4 {
        i = i + 1;
    }
    g = g + 1;
    return 0;
}

@ensures(h == 7)
fn before(c: u64, n: u64) -> u64 {
    let r = seth(c);
    let i = 0;
    while i < n && i < 4 fuel 4 {
        i = i + 1;
    }
    if r == 0 {
        return 0;
    }
    h = 7;
    return 1;
}

fn main() -> u64 {
    g = syscall6(39, 0, 0, 0, 0, 0, 0);
    bump(syscall6(39, 2, 0, 0, 0, 0, 0));
    before(syscall6(39, 3, 0, 0, 0, 0, 0), syscall6(39, 4, 0, 0, 0, 0, 0));
    return first(syscall6(39, 1, 0, 0, 0, 0, 0)) - 5;
}
