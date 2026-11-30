// @ensures through a copy of a global: a call that stores n between the
// copy and the store ends j == n, and a store to n before the comparison
// ends the narrowing, so neither clause holds.
// Expected: tl0c: error 130 line 22: @ensures(n == old(n) + 1) not proven at this return
const CAP = 64;
var n: u64;
var tab: [u64; 64];

fn reset() -> u64 {
    n = 3;
    return 0;
}

@ensures(n == old(n) + 1)
fn push(v: u64) -> u64 {
    let j = n;
    if j >= CAP {
        exit(4);
    }
    reset();
    n = j + 1;
    return 1;
}

@ensures(n < CAP)
fn peek(v: u64) -> u64 {
    let j = n;
    n = v;
    if j >= CAP {
        exit(5);
    }
    return 0;
}

fn main() -> u64 {
    n = syscall6(39, 0, 0, 0, 0, 0, 0);
    push(syscall6(39, 1, 0, 0, 0, 0, 0));
    return peek(syscall6(39, 2, 0, 0, 0, 0, 0));
}
