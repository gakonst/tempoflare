// @ensures through a copy of a global: the push stores the copy back
// without the increment, so n == old(n) + 1 fails.
// Expected: tl0c: error 130 line 16: @ensures(n == old(n) + 1) not proven at this return
const CAP = 64;
var n: u64;
var tab: [u64; 64];

@ensures(n == old(n) + 1)
fn push(v: u64) -> u64 {
    let j = n;
    if j >= CAP {
        exit(4); return 0;
    }
    tab[j] = v;
    n = j;
    return 1;
}

fn main() -> u64 {
    n = syscall6(39, 0, 0, 0, 0, 0, 0);
    push(syscall6(39, 1, 0, 0, 0, 0, 0));
    return 0;
}
