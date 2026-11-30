// @ensures through a copy of a global (tl0c/ensures.tl): after
// "let j = n;" with no store to n since, j == n, so "n = j + 1;" keeps the
// exact change n == old(n) + 1 (a journal push), and a comparison on j
// narrows n (n < CAP at peek's return).
const CAP = 64;
var n: u64;
var tab: [u64; 64];

@ensures(n == old(n) + 1 && n <= CAP when result != 0)
fn push(v: u64) -> u64 {
    let j = n;
    if j >= CAP {
        exit(4); return 0;
    }
    tab[j] = v;
    n = j + 1;
    return j + 1;
}

@ensures(n < CAP && n == old(n))
fn peek() -> u64 {
    let j = n;
    if j >= CAP {
        exit(5);
    }
    return tab[j];
}

fn main() -> u64 {
    n = syscall6(39, 0, 0, 0, 0, 0, 0);
    push(syscall6(39, 1, 0, 0, 0, 0, 0));
    return peek();
}
