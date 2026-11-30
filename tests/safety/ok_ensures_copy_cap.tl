// A copy of a @capacity counter (tl0c/ensures.tl, copies): after a guard
// "if k == 0 || n >= CAP { return ..; }" and a call that does not store
// n, "let q = n;" keeps n's bound, so tab[q] is in bounds, and the copy
// lets "n = q + 1;" keep n == old(n) + 1.
const CAP = 16;
@capacity(CAP, drop) var n: u64;
var tab: [u64; 16];
var seen: u64;

fn note(a: u64) -> u64 {
    seen = a;
    return 0;
}

@ensures(n == old(n) + 1 when result == 1)
fn add(k: u64) -> u64 {
    if k == 0 || n >= CAP {
        return 0;
    }
    note(k);
    let q = n;
    tab[q] = k;
    n = q + 1;
    return 1;
}

fn main() -> u64 {
    add(syscall6(39, 0, 0, 0, 0, 0, 0));
    add(syscall6(39, 1, 0, 0, 0, 0, 0));
    return 0;
}
