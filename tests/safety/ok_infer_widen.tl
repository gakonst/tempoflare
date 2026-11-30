// Bounds of vars and array elements found by guess and check
// (tl0c/infer.tl): head and every nx[] element are only ever stored a
// slot below n, and n, a @capacity counter, stays at most CAP, but head
// is also stored nx[head], so no single pass bounds either: the prepass
// guesses both at most 0, widens each to the const threshold CAP - 1 when
// its stores exceed the guess, and the next round proves the guesses (every
// store keeps them when every load does). val[] takes add's arguments, 3
// and 4. So val[h] and nx[h] in sum are in range, and every function checks
// with no @legacy. Runs: exit 7.
const CAP = 16;
var val: [u64; CAP];
var nx: [u64; CAP];
@capacity(CAP, drop) var n: u64;
var head: u64;

fn add(v: u64) -> u64 {
    if n == CAP {
        return 0;
    }
    val[n] = v;
    nx[n] = head;
    head = n;
    n = n + 1;
    return 1;
}

fn sum() -> u64 {
    let s = 0;
    let h = head;
    let i = 0;
    while i < n fuel CAP {
        s = (s + val[h]) & 65535;
        h = nx[h];
        i = i + 1;
    }
    return s;
}

fn main() -> u64 {
    add(3);
    add(4);
    return sum();
}
