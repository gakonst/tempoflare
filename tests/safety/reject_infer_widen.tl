// ok_infer_widen.tl with head stored one past the slot it took (n + 1,
// which may be CAP): the guess for head widens past CAP - 1 to CAP, so
// val[h] and nx[h] in sum are not proven in range, and the guesses never
// hide it: tl0c: error 65 line 27.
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
    head = n + 1;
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
