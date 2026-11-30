// A function's assumed return widened to unbounded drops out of the
// prepass's return checks (tl0c/infer.tl). The walks before the prepass
// find inner's return in [0, 1], so outer's first round assumes it and
// outer returns at most 1; the prepass walks quietly, which skips inner's
// loop join, so inner's round-1 return is any u64, and outer's next round
// exceeds its guess past every threshold: outer's assumed return is
// dropped. The rounds after that check only the returns still assumed, so
// they prove the guesses for head and nx[] as in ok_infer_widen.tl, and
// every function checks with no @legacy. Runs: exit 8.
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


var on: u64;

fn inner(x: u64) -> u64 {
    let ok = 1;
    let i = 0;
    while i < 3 fuel 3 {
        if x == i {
            ok = 0;
        }
        i = i + 1;
    }
    return ok;
}

fn outer(x: u64) -> u64 {
    if on == 1 {
        return 1;
    }
    return inner(x);
}

fn main() -> u64 {
    add(3);
    add(4);
    return sum() + outer(5);
}
