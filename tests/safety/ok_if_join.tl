// The if join: after an if, a local that a branch assigns is in the join
// of its intervals at the end of each branch that reaches the end (a branch
// that always leaves adds nothing; with no else, the way past the then
// block adds the interval under the negated condition). Every function
// checks.
const N = 16;
var fo: [u64; N];
@range(16) var cnt: u64;
// A ring counter kept below its @range: n is at most 15 either way.
@total fn push(o: u64) -> u64 {
    let n = cnt;
    if n >= N {
        n = N - 1;
    }
    fo[n] = o;
    cnt = n + 1;
    return 0;
}
// An else if chain: i is in [0, 3], [4, 11] or 15.
@total fn pick(a: u64) -> u64 {
    let i = 0;
    if a < 4 {
        i = a;
    } else if a < 8 {
        i = a + 4;
    } else {
        i = 15;
    }
    return fo[i];
}
// A then block that always leaves: only the else branch reaches the end.
@total fn clamp(a: u64) -> u64 {
    let i = 0;
    if a >= N {
        return 0;
    } else {
        i = a;
    }
    return fo[i];
}
fn main() -> u64 {
    push(1);
    let a = pick(3);
    let b = clamp(2);
    if a < b {
        return 1;
    }
    return 0;
}
