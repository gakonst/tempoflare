// x != t where x is known to be exactly t (here k == 0): the branch is
// dead and the facts in it are empty. The rule mutation test (x != 0 with
// x in [0, 0] narrowing hi below zero) made the checker trap on this
// program. Runs: exit 0.
var a: [u64; 2];

fn f(x: u64) -> u64 {
    let k = 0;
    if k != 0 {
        return a[x & 1];
    }
    return a[k];
}

fn main() -> u64 {
    return f(1);
}
