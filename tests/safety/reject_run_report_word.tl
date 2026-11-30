// @run takes only (report): any other word is an attribute error (60).
// Expected: tl0c: error 60 line 3 (@run takes only report)
@run(strict) fn f() -> u64 {
    return 0;
}

fn main() -> u64 {
    return f();
}
