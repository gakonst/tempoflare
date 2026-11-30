// An attribute given twice is error 60, so @bound(5) @bound(10) cannot
// say two things.
// Expected: tl0c: error 60 line 4
@bound(5) @bound(10) fn f() -> u64 {
    return 0;
}

fn main() -> u64 {
    return f();
}
@legacy;
