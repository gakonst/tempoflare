// expect: trap
// A function that returns from inside its loop and halts after it still
// returns: the value it passes on keeps its range through a caller that
// returns its result, and the index after the call keeps its check.
var a: [u64; 4];
@trusted("halts the program") fn halt(code: u64) -> u64 {
    exit(code);
    return 0;
}
fn find(x: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        if x == 0 {
            return 9;
        }
        i = i + 1;
    }
    return halt(1);
}
fn pass(x: u64) -> u64 {
    return find(x);
}
fn main() -> u64 {
    let v = pass(0);
    return a[v];
}
@legacy;
