// expect: error error 65 line 25
// Checked: find returns 9 from inside its loop and halts only after it, so
// it counts as returning, pass returns [9, 9], and a[v] (4 entries) is an
// unproven index (65) rather than one proven from an empty return range.
var a: [u64; 4];
@trusted("halts the program") fn halt(code: u64) -> ! {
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
