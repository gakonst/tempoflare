// As reject_pure_drop.tl, for intrinsics: wsub and wadd only compute a
// value, so a statement that drops one does nothing. The decrement here
// was meant as an assignment.
// Expected: tl0c: error 95 line 10 (wsub's result is dropped);
// check0 also lists line 11 (wadd's)
var left: u64;

@run fn take(n: u64) -> u64 {
    let k = left;
    wsub(k, n); // <- error
    wadd(k, 0);
    left = k;
    return k;
}

fn main() -> u64 {
    left = 9;
    take(3);
    return left - 9;
}
@legacy;
