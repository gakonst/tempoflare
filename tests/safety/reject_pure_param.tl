// A function that only assigns its own parameter has no effect: the
// assignment changes its copy. Dropping its result is 95, as for any pure
// function (the caller meant to keep the clamped value).
// Expected: tl0c: error 95 line 15 (clamp's result is dropped)
fn clamp(n: u64, hi: u64) -> u64 {
    if n > hi {
        n = hi;
    }
    return n;
}

fn main() -> u64 {
    let v = 9;
    let hi = 4;
    clamp(v, hi); // <- error
    return v - 9;
}
@legacy;
