// tl0c: error 197 line 15.
// A ghost argument that calls a function: erasing it would drop the call: 197.
var calls: u64;

fn bump() -> u64 {
    calls = calls + 1;
    return calls;
}

@ghost(cap) fn f(n: u64, cap: u64) -> u64 {
    return n;
}

fn main() -> u64 {
    return f(0, bump());
}
@legacy;
