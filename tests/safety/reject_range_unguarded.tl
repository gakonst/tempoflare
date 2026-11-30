// A global counter is inferred to stay within the arrays it indexes only
// when every store keeps it there: push stores n_it + 1 without a capacity
// guard, so n_it gets no range and its index is not proven.
// Expected: tl0c: error 65 line 10 (it_v[n_it] with n_it unbounded)
const CAP = 16;
var n_it: u64;
var it_v: [u64; CAP];

@total fn push(v: u64) -> u64 {
    it_v[n_it] = v; // <- error
    n_it = n_it + 1;
    return n_it;
}

fn main() -> u64 {
    push(3);
    return n_it - 1;
}
@legacy;
