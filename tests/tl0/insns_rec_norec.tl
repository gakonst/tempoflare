// expect: error error 137
// Recursion without a @rec depth has no instruction bound: nothing proves
// how deep it goes (halving is not the @rec rule's d - 1, and a call
// that does not drop the depth with @rec is 69, tests/safety
// reject_rec_nodec), so a budget over it is 137, "unbounded recursion
// through half".
fn half(d: u64) -> u64 {
    if d == 0 {
        return 0;
    }
    return wadd(half(d / 2), 1);
}

@insns(100000)
fn top() -> u64 {
    return half(1000);
}

fn main() -> u64 {
    return top() & 0;
}
@legacy;
