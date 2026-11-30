// expect: error 60
// @modifies_assumed needs its reason string.
@modifies_assumed fn jc(f: u64) -> u64 {
    call2(f, 0, 0);
    return 0;
}

fn main() -> u64 {
    return 0;
}
