// tl0c: error 195 line 7.
// A contended address returned from a function whose result is not
// declared contended: 195.
@mode(contended) var tab: u64;

@atomic fn base() -> u64 {
    return tab;
}

fn main() -> u64 {
    return 0;
}
@legacy;
