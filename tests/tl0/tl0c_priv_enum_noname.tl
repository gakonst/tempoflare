// expect: error tl0c: error 15 line 3
// "priv enum" without a name: once a trap in tl0c/enum.tl.
priv enum { A, B = 7, C, }
fn main() -> u64 { return 0; }
@legacy;
