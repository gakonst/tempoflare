// Past bug class: a safety annotation that checked nothing. A misspelled
// attribute (@consenus) must be an error, never silently ignored, or the
// code it marks loses its checks without anyone noticing.
// Expected: tl0c: error 60 line 7 (unknown attribute)
var bal: [u64; 4];

@consenus fn credit(i: u64, v: u64) -> u64 { // <- error
    bal[i] = bal[i] + v;
    return 0;
}

fn main() -> u64 {
    credit(1, 5);
    return bal[1];
}
@legacy;
