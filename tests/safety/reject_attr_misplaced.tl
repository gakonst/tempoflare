// Past bug class: a safety annotation that checked nothing. An attribute
// that is not before a fn (here before a var) is an error, not ignored.
// Expected: tl0c: error 60 line 4 (attribute not before fn)
@total var bal: [u64; 4]; // <- error

fn main() -> u64 {
    bal[1] = 5;
    return bal[1];
}
@legacy;
