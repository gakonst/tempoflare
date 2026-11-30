// expect: error error 60
// A term is linear: a product of two parameters is not.
@insns(10 + n * m)
fn f(n: u64, m: u64) -> u64 {
    return n;
}

fn main() -> u64 {
    return f(1, 2);
}
