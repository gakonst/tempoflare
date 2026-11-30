// expect: error error 60
// @cost needs its reason.
@cost(40)
fn probe(k: u64) -> u64 {
    return k;
}

fn main() -> u64 {
    return probe(1);
}
