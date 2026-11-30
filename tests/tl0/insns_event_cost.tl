// expect: error error 60
// @event and @cost on one function contradict each other.
@event("trace")
@cost(4, "one store")
fn report(n: u64) -> u64 {
    return n;
}

fn main() -> u64 {
    return report(1);
}
