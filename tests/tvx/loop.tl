// tvx: sum skip
// tvx: main ok
// A loop: outside tvx's first fragment (loops are validated by induction
// in the next one).
fn sum(n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n && i < 100 fuel 101 {
        s = wadd(s, i);
        i = i + 1;
    }
    return s;
}

fn main() -> u64 {
    return 0;
}
