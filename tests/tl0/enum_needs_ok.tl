// expect: exit 3
// The same call compiles in a function that calls the reader.
fn rd() -> u64 {
    return 0;
}
@needs(rd) @expand fn spec(x: u64) -> u64 { return x; }

fn main() -> u64 {
    rd();
    return spec(3);
}
