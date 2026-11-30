// tl0c: error 190 line 3.
// An empty refinement (no u64 is below 0): 190.
type Never = u64 where self < 0;

fn main() -> u64 {
    return 0;
}
@legacy;
