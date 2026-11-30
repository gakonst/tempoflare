// @legacy is a module attribute only (followed by ";"), never an item's.
// Expected: tl0c: error 60 line 3
@legacy fn main() -> u64 {
    return 0;
}
