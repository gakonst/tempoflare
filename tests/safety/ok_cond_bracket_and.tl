// A condition splits on && and || only outside parentheses and brackets:
// gb[1 && 1] is one atom (the checker used to split inside the index and
// trap on the halves).
// Runs: exit 0.
var gb: [u8; 8];

fn main() -> u64 {
    if gb[1 && 1] {
        return 1;
    }
    if gb[0 || 1] == 0 && gb[1 && 0] == 0 {
        return 0;
    }
    return 2;
}
