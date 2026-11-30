// @ensures (tl0c/ensures.tl): next_slot's "result < cap" is what lets
// fill index ring with its result; old() states that the cursor never
// moves backwards.
// expect: exit 5
var ring: [u64; 8];
var cursor: u64;

@ensures(result < cap && cursor >= old(cursor))
@modifies(cursor)
fn next_slot(cap: u64) -> u64 {
    if cap == 0 {
        return 0;
    }
    if cursor >= 1000000 {
        return 0;
    }
    cursor = cursor + 1;
    return cursor % cap;
}

fn fill(v: u64) -> u64 {
    let k = next_slot(8);
    ring[k] = v;
    return k;
}

fn main() -> u64 {
    let i = 0;
    let last = 0;
    while i < 5 fuel 5 {
        last = fill(i);
        i = i + 1;
    }
    return last;
}
