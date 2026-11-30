// @ensures with old(x) + K (tl0c/ensures.tl): a store of "g = g + K;" or
// "g = g - K;" keeps g's exact change since entry, so insert states that
// it adds exactly one entry and take that it removes one. main's
// tab[count] after take is proven in bounds from them: insert leaves
// count in [1, CAP], take one less (without take's clause, 65).
// Runs: exit 0
const CAP = 64;
@capacity(CAP, fatal) var count: u64;
var seq: u64;
var tab: [u64; 64];

@ensures(count == old(count) + 1 && seq == old(seq) + 2 && count <= CAP)
fn insert(v: u64) -> u64 {
    if count >= CAP {
        exit(3);
    }
    if seq >= 1000000 {
        exit(5);
    }
    tab[count] = v;
    count = count + 1;
    seq = seq + 1;
    seq = seq + 1;
    return 0;
}

@ensures(count == old(count) - 1)
fn take() -> u64 {
    if count == 0 {
        exit(4);
    }
    count = count - 1;
    return tab[count];
}

fn main() -> u64 {
    insert(5);
    take();
    tab[count] = 1;
    return 0;
}
