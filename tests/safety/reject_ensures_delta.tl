// @ensures with old(x) + K: insert promises exactly one more entry, and
// one path adds two.
// Expected: tl0c: error 130 line 14: @ensures(count == old(count) + 1) not proven at this return
var count: u64;

@ensures(count == old(count) + 1)
fn insert(v: u64) -> u64 {
    if count >= 100 {
        exit(3);
    }
    count = count + 1;
    if v == 7 {
        count = count + 1;
        return 1;
    }
    return 0;
}

fn main() -> u64 {
    return insert(1);
}
