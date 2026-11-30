// Past bug class: a total function calling a partial helper. A consensus
// state transition was checked, but the balance helper it called indexed
// and added unchecked, so a bad account index or amount still crashed it.
// Expected: tl0c: error 66 line 23 (@total transfer calls credit, not @total)
const N = 4;
const SUPPLY = 1000000000000;
var bal: [u64; N];

fn credit(i: u64, v: u64) -> u64 {
    bal[i] = bal[i] + v;
    return 1;
}

@total fn transfer(from: u64, to: u64, v: u64) -> u64 {
    if from >= N {
        return 0;
    }
    let b = bal[from];
    if v > b {
        return 0;
    }
    bal[from] = b - v;
    return credit(to, v); // <- error
}

fn main() -> u64 {
    bal[0] = 10;
    transfer(0, 2, 7);
    return bal[2];
}
@legacy;
