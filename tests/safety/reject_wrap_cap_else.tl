// Wrap caps need the reset to be the only other assignment: an else that
// steps s again leaves it off the multiples of 16, so it can pass 144.
// Expected: tl0c: error 65 line 10 (tab[s + 15])
var tab: [u64; 160];

fn spin(r: u64) -> u64 {
    let i = 0;
    let s = 0;
    let acc = 0;
    while i < r && i < 1000 fuel 1000 { acc = acc ^ tab[s + 15];
        s = s + 16;
        if s == 160 {
            s = 0;
        } else {
            s = s + 1;
        }
        i = i + 1;
    }
    return acc;
}

fn main() -> u64 {
    return spin(10) & 1;
}
