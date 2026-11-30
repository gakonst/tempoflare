// Wrap caps need the index to enter at a multiple of the step: s starts
// at 8, so it reaches 152 and tab[s + 15] reads past the 160 entries.
// Expected: tl0c: error 65 line 10 (tab[s + 15])
var tab: [u64; 160];

fn spin(r: u64) -> u64 {
    let i = 0;
    let s = 8;
    let acc = 0;
    while i < r && i < 1000 fuel 1000 { acc = acc ^ tab[s + 15];
        s = s + 16;
        if s == 160 {
            s = 0;
        }
        i = i + 1;
    }
    return acc;
}

fn main() -> u64 {
    return spin(10) & 1;
}
