// Wrap caps need the wrap value to be a multiple of the step: s steps by
// 16 but wraps only at 150, which it never hits, so it grows past 144 and
// tab[s + 15] reads past the 160 entries.
// Expected: tl0c: error 65 line 10 (tab[s + 15])
var tab: [u64; 160];

fn spin(r: u64) -> u64 {
    let i = 0;
    let s = 0;
    let acc = 0; while i < r && i < 1000 fuel 1000 { acc = acc ^ tab[s + 15];
        s = s + 16;
        if s == 150 {
            s = 0;
        }
        i = i + 1;
    }
    return acc;
}

fn main() -> u64 {
    return spin(10) & 1;
}
