// expect: exit 42
// Proven index bounds (tl0c/safety.tl: sf_pv_note at the "[", gen.tl
// t0_index): an index every real walk of the checker proved below its
// array's length compiles without its bound check; the rest keep it.
// Proven: a loop index under its bound, a masked index, a @pre that the
// only (checked) caller proves.
var a: [u64; 16];

@pre(i < 16) fn get(i: u64) -> u64 {
    return a[i];
}

fn main() -> u64 {
    let i = 0;
    while i < 16 fuel 16 {
        a[i] = i;
        i = i + 1;
    }
    let s = a[argc() & 15] + get(13);
    return s + 28;
}
