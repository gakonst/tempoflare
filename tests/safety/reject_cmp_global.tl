// A u64 global bounds nothing: x < gv with gv = 1000 lets x reach 999,
// past a255. The rule mutation test (every global but a u8 one taken as
// at most 255) accepted this program, which traps.
var a255: [u64; 255];
var gv: u64;

fn f(x: u64) -> u64 {
    if x < gv {
        return a255[x];
    }
    return 0;
}

fn main() -> u64 {
    gv = 1000;
    return f(999);
}
