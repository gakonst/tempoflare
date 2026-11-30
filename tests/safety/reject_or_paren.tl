// (y < 1) || y < 9 && x < 4 holds for y = 0 and any x, so it says
// nothing about x. The rule mutation test (parentheses not counted when
// looking for a top-level ||) took x < 4 from it and accepted this
// program, which traps for x = 100.
var a: [u64; 4];

fn f(x: u64, y: u64) -> u64 {
    if (y < 1) || y < 9 && x < 4 {
        return a[x];
    }
    return 0;
}

fn main() -> u64 {
    return f(100, 0);
}
