// x < 3 + 1 lets x be 3, past a3. Only a one-token right side is a fact;
// the rule mutation test (any comparison after the first token read as
// x < 3) accepted this program, which traps for x = 3.
var a3: [u64; 3];

fn f(x: u64) -> u64 {
    if x < 3 + 1 {
        return a3[x];
    }
    return 0;
}

fn main() -> u64 {
    return f(3);
}
