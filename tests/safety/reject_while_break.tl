// A loop that can break says nothing about its condition after it: i
// can be 0 here, so i - 4 can underflow. The rule mutation test (the exit
// fact assumed only when the body breaks) accepted this program, which
// traps for x = 0.
fn f(x: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 8 {
        if x == 0 {
            break;
        }
        i = i + 1;
    }
    return i - 4;
}

fn main() -> u64 {
    return f(0);
}
