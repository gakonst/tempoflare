// A loop without break leaves with its condition false: after
// while i < 4, i >= 4, so i - 4 cannot underflow. And a counter stepping
// by 3 below 10 runs ceil(10 / 3) = 4 times (the report pins the cost).
// The rule mutation test (the exit fact dropped, or the count rounded
// down) rejected this or changed its cost. Runs: exit 0.
fn f(x: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 8 {
        i = i + 1;
    }
    return i - 4;
}

fn g() -> u64 {
    let i = 0;
    let s = 0;
    while i < 10 fuel 16 {
        s = s ^ i;
        i = i + 3;
    }
    return s;
}

fn main() -> u64 {
    return f(0) ^ g() ^ 3 ^ 6 ^ 9;
}
