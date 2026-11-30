// expect: error 237
// The test as one term of an && condition falls through the same way.
enum PcStatus { Ok, Revert, Halt, }
var done: u64;
fn step(n: u64) -> PcStatus {
    if n == 0 {
        return PcStatus.Halt;
    }
    return PcStatus.Ok;
}
fn main() -> u64 {
    let n = 2;
    if n > 1 && step(n) == PcStatus.Ok {
        done = 1;
    }
    return done;
}
