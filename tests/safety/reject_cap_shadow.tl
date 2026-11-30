// A parameter named like a @capacity counter does not get the counter's
// [0, N]: buf has N + 1 slots and pos is only the counter's name here, so
// get(9) reads past it.
// Expected: tl0c: error 65 line 11 (pos is any u64)
const N = 4;
var buf: [u64; 5];
@capacity(N, fatal) var pos: u64;

fn noop() -> u64 { return 0; }

fn get(pos: u64) -> u64 { noop(); return buf[pos]; } // <- error

fn main() -> u64 {
    return get(9);
}
