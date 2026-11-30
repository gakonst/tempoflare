// expect: error error 60
// @insns goes before a fn only.
@insns(10)
var x: u64;

fn main() -> u64 {
    return x;
}
