// tl0c: error 60 line 3.
// @untrusted marks a function's result or a global, never a const.
@untrusted const T_N = 4;

fn main() -> u64 {
    return T_N & 1;
}
