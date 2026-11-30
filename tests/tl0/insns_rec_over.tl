// expect: error error 136
// sum's bound is (32 + 1) x 30 = 990 instructions (tl0c/cost.tl
// ic_rec_*: a @rec(32) linear recursion); main's sum(32, 0) single-steps
// at 946, so a budget of 945 is under the real count as well: 136.
var buf: [u8; 64];

@insns(945)
@rec(32) @total fn sum(d: u64, i: u64) -> u64 {
    if d == 0 {
        return 0;
    }
    if i >= 64 {
        return 0;
    }
    return wadd(buf[i], sum(d - 1, i + 1));
}

fn main() -> u64 {
    return sum(32, 0) & 0;
}
