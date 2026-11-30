// Past bug: the trace capture's code table kept every code ever read and,
// once full, silently stopped adding, so every later block that read new
// code was untraceable. A counter that is incremented and compared with a
// const is a fill counter: without @capacity (and so a declared policy) check0
// and build0 refuse it (76).
// Expected: tl0c: error 76 line 15
const TC_CAP = 2;
var tc_hash: [u64; TC_CAP];
var tc_n: u64;

fn tc_add(h: u64) -> u64 {
    if tc_n < TC_CAP {
        tc_hash[tc_n] = h;
    }
    tc_n = tc_n + 1;
    return 0;
}

fn main() -> u64 {
    tc_add(1);
    tc_add(2);
    tc_add(3);
    return tc_n;
}

@legacy;
