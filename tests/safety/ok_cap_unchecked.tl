// The fix for reject_cap_unchecked.tl (and tl0c/gen.tl's): the MAX_LOOPS
// check comes before every increment, and its halt is the declared policy.
// Runs: exit 1
const MAX_LOOPS = 3;
var loop_head: [u64; MAX_LOOPS];
@capacity(MAX_LOOPS, fatal) var n_loops: u64;

fn cond() -> u64 {
    return 0;
}

fn gen_while(head: u64) -> u64 {
    if n_loops == MAX_LOOPS {
        exit(45);
    }
    n_loops = n_loops + 1;
    cond();
    n_loops = n_loops - 1;
    if n_loops == MAX_LOOPS {
        exit(45);
    }
    loop_head[n_loops] = head;
    n_loops = n_loops + 1;
    return 0;
}

fn main() -> u64 {
    gen_while(7);
    return n_loops;
}

@legacy;
