// Past bug (found by this check in tl0c/gen.tl): a while loop's depth
// counter n_loops was incremented for its condition before the MAX_LOOPS
// check, so at the deepest nesting the condition ran one past the loop
// tables. An insert into a @capacity buffer needs a room check that covers it.
// Expected: tl0c: error 73 line 15 (n_loops + 1 is not proven <= MAX_LOOPS)
const MAX_LOOPS = 3;
var loop_head: [u64; MAX_LOOPS];
@capacity(MAX_LOOPS, fatal) var n_loops: u64;

fn cond() -> u64 {
    return 0;
}

fn gen_while(head: u64) -> u64 {
    n_loops = n_loops + 1; // <- error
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
