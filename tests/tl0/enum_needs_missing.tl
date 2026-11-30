// expect: error 163
// An @expand maker marked @needs(g) is called only in a function that calls
// g itself: the chainspec's schedule (imp_sched_spec) only where the V lines
// are read (imp_v_line), so a driver that drops them does not compile.
fn rd() -> u64 {
    return 0;
}
@needs(rd) @expand fn spec(x: u64) -> u64 { return x; }

fn main() -> u64 {
    return spec(3);
}
