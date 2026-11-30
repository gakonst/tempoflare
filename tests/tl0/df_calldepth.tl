// expect: exit 1
// A program that reads calldepth() keeps every depth count (tl0c/gen.tl
// t0_depth_free: none of its functions is depth-free), so this acyclic
// chain reads the depth it did before: main counts one, and f and g,
// inlined, count none. Were main depth-free it would read 0.
fn g(x: u64) -> u64 { return calldepth() + x; }
fn f(x: u64) -> u64 { return g(x) + 0; }
fn main() -> u64 { return f(0); }
@legacy;
