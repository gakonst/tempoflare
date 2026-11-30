// tl0c: error 194 line 7.
// A store through shared (read-only shared) memory: 194.
@mode(shared) var ro: u64;

fn main() -> u64 {
    ro = mmap(4096);
    store64(ro, 1);
    return 0;
}
@legacy;
