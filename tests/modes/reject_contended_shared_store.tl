// tl0c: error 195 line 8.
// A contended address into a shared global (shared < contended): 195.
@mode(contended) var tab: u64;
@mode(shared) var ro: u64;

fn main() -> u64 {
    tab = mmap(4096);
    ro = tab;
    return 0;
}
@legacy;
