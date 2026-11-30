// expect: exit 42
// @jit(N, "reason"): each call through a pointer (call2) in the function's
// code counts N instructions of generated code (tl0c/cost.tl), so callers
// keep a bound; without it the call leaves them unbounded (137, jit_none).
// It is not trusted like @cost: a program that generates pages decodes each
// one with x86dec.tl and halts when it runs more than its callers declare
// (crypto/jit_bound.tl, tests/jit_bound). Here run_page is small and comes
// first, so it is inlined into answer: its call2 is in answer's code and
// counts run_page's 2.
@trusted("mmap(2) of one page, its 6 bytes stored, then mprotect(2) to read+exec") fn make_page() -> u64 {
    let p = mmap(4096);
    store8(p, 0xb8);
    store8(p + 1, 42);
    store8(p + 2, 0);
    store8(p + 3, 0);
    store8(p + 4, 0);
    store8(p + 5, 0xc3);
    mprotect(p, 4096, 5);
    return p;
}

@jit(2, "the page is mov eax, 42; ret")
@trusted("calls the page make_page built and made executable") fn run_page(p: u64) -> u64 {
    return call2(p, 0, 0);
}

@insns(100)
fn answer(p: u64) -> u64 {
    return run_page(p);
}

fn main() -> u64 {
    return answer(make_page());
}
