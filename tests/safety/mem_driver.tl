// mem.tl's driver (tests/safety/mem_bundle.tl is mem.tl, a newline and
// byte 0x1c, then this file: printf '\n\034' between them). A @total sum
// and copy over arena spans through the typed accessors. Runs: exit 28.
const N = 8;

@consensus @bound(400) fn span_sum(base: u64, n: u64) -> u64 {
    let i = 0;
    let s = 0;
    while i < n && i < N fuel N {
        s = wadd(s, mem_ld64(base, n, i));
        i = i + 1;
    }
    return s;
}

@consensus fn span_copy8(dst: u64, dn: u64, src: u64, sn: u64) -> u64 {
    let i = 0;
    while i < sn && i < dn && i < N fuel N {
        mem_st8(dst, dn, i, mem_ld8(src, sn, i) & 255);
        i = i + 1;
    }
    return i;
}

@init fn setup() -> u64 {
    let w = mem_alloc64(N);
    let i = 0;
    while i < N fuel N {
        mem_st64(w, N, i, i);
        i = i + 1;
    }
    return w;
}

fn main() -> u64 {
    let w = setup();
    let b = mem_alloc8(4);
    span_copy8(b, 4, b, 4);
    return span_sum(w, N);
}
@legacy;
