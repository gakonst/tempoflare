// mem.tl: bounds-checked typed access to arena memory for code the safety
// checker proves (tl0c/safety.tl). A span is (base, n): n elements at base,
// as mem_alloc64 / mem_alloc8 returned them at init. Each accessor is
// @trusted: its raw load or store and the base + i * size arithmetic are
// audited here once (a span lies inside the arena, so base + n * size does
// not overflow), and its @pre makes every @total caller prove the index is
// inside the span (error 72 otherwise). A caller that is not @total and
// breaks the precondition halts with exit(MEM_BAD), never reads outside the
// span.

const MEM_BAD = 70;

// Spans, at init: n words or n bytes.
@init @trusted("arena allocation at init") fn mem_alloc64(n: u64) -> u64 {
    return arena_alloc(n * 8);
}

@init @trusted("arena allocation at init") fn mem_alloc8(n: u64) -> u64 {
    return arena_alloc(n);
}

@trusted("raw arena load; @pre and a halting check keep i inside the span") @pre(i < n) fn mem_ld64(base: u64, n: u64, i: u64) -> u64 {
    if i >= n {
        exit(MEM_BAD);
    }
    return load64(base + i * 8);
}

@trusted("raw arena store; @pre and a halting check keep i inside the span") @pre(i < n) fn mem_st64(base: u64, n: u64, i: u64, v: u64) -> u64 {
    if i >= n {
        exit(MEM_BAD);
    }
    store64(base + i * 8, v);
    return 0;
}

@trusted("raw arena load; @pre and a halting check keep i inside the span") @pre(i < n) fn mem_ld8(base: u64, n: u64, i: u64) -> u64 {
    if i >= n {
        exit(MEM_BAD);
    }
    return load8(base + i);
}

@trusted("raw arena store; @pre and a halting check keep i inside the span") @pre(i < n && v <= 255) fn mem_st8(base: u64, n: u64, i: u64, v: u64) -> u64 {
    if i >= n || v > 255 {
        exit(MEM_BAD);
    }
    store8(base + i, v);
    return 0;
}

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
