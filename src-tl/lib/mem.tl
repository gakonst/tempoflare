// mem.tl: bounds-checked typed access to arena memory for code the safety
// checker proves (tl0c/safety.tl). A span is (base, n): n elements at base,
// as mem_alloc64 / mem_alloc8 returned them at init. Each accessor is
// @trusted: its raw load or store and the base + i * size arithmetic are
// audited here once (a span lies inside the arena, so base + n * size does
// not overflow), and its @pre makes every @total caller prove the index is
// inside the span (error 72 otherwise). A caller that is not @total and
// breaks the precondition halts through mem_bad (rt_fatal(MEM_BAD): exit in
// src-tl/rt.tl, a trap in the pure SPF core's src-tl/spf/rt_core.tl), never
// reads outside the span. The one copy of these accessors for every build:
// node, net, consensus, tl-exec and the SPF core.

const MEM_BAD = 70;

// Halts with MEM_BAD. Kept out of line (its typed let: tl0c inlines no
// function with one) so the halt costs a call's few tokens in each accessor's
// inline budget, not rt_fatal's body.
@halts("halt primitive: stops the process") fn mem_bad() -> ! {
    let c: u64 = MEM_BAD;
    rt_fatal(c);
    return 0;
}

// 1 when r, a raw syscall's result, is a -errno (the top 4095 u64 values).
// net/sock.tl's name; the net and node/rpc_* socket code calls it too (the
// follower links no sock.tl, every program links this file).
@total fn sk_bad(r: u64) -> u64 {
    return r >= 0xfffffffffffff000;
}

// Spans, at init: n words or n bytes.
@init @trusted("arena allocation at init") fn mem_alloc64(n: u64) -> u64 {
    return arena_alloc(n * 8);
}

@init @span(return, n) fn mem_alloc8(n: u64) -> u64 {
    return arena_alloc(n);
}

@halts("unreviewed") @span(base, n * 8) @pre(i < n) fn mem_ld64(base: u64, n: u64, i: u64) -> u64 {
    if i >= n {
        mem_bad();
    }
    return load64(base + i * 8);
}

@halts("unreviewed") @span(base, n * 8) @pre(i < n) fn mem_st64(base: u64, n: u64, i: u64, v: u64) -> u64 {
    if i >= n {
        mem_bad();
    }
    store64(base + i * 8, v);
    return 0;
}

@halts("unreviewed") @span(base, n) @pre(i < n) fn mem_ld8(base: u64, n: u64, i: u64) -> u64 {
    if i >= n {
        mem_bad();
    }
    return load8(base + i);
}

@halts("unreviewed") @span(base, n) @pre(i < n && v <= 255) fn mem_st8(base: u64, n: u64, i: u64, v: u64) -> u64 {
    if i >= n || v > 255 {
        mem_bad();
    }
    store8(base + i, v);
    return 0;
}

// The k bytes at base + off of a span of n bytes, as a span of k bytes.
@trusted("base maps n bytes (its declared span); off <= n and k <= n - off are checked (halts otherwise), so base + off maps k bytes") @span(base, n, return, k) fn mem_sl(base: u64, n: u64, off: u64, k: u64) -> u64 {
    if off > n || k > n - off {
        mem_bad();
    }
    return base + off;
}

// The address of byte i of a span of n bytes (i == n: just past its end), to
// hand to code that takes addresses (crypto, other files).
@trusted("address inside a span; @pre and a halting check keep i within it") @pre(i <= n) fn mem_at(base: u64, n: u64, i: u64) -> u64 {
    if i > n {
        mem_bad();
    }
    return base + i;
}

// The 8 bytes at a as a little-endian / big-endian u64, and v written there.
// The big-endian store returns 8, the bytes written.
@total @span(a, 8) fn mem_get_le64(a: u64) -> u64 {
    let v = 0;
    let i = 0;
    while i < 8 fuel 8 {
        v = (v << 8) | mem_ld8(a, 8, 7 - i);
        i = i + 1;
    }
    return v;
}

@total @span(a, 8) fn mem_put_le64(a: u64, v: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        mem_st8(a, 8, i, (v >> (8 * i)) & 255);
        i = i + 1;
    }
    return 0;
}

@total @span(a, 8) fn mem_get_be64(a: u64) -> u64 {
    let v = 0;
    let i = 0;
    while i < 8 fuel 8 {
        v = (v << 8) | mem_ld8(a, 8, i);
        i = i + 1;
    }
    return v;
}

@total @span(a, 8) fn mem_put_be64(a: u64, v: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        mem_st8(a, 8, i, (v >> (56 - 8 * i)) & 255);
        i = i + 1;
    }
    return 8;
}

// Checked u64 arithmetic and a 32-byte compare, shared by net/ and
// consensus/ (one copy each, where every file had its own): each halts with
// rt_fatal(MEM_BAD) where the result would wrap, as the old overflow traps
// did.
fn mem_add(a: u64, b: u64) -> u64 {
    let s = wadd(a, b);
    if s >= a {
        return s;
    }
    rt_fatal(MEM_BAD);
    return a;
}

fn mem_inc(x: u64) -> u64 {
    if x < 18446744073709551615 {
        return x + 1;
    }
    rt_fatal(MEM_BAD);
    return x;
}

fn mem_sub(a: u64, b: u64) -> u64 {
    if b <= a {
        return a - b;
    }
    rt_fatal(MEM_BAD);
    return 0;
}

// 1 if the n bytes at a and b are equal, else 0: 8 bytes at a time, then
// the tail. The one byte compare of the tree (node, net, consensus).
@span(a, n, b, n) @pre(n <= 536870912) fn mem_eq(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 67108864 {
        if n - i < 8 {
            break;
        }
        if load64(a + i) != load64(b + i) {
            return 0;
        }
        i = i + 8;
    }
    while i < n fuel 536870912 {
        if load8(a + i) != load8(b + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// <0 / 0 / >0 as 0 / 1 / 2.
@total @span(a, n, b, n) @pre(n <= 64) fn mem_cmp(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        let x = load8(a + i);
        let y = load8(b + i);
        if x < y {
            return 0;
        }
        if x > y {
            return 2;
        }
        i = i + 1;
    }
    return 1;
}
