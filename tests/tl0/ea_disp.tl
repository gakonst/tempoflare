// expect: exit 0
// Loads and stores at a base plus a constant the checks proved (gen.tl
// t0_ad_take): the displacement goes into the instruction, from rax or
// from the register a local lives in (rbx, r12 with its SIB byte, r13,
// r8 ...): eight bases live at once so the hottest take registers.
@span(p, 64) fn mix(p: u64) -> u64 {
    store64(p + 8, 0x1122334455667788);
    store8(p + 17, 0x99);
    return load64(p + 8) ^ load8(p + 17) ^ load8(p + 9);
}

@trusted("test: eight 64-byte buffers from the arena") fn main() -> u64 {
    let a = arena_alloc(64);
    let b = arena_alloc(64);
    let c = arena_alloc(64);
    let d = arena_alloc(64);
    let e = arena_alloc(64);
    let f = arena_alloc(64);
    let g = arena_alloc(64);
    let h = arena_alloc(64);
    let i = 0;
    while i < 3 fuel 3 {
        store64(a + 8, i + 1);
        store64(b + 16, i + 2);
        store64(c + 24, i + 3);
        store64(d + 32, i + 4);
        store64(e + 40, i + 5);
        store64(f + 48, i + 6);
        store8(g + 7, i + 7);
        store8(h + 63, i + 8);
        i = i + 1;
    }
    let s = load64(a + 8) + load64(b + 16) + load64(c + 24) + load64(d + 32) + load64(e + 40) + load64(f + 48) + load8(g + 7) + load8(h + 63);
    if s != 3 + 4 + 5 + 6 + 7 + 8 + 9 + 10 {
        return 1;
    }
    if load64(a + 16) != 0 || load8(g + 6) != 0 || load8(g + 8) != 0 {
        return 2;
    }
    if mix(c) != (0x1122334455667788 ^ 0x99 ^ 0x77) {
        return 3;
    }
    return 0;
}
