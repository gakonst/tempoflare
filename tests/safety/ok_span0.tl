// Optional buffers (tl0c/region.tl rg_spans0): @span0(p, K) says p is 0
// or the base of K mapped bytes. The body reads p's bytes only where a
// guard proves p nonzero (p == 0 returned, p != 0 held, the else of p ==
// 0, a local copied after the guard); every caller proves 0 (a literal),
// K bytes (a global array, a guarded @span0 of its own, a @span) or passes
// its own @span0 of at least K bytes on whole. Runs: exit 0.
var iv: [u8; 16];
var pt: [u8; 64];

@total @span0(p, 16) @pre(i < 16) fn byte_or0(p: u64, i: u64) -> u64 {
    if p == 0 {
        return 0;
    }
    return load8(p + i);
}

@total @span(p, 64) fn pt_word(p: u64) -> u64 {
    return load64(p + 56);
}

@total @span0(p, 64) fn pt_or_g(p: u64) -> u64 {
    if p == 0 {
        return 7;
    } else {
        return pt_word(p) ^ load8(p + 63);
    }
}

@total @span0(p, 64) fn ends(p: u64) -> u64 {
    if p != 0 {
        let q = p + 32;
        return load8(p) ^ load8(q + 31);
    }
    return 0;
}

// A pass-through of the whole @span0, of its own K or a larger one.
@total @span0(p, 16) fn iv_xor(p: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < 16 fuel 16 {
        s = s ^ byte_or0(p, i);
        i = i + 1;
    }
    return s;
}

@total @span0(p, 64) fn wide(p: u64) -> u64 {
    return iv_xor(p) ^ ends(p) ^ pt_or_g(p);
}

// A @span of K bytes proves a @span0 of K.
@total @span(p, 64) fn from_span(p: u64) -> u64 {
    return wide(p);
}

fn main() -> u64 {
    iv[3] = 5;
    pt[0] = 1;
    let a = iv_xor(0) ^ iv_xor(iv) ^ wide(0) ^ wide(pt) ^ from_span(pt);
    let b = pt_or_g(0) ^ pt_or_g(pt) ^ ends(0);
    if a == 2 && b == 7 {
        return 0;
    }
    return 1;
}
