// Typed spans (tl0c/region.tl): @span(p, n) says p has n bytes mapped, a
// checker fact (its proven sums drop their jb). Callees prove raw accesses against
// the span: a loop index below n, a guarded constant offset, i + 8 <= n for
// a word; every caller proves the span from a global array, a narrowed
// span or its own span passed through. Runs: exit 42.
const SPAN_MAX = 140737488355328;
var buf: [u8; 64];

@total @span(p, n) fn sum8(p: u64, n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel SPAN_MAX {
        s = s ^ load8(p + i);
        i = i + 1;
    }
    return s;
}

@total @span(p, n) fn fill(p: u64, n: u64, v: u64) -> u64 {
    let i = 0;
    while i < n fuel SPAN_MAX {
        store8(p + i, v & 255);
        i = i + 1;
    }
    return 0;
}

@total @span(p, n) fn last_word(p: u64, n: u64) -> u64 {
    if n < 16 {
        return 0;
    }
    return load64(p + 8);
}

@total @span(p, n) fn words(p: u64, n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel SPAN_MAX {
        if n - i < 8 {
            break;
        }
        s = s ^ load64(p + i);
        i = i + 8;
    }
    return s;
}

@total @span(p, n) fn head(p: u64, n: u64) -> u64 {
    // pass-through, and a constant sub-length the guard proves
    if n < 4 {
        return sum8(p, n);
    }
    return sum8(p, 4) ^ words(p, n) ^ last_word(p, n);
}

@total @span(p, 32) fn tail32(p: u64) -> u64 {
    return load8(p + 31);
}

fn main() -> u64 {
    fill(buf, 64, 1);
    let a = head(buf, 64) ^ words(buf, 64) ^ last_word(buf, 64);
    return a ^ tail32(buf) ^ 43;
}
