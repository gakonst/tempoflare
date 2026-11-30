// C-string parameters (tl0c/region.tl, @cstr): a global [u8; S] whose
// string leaves a 0 inside it and that the program names only as a
// @cstr argument (or as mem_copy's source) is a string whose bytes up to
// its 0 can be read; "while load8(s + i) != 0 fuel K" stepping i by one
// keeps i at most the 0's index, so every load8(s + i) in the guard and
// the body is proven, and the loop runs fewer than K times.
// Runs: exit 42
var key: [u8; 8] = "abc";
var two: [u8; 16] = "xy\0zzzz";
var out: [u8; 8];

@trusted("raw memmove of n bytes") fn mem_copy(dst: u64, src: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4096 {
        store8(dst + i, load8(src + i));
        i = i + 1;
    }
    return 0;
}

@total @cstr(s, 64) fn len(s: u64) -> u64 {
    let i = 0;
    while load8(s + i) != 0 fuel 64 {
        if load8(s + i) == 'q' {
            return 0;
        }
        i = i + 1;
    }
    return i;
}

@total @cstr(s, 64) fn first(s: u64) -> u64 {
    return load8(s);
}

@total @cstr(k, 32) fn fwd(k: u64) -> u64 {
    return len(k) + first(k);
}

fn main() -> u64 {
    mem_copy(bufaddr(out), bufaddr(key), 4);
    let a = len(key);
    let b = fwd(key);
    let c = len(two);
    if a == 3 && b == 100 && c == 2 {
        return 42;
    }
    return 1;
}
