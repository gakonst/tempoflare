// Checked byte/number kernels. Spans describe the bytes actually owned by
// each caller, never a FL_STR-sized promise about a short C string.
const FL_STR = 1048576;
const FL_MEM = 16777216;
const FL_FILE = 67108864;

// A checked prefix of an already-owned span. A span-returning function
// cannot truthfully return an invalid-pointer sentinel. Existing fl_alloc
// validates before calling, so these fail-stops are unreachable in the port.
@span(p, cap, return, n)
fn flb_prefix(p: u64, cap: u64, n: u64) -> u64 {
    if n > cap { exit(70); }
    return p;
}

@span(pool, cap, return, n)
fn flb_alloc_at(pool: u64, cap: u64, used: u64, n: u64) -> u64 {
    if cap > FL_MEM || used > cap { exit(70); }
    if n > cap - used { exit(70); }
    return flb_prefix(pool + used, cap - used, n);
}

@span(dst, cap, src, n) @pre(n < cap && n < FL_STR)
fn flb_copy(dst: u64, cap: u64, src: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < cap fuel FL_STR {
        store8(dst + i, load8(src + i));
        i = i + 1;
    }
    store8(dst + n, 0);
    return 0;
}

@span(dst, cap, a, n, b, m) @pre(n < FL_STR && m < FL_STR)
fn flb_cat(dst: u64, cap: u64, a: u64, n: u64, b: u64, m: u64) -> u64 {
    if n >= cap { return U64_ALL; }
    if m >= cap - n { return U64_ALL; }
    let i = 0;
    while i < n && i < cap fuel FL_STR {
        store8(dst + i, load8(a + i));
        i = i + 1;
    }
    let j = 0;
    while j < m fuel FL_STR {
        let k = n + j;
        if k >= cap { return U64_ALL; }
        store8(dst + k, load8(b + j));
        j = j + 1;
    }
    let end = n + m;
    if end >= cap { return U64_ALL; }
    store8(dst + end, 0);
    return 0;
}

@span(a, n, b, n) @pre(n < FL_STR)
fn flb_eq(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel FL_STR {
        if load8(a + i) != load8(b + i) { return 0; }
        i = i + 1;
    }
    return 1;
}

fn flb_digit(c: u64) -> u64 {
    if c >= '0' && c <= '9' { return c - '0'; }
    if c >= 'a' && c <= 'f' { return c - 'a' + 10; }
    if c >= 'A' && c <= 'F' { return c - 'A' + 10; }
    return 255;
}

// U64_ALL is disjoint from valid signed-63-bit shell arithmetic.
@span(p, n) @pre(n < FL_STR)
fn flb_num(p: u64, n: u64) -> u64 {
    let base = 10;
    let i = 0;
    let v = 0;
    if n > 2 && load8(p) == '0' && load8(p + 1) == 'x' { base = 16; i = 2; }
    if n == i { return U64_ALL; }
    while i < n fuel FL_STR {
        let d = flb_digit(load8(p + i));
        if d >= base { return U64_ALL; }
        if v > (U64_ALL - d) / base { return U64_ALL; }
        // The preceding exact overflow guard makes these equal to the
        // old checked operators; no wrap is accepted as a valid number.
        v = wadd(wmul(v, base), d);
        i = i + 1;
    }
    if v > 9223372036854775807 { return U64_ALL; }
    return v;
}

// Only decimal and hexadecimal are used; both fit the owned 32 bytes.
@span(dst, cap)
fn flb_fmt(dst: u64, cap: u64, v: u64, base: u64) -> u64 {
    if cap < 32 { return U64_ALL; }
    if base < 10 || base > 16 { return U64_ALL; }
    if base != 10 && base != 16 { return U64_ALL; }
    let n = 1;
    let t = v / base;
    while t > 0 && n < 31 fuel 64 { n = n + 1; t = t / base; }
    if t != 0 { return U64_ALL; }
    let i = n;
    t = v;
    while i > 0 fuel 64 {
        i = i - 1;
        let d = t % base;
        let c = '0' + d;
        if d >= 10 { c = 'a' + d - 10; }
        store8(dst + i, c);
        t = t / base;
    }
    store8(dst + n, 0);
    return 0;
}

@span(p, pn, key, n) @pre(pn < FL_STR && n < FL_STR)
fn flb_env_match(p: u64, pn: u64, key: u64, n: u64) -> u64 {
    if n >= pn { return 0; }
    let j = 0;
    while j < n && j < pn fuel FL_STR {
        if load8(p + j) != load8(key + j) { return 0; }
        j = j + 1;
    }
    return load8(p + n) == '=';
}

@span(p, n) @pre(n <= FL_FILE)
fn flb_token_end(p: u64, n: u64, i: u64) -> u64 {
    while i < n fuel FL_FILE {
        let c = load8(p + i);
        if c == 32 || c == 9 || c == 10 || c == 13 { break; }
        i = i + 1;
    }
    return i;
}

@span(p, n) @pre(n <= FL_FILE)
fn flb_trim_end(p: u64, n: u64) -> u64 {
    let end = n;
    while end > 0 && end <= n && end <= FL_FILE fuel FL_FILE {
        let i = end - 1;
        if i >= n { return end; }
        if load8(p + i) != 10 { break; }
        end = end - 1;
    }
    return end;
}

@span(p, n, needle, m) @pre(n <= FL_FILE && m < FL_STR)
fn flb_match_at(p: u64, n: u64, i: u64, needle: u64, m: u64) -> u64 {
    if i > n { return 0; }
    if m > n - i { return 0; }
    let j = 0;
    while j < m fuel FL_STR {
        let k = i + j;
        if k >= n { return 0; }
        if load8(p + k) != load8(needle + j) { return 0; }
        j = j + 1;
    }
    return 1;
}

@span(p, n, needle, m) @pre(n <= FL_FILE && m < FL_STR)
fn flb_has(p: u64, n: u64, needle: u64, m: u64) -> u64 {
    if m == 0 { return 1; }
    if m > n { return 0; }
    let i = 0;
    while i <= n - m && i < FL_FILE fuel FL_FILE {
        if flb_match_at(p, n, i, needle, m) != 0 { return 1; }
        i = i + 1;
    }
    return 0;
}

// Copy exactly n bytes, without string termination or the string-size cap.
@span(dst, n, src, n) fn flb_copy_bytes(dst: u64, src: u64, n: u64) -> u64 {
    if n > FL_FILE { return 1; }
    let i = 0;
    while i < n fuel FL_FILE {
        store8(dst + i, load8(src + i)); i = i + 1;
    }
    return 0;
}

// Complete LF records only: [line count, byte after seen, last LF+1].
// A trailing partial record never enters the normalization/filter stages.
@span(p, n, out, 24) fn flb_proof_tail(p: u64, n: u64, seen: u64, out: u64) -> u64 {
    if n > FL_FILE { return 1; }
    let lines = 0; let begin = 0; let end = 0; let i = 0;
    while i < n fuel FL_FILE {
        if load8(p + i) == 10 {
            if lines >= FL_FILE { return 1; }
            lines = lines + 1; end = i + 1;
            if lines == seen { begin = end; }
        }
        i = i + 1;
    }
    store64(out, lines); store64(out + 8, begin); store64(out + 16, end);
    return 0;
}
