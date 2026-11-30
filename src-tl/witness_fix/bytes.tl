// Bounded witness text kernels. All pointers describe actual caller-owned
// extents, not a fabricated WF_CAP span for a short argv/JSON string.
// The legacy mmap/argv/JSON adapters remain unproved; these contracts do not
// certify those boundaries or the complete witness algorithm.
const WFB_CAP = 8388608;

@span(a, n, b, n) @pre(n <= WFB_CAP)
fn wfb_equal(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel WFB_CAP {
        if load8(a + i) != load8(b + i) { return 0; }
        i = i + 1;
    }
    return 1;
}

// Compare inside the original owned span, not a guessed extent at p + off.
@span(p, n, q, qn) @pre(n <= WFB_CAP && qn <= WFB_CAP)
fn wfb_equal_at(p: u64, n: u64, off: u64, q: u64, qn: u64) -> u64 {
    if off > n || qn > n - off { return 0; }
    let i = 0;
    while i < qn fuel WFB_CAP {
        let index = off + i;
        if index >= n { return 0; }
        if load8(p + index) != load8(q + i) { return 0; }
        i = i + 1;
    }
    return 1;
}

// Parse [start,end) by offsets into p's actual n bytes. The output remains
// untouched on any shape/digit/overflow failure, as for wfb_decimal.
@span(p, n, out, 8) @pre(n <= WFB_CAP)
fn wfb_decimal_at(p: u64, n: u64, start: u64, end: u64, out: u64) -> u64 {
    if start > n || end > n || start > end { return 1; }
    let len = end - start;
    if len == 0 || len > 20 { return 1; }
    let i = 0;
    let v = 0;
    while i < len fuel 20 {
        let index = start + i;
        if index >= n || index >= end { return 1; }
        let c = load8(p + index);
        if c < '0' || c > '9' { return 1; }
        let d = c - '0';
        if v > 1844674407370955161 { return 1; }
        if v == 1844674407370955161 && d > 5 { return 1; }
        v = wadd(wmul(v, 10), d);
        i = i + 1;
    }
    store64(out, v);
    return 0;
}

// Return the new used length; invalid extents leave the output untouched.
@span(dst, cap, src, n) @pre(cap <= WFB_CAP && n <= WFB_CAP)
fn wfb_append(dst: u64, cap: u64, used: u64, src: u64, n: u64) -> u64 {
    if used > cap { return U64_ALL; }
    if n > cap - used { return U64_ALL; }
    let i = 0;
    while i < n fuel WFB_CAP {
        let k = used + i;
        if k >= cap { return U64_ALL; }
        store8(dst + k, load8(src + i));
        i = i + 1;
    }
    return used + n;
}

fn wfb_digit(c: u64) -> u64 {
    if c >= '0' && c <= '9' { return c - '0'; }
    if c >= 'a' && c <= 'f' { return c - 'a' + 10; }
    if c >= 'A' && c <= 'F' { return c - 'A' + 10; }
    return 16;
}

// Full u64, including U64_ALL: status and result must not share a sentinel.
// The fixed quotient/remainder guard avoids wrapping or imprecise division.
@span(p, n, out, 8) @pre(n <= WFB_CAP)
fn wfb_decimal(p: u64, n: u64, out: u64) -> u64 {
    if n == 0 || n > 20 { return 1; }
    let i = 0;
    let v = 0;
    while i < n fuel 20 {
        let c = load8(p + i);
        if c < '0' || c > '9' { return 1; }
        let d = c - '0';
        if v > 1844674407370955161 { return 1; }
        if v == 1844674407370955161 && d > 5 { return 1; }
        v = wadd(wmul(v, 10), d);
        i = i + 1;
    }
    store64(out, v);
    return 0;
}

// No recursion or reverse scratch: first find width, then fill backwards.
// The caller supplies the real scratch extent. Zero has width one.
@span(dst, cap)
fn wfb_format(dst: u64, cap: u64, v: u64, base: u64) -> u64 {
    if base < 2 || base > 16 || cap < 64 { return U64_ALL; }
    let n = 1;
    let x = v / base;
    while x > 0 && n < 64 fuel 64 {
        n = n + 1;
        x = x / base;
    }
    if x != 0 { return U64_ALL; }
    let i = n;
    x = v;
    while i > 0 && i <= 64 && i <= cap fuel 64 {
        i = i - 1;
        let d = x % base;
        let c = '0' + d;
        if d >= 10 { c = 'a' + d - 10; }
        store8(dst + i, c);
        x = x / base;
    }
    return n;
}

// Validate the entire span before normalizing it; malformed input is not
// partially rewritten. The explicit length excludes a string terminator.
@span(p, n) @pre(n <= WFB_CAP)
fn wfb_hex(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel WFB_CAP {
        if wfb_digit(load8(p + i)) == 16 { return 1; }
        i = i + 1;
    }
    i = 0;
    while i < n fuel WFB_CAP {
        let c = load8(p + i);
        if c >= 'A' && c <= 'F' { store8(p + i, c + 32); }
        i = i + 1;
    }
    return 0;
}

@span(p, n) @pre(n <= WFB_CAP)
fn wfb_address(p: u64, n: u64) -> u64 {
    if n != 42 { return 1; }
    if load8(p) != '0' || load8(p + 1) != 'x' { return 1; }
    let i = 2;
    while i < 42 fuel 40 {
        if wfb_digit(load8(p + i)) == 16 { return 1; }
        i = i + 1;
    }
    i = 2;
    while i < 42 fuel 40 {
        let c = load8(p + i);
        if c >= 'A' && c <= 'F' { store8(p + i, c + 32); }
        i = i + 1;
    }
    return 0;
}

// Committee size remains hex until this explicitly bounded conversion.
@span(p, 64)
fn wfb_count(p: u64) -> u64 {
    let i = 0;
    let n = 0;
    while i < 64 fuel 64 {
        let d = wfb_digit(load8(p + i));
        if d >= 16 { return U64_ALL; }
        if n > 1024 { return U64_ALL; }
        if n == 1024 && d != 0 { return U64_ALL; }
        n = n * 16 + d;
        i = i + 1;
    }
    return n;
}

// Full 256-bit hex carry, without narrowing the key to u64. Reject invalid
// digits and all-ones overflow before making any mutation.
@span(p, 64)
fn wfb_increment(p: u64) -> u64 {
    let i = 0;
    let room = 0;
    while i < 64 fuel 64 {
        let d = wfb_digit(load8(p + i));
        if d == 16 { return 1; }
        if d != 15 { room = 1; }
        i = i + 1;
    }
    if room == 0 { return 1; }
    i = 64;
    while i > 0 && i <= 64 fuel 64 {
        i = i - 1;
        let d = wfb_digit(load8(p + i));
        if d > 15 { return 1; }
        d = d + 1;
        if d == 16 { store8(p + i, '0'); }
        else {
            let c = '0' + d;
            if d >= 10 { c = 'a' + d - 10; }
            store8(p + i, c);
            return 0;
        }
    }
    return 1;
}

fn wfb_space(c: u64) -> u64 {
    return c == 32 || c == 9 || c == 13;
}

// One LF record -> [start,end,field count,(offset,length)*8]. Offsets, never
// manufactured pointers, cross this boundary. Extra fields are counted but
// not stored, matching the existing strict callers' NF checks. A final
// unterminated record is accepted. NUL within a token is rejected.
@span(p, n, out, 152) @pre(n <= WFB_CAP)
fn wfb_line(p: u64, n: u64, pos: u64, out: u64) -> u64 {
    if pos >= n { return U64_ALL; }
    let start = pos;
    let nf = 0;
    let steps = 0;
    // pos also changes in the inner scan; a separate monotone counter makes
    // the outer fuel bound explicit. Each non-breaking step consumes a byte.
    while steps < n && steps < WFB_CAP fuel WFB_CAP {
        steps = steps + 1;
        if pos >= n { break; }
        let c = load8(p + pos);
        if c == 10 { break; }
        if wfb_space(c) { pos = pos + 1; }
        else {
            let s = pos;
            while pos < n fuel WFB_CAP {
                c = load8(p + pos);
                if wfb_space(c) || c == 10 { break; }
                if c == 0 { return U64_ALL; }
                pos = pos + 1;
            }
            if pos < s { return U64_ALL; }
            if nf < 8 {
                store64(out + 24 + nf * 16, s);
                store64(out + 32 + nf * 16, pos - s);
            }
            if nf >= WFB_CAP { return U64_ALL; }
            nf = nf + 1;
        }
    }
    if pos < n { pos = pos + 1; }
    store64(out, start);
    store64(out + 8, pos);
    store64(out + 16, nf);
    return pos;
}
