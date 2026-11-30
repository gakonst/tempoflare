// Checked, bounded byte kernels; actual readable extents, no guessed spans.
// JSON, OS and argv provenance remain the existing unproved adapters.
const FBB_CAP = 8388608;

@span(a, an, b, bn) @pre(an <= FBB_CAP && bn <= FBB_CAP)
fn fbb_compare(a: u64, an: u64, b: u64, bn: u64, fold: u64) -> u64 {
    let i = 0;
    while i < an && i < bn fuel FBB_CAP {
        let x = load8(a + i); let y = load8(b + i);
        if fold != 0 {
            if x >= 'A' && x <= 'Z' { x = x + 32; }
            if y >= 'A' && y <= 'Z' { y = y + 32; }
        }
        if x < y { return 1; } if x > y { return 2; }
        i = i + 1;
    }
    if an < bn { return 1; } if an > bn { return 2; } return 0;
}

// jq's ltrimstr("0x") | left-pad-to-64: do not lowercase, truncate,
// validate hex, or coalesce distinct textual storage keys.
@span(p, n, dst, cap) @pre(n <= FBB_CAP && cap <= FBB_CAP)
fn fbb_pad64(p: u64, n: u64, dst: u64, cap: u64) -> u64 {
    let start = 0;
    if n >= 2 && load8(p) == '0' && load8(p + 1) == 'x' { start = 2; }
    if start > n { return U64_ALL; }
    let digits = n - start; let pad = 0;
    if digits < 64 { pad = 64 - digits; }
    if pad > cap || digits > cap - pad { return U64_ALL; }
    let i = 0;
    while i < pad && i < cap fuel 64 { store8(dst + i, '0'); i = i + 1; }
    let k = 0;
    while k < digits fuel FBB_CAP {
        let src = start + k; let out = pad + k;
        if src >= n || out >= cap { return U64_ALL; }
        store8(dst + out, load8(p + src)); k = k + 1;
    }
    return pad + digits;
}

// FIRST/stride shell arithmetic: nonnegative decimal, 0x/0X hex and octal.
// COUNT/REQ use test(1)'s decimal conversion separately in the adapter.
@span(p, n, out, 8) @pre(n <= FBB_CAP)
fn fbb_shellnum(p: u64, n: u64, out: u64) -> u64 {
    if n == 0 { return 1; }
    let base = 10; let i = 0; let v = 0;
    if n > 1 && load8(p) == '0' { base = 8; }
    if n > 2 && load8(p) == '0' && (load8(p + 1) == 'x' || load8(p + 1) == 'X') { base = 16; i = 2; }
    while i < n fuel FBB_CAP {
        let d = wfb_digit(load8(p + i));
        if d >= base || v > (9223372036854775807 - d) / base { return 1; }
        v = wadd(wmul(v, base), d); i = i + 1;
    }
    store64(out, v); return 0;
}

// Request block-number overflow is checked before construction, not wrapped.
fn fbb_height(first: u64, index: u64, stride: u64) -> u64 {
    if first > 9223372036854775807 { return U64_ALL; }
    if index != 0 && stride > (9223372036854775807 - first) / index { return U64_ALL; }
    return wadd(first, wmul(index, stride));
}

// Decoded JSON quantity, not raw node spelling. Status is separate from value
// so all u64 quantities, including U64_ALL, remain representable.
@span(p, n, out, 8) @pre(n <= FBB_CAP)
fn fbb_hexnum(p: u64, n: u64, out: u64) -> u64 {
    if n < 2 { return 1; }
    if load8(p) != '0' || (load8(p + 1) != 'x' && load8(p + 1) != 'X') { return 1; }
    let i = 2; let v = 0;
    while i < n fuel FBB_CAP {
        let d = wfb_digit(load8(p + i));
        if d >= 16 || v > 1152921504606846975 { return 1; }
        v = wadd(wmul(v, 16), d); i = i + 1;
    }
    store64(out, v); return 0;
}
