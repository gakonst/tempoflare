// Checked fetch-witness policy kernels. No OS, JSON table, argv or allocation
// provenance is assumed here: the adapter passes actual byte extents.
// Status is separate from output; every rejection leaves out unchanged.
@total @span(p, n)
fn fwp_slot_is_word(p: u64, n: u64) -> u64 {
    if n != 64 { return 1; }
    let i = 0;
    while i < n && i < 64 fuel 64 {
        if wfb_digit(load8(p + i)) >= 16 { return 1; }
        i = i + 1;
    }
    return 0;
}

// Chunk-relative index, not block-relative. Keep IDs exact in both jq's
// binary64 domain and our u64 domain; larger blocks/batches are explicit
// unsupported inputs, not a claim of arbitrary-integer reference parity.
@total @span(out, 8)
fn fwp_request_id(block: u64, local: u64, out: u64) -> u64 {
    if block == 0 || block > 9007199254739 || local >= 1000 { return 1; }
    let id = block * 1000 + local;
    store64(out, id);
    return 0;
}

// Parse a nonnegative JSON number whose EXACT mathematical value is an
// integer <= 9007199254740991. Decimal fractions and signed exponents are
// accepted, including arbitrarily many leading exponent/trailing mantissa
// zeroes within the byte cap. No floating-point rounding or locale parsing.
// In particular, a fractional value that jq rounds to an integer is NOT
// certified equivalent: reject it, rather than associate an ambiguous proof.
@span(p, n, out, 8) @pre(n <= WFB_CAP)
fn fwp_numeric_id(p: u64, n: u64, out: u64) -> u64 {
    if n == 0 || n > WFB_CAP { return 1; }
    let i = 0;
    let first = n;
    let last = 0;
    let digits = 0;
    let whole = 0;
    let c = load8(p);
    if c < '0' || c > '9' { return 1; }
    // JSON integer grammar disallows leading zeroes.
    if c == '0' {
        i = 1;
        digits = 1;
        whole = 1;
    } else {
        while i < n && i < WFB_CAP fuel WFB_CAP {
            c = load8(p + i);
            if c < '0' || c > '9' { break; }
            if c != '0' {
                if first == n { first = digits; }
                last = digits + 1;
            }
            digits = digits + 1;
            i = i + 1;
        }
        whole = digits;
    }
    if i < n && load8(p + i) == '.' {
        i = i + 1;
        let begin = i;
        while i < n && i < WFB_CAP fuel WFB_CAP {
            c = load8(p + i);
            if c < '0' || c > '9' { break; }
            if c != '0' {
                if first == n { first = digits; }
                last = digits + 1;
            }
            digits = digits + 1;
            i = i + 1;
        }
        if i == begin { return 1; }
    }
    let mantissa_end = i;
    let negative = 0;
    let exponent = 0;
    if i < n && (load8(p + i) == 'e' || load8(p + i) == 'E') {
        i = i + 1;
        if i < n {
            c = load8(p + i);
            if c == '-' || c == '+' {
                if c == '-' { negative = 1; }
                i = i + 1;
            }
        }
        let begin = i;
        while i < n && i < WFB_CAP fuel WFB_CAP {
            c = load8(p + i);
            if c < '0' || c > '9' { return 1; }
            // Saturation exceeds every possible mantissa position plus the
            // largest supported output width. Still validate every byte.
            if exponent <= WFB_CAP + 16 {
                exponent = exponent * 10 + c - '0';
                if exponent > WFB_CAP + 16 { exponent = WFB_CAP + 17; }
            }
            i = i + 1;
        }
        if i == begin { return 1; }
    }
    if i != n { return 1; }
    if last == 0 { store64(out, 0); return 0; }
    // These bounds follow from the byte extent and exponent saturation.
    if whole > WFB_CAP || exponent > WFB_CAP + 17 { return 1; }
    let cut = 0;
    if negative {
        if exponent > whole { return 1; }
        cut = whole - exponent;
    } else {
        cut = whole + exponent;
    }
    // cut is the digit position immediately after the decimal integer.
    // Any nonzero digit past it is fractional. More than 16 significant
    // integer digits cannot fit the safe-ID range, even with trailing zeroes.
    if cut < last || cut < first { return 1; }
    if cut - first > 16 { return 1; }
    let value = 0;
    let ordinal = 0;
    i = 0;
    while i < mantissa_end && i < n && i < WFB_CAP fuel WFB_CAP {
        c = load8(p + i);
        if c != '.' {
            // Re-establish the digit fact for this fresh second-pass load.
            if c < '0' || c > '9' { return 1; }
            if ordinal >= WFB_CAP { return 1; }
            if ordinal >= first && ordinal < cut {
                // Also bounds multiplication independently of loop analysis.
                if value > 900719925474099 { return 1; }
                value = value * 10 + c - '0';
                if value > 9007199254740991 { return 1; }
            }
            ordinal = ordinal + 1;
        }
        i = i + 1;
    }
    let pad = 0;
    while ordinal < cut && pad < 16 fuel 16 {
        if value > 900719925474099 { return 1; }
        value = value * 10;
        if value > 9007199254740991 { return 1; }
        ordinal = ordinal + 1;
        pad = pad + 1;
    }
    if ordinal < cut { return 1; }
    store64(out, value);
    return 0;
}

// Stable insertion into a response-ID table. refs are opaque JSON node
// handles; no JSON-table provenance crosses into this checked sort kernel.
// Equal keys stay in arrival order, exactly as per-chunk sort_by(.id).
@span(ids, cap * 8, refs, cap * 8) @pre(cap <= 4096)
fn fwp_insert_response(ids: u64, refs: u64, cap: u64, count: u64, key: u64, node: u64) -> u64 {
    if count >= cap { return 1; }
    let k = count;
    while k > 0 && k < cap fuel 4096 {
        let previous = k - 1;
        if previous >= cap { return 1; }
        let prior = span_ld64(ids, cap, previous);
        if prior <= key { break; }
        span_st64(ids, cap, k, prior);
        span_st64(refs, cap, k, span_ld64(refs, cap, previous));
        k = k - 1;
    }
    if k >= cap { return 1; }
    span_st64(ids, cap, k, key);
    span_st64(refs, cap, k, node);
    return 0;
}
