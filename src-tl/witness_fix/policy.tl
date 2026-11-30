// Pure bounded witness policies. All spans name actual owned extents supplied
// by legacy adapters, not a universal allocation size for arbitrary pointers.
// These contracts do not prove the adapters' mmap/argv/JSON provenance.
var wfp_epoch_name: [u8; 7] = "EPOCH=";
var wfp_batch_name: [u8; 13] = "PROOF_BATCH=";
const WFP_ENV_CAP = 67108872; // (WFB_CAP + 1) * 8

// Preserve every raw environment entry, including duplicates and empty ones.
// defaults[0:8] and [8:16] are caller-initialized EPOCH/PROOF_BATCH values.
// A malformed nonempty default rejects the whole invocation, as before.
@span(p, n, env, cap, defaults, 16) @pre(n <= WFB_CAP && cap <= WFP_ENV_CAP)
fn wfp_environment(p: u64, n: u64, env: u64, cap: u64, defaults: u64) -> u64 {
    if cap < 8 || n > (cap - 8) / 8 { return 1; }
    let i = 0;
    let entries = 0;
    // entries advances exactly once per outer iteration; i also advances
    // in the inner byte scan and is not a simple outer-loop fuel witness.
    while entries < n && entries < WFB_CAP fuel WFB_CAP {
        if i >= n { break; }
        let s = i;
        if entries >= n || entries >= (cap - 8) / 8 { return 1; }
        let off = entries * 8;
        if off + 8 > cap { return 1; }
        store64(env + off, p + s);
        entries = entries + 1;
        while i < n fuel WFB_CAP {
            if load8(p + i) == 0 { break; }
            i = i + 1;
        }
        if i == n { return 1; }
        if i < s { return 1; }
        let size = i - s;
        if size > 6 {
            if wfb_equal_at(p, n, s, bufaddr(wfp_epoch_name), 6) {
                if wfb_decimal_at(p, n, s + 6, i, defaults) != 0 { return 1; }
            }
        }
        if size > 12 {
            if wfb_equal_at(p, n, s, bufaddr(wfp_batch_name), 12) {
                if wfb_decimal_at(p, n, s + 12, i, defaults + 8) != 0 { return 1; }
            }
        }
        i = i + 1;
    }
    if entries > n || entries > (cap - 8) / 8 { return 1; }
    let off = entries * 8;
    if off + 8 > cap { return 1; }
    store64(env + off, 0);
    return 0;
}

// Lexicographic order after prefix width and block-height comparisons.
// 0 equal, 1 less, 2 greater. Both lengths are actual readable extents.
@span(a, an, b, bn) @pre(an <= WFB_CAP && bn <= WFB_CAP)
fn wfp_compare(a: u64, an: u64, b: u64, bn: u64) -> u64 {
    let i = 0;
    while i < an && i < bn fuel WFB_CAP {
        let x = load8(a + i);
        let y = load8(b + i);
        if x < y { return 1; }
        if x > y { return 2; }
        i = i + 1;
    }
    if an < bn { return 1; }
    if an > bn { return 2; }
    return 0;
}

// JSON storage keys accept 1..64 nibbles and are left-zero-padded. Values
// remain full-width hex; never roundtrip a 256-bit key through u64.
@span(p, n, out, 64) @pre(n <= WFB_CAP)
fn wfp_word(p: u64, n: u64, out: u64) -> u64 {
    if n < 3 || n > 66 { return 1; }
    if load8(p) != '0' || load8(p + 1) != 'x' { return 1; }
    if wfb_hex(p + 2, n - 2) != 0 { return 2; }
    let digits = n - 2;
    let pad = 64 - digits;
    let i = 0;
    while i < pad && i < 64 fuel 64 {
        store8(out + i, '0');
        i = i + 1;
    }
    let k = 0;
    while k < digits && k < 64 fuel 64 {
        if pad + k >= 64 { return 1; }
        let dst = pad + k;
        let src = 2 + k;
        if dst >= 64 || src >= n { return 1; }
        store8(out + dst, load8(p + src));
        k = k + 1;
    }
    return 0;
}

// Decode a validated 64-nibble grind result into the actual 32-byte key.
@span(slot, n, key, 32) @pre(n <= WFB_CAP)
fn wfp_key(slot: u64, n: u64, key: u64) -> u64 {
    if n != 64 { return 1; }
    let k = 0;
    while k < 32 fuel 32 {
        let hi = wfb_digit(load8(slot + k * 2));
        let lo = wfb_digit(load8(slot + k * 2 + 1));
        if hi >= 16 || lo >= 16 { return 1; }
        store8(key + k, hi * 16 + lo);
        k = k + 1;
    }
    return 0;
}

// Check both even and odd nibble prefixes without touching hash[n / 2]
// when n == 64. The caller hashes the key once with existing keccak256.
@span(hash, 32, prefix, n) @pre(n <= WFB_CAP)
fn wfp_prefix(hash: u64, prefix: u64, n: u64) -> u64 {
    if n > 64 { return 1; }
    let k = 0;
    while k < n && k < 64 fuel 64 {
        let v = load8(hash + k / 2);
        if k % 2 == 0 { v = v >> 4; }
        else { v = v & 15; }
        if v != wfb_digit(load8(prefix + k)) { return 1; }
        k = k + 1;
    }
    return 0;
}

var wfp_state: [u8; 6] = "state";
var wfp_blocks: [u8; 8] = "blocks=";
var wfp_matched: [u8; 9] = "matched=";
var wfp_bad: [u8; 5] = "bad=";
var wfp_unavailable: [u8; 13] = "unavailable=";
var wfp_noheader: [u8; 11] = "no_header=";

// Record offsets are rechecked before any pointer is formed. In particular,
// a forged offset/length cannot manufacture a readable suffix for decimal.
@span(p, n, record, 152, out, 8) @pre(n <= WFB_CAP)
fn wfp_summary_number(p: u64, n: u64, record: u64, field: u64, out: u64) -> u64 {
    if field < 1 || field > 5 { return 1; }
    let s = load64(record + 24 + field * 16);
    let len = load64(record + 32 + field * 16);
    if s > n || len > n - s { return 1; }
    let width = 7;
    if field == 2 { width = 8; }
    if field == 3 { width = 4; }
    if field == 4 { width = 12; }
    if field == 5 { width = 10; }
    if len <= width { return 1; }
    if field == 1 && !wfb_equal_at(p, n, s, bufaddr(wfp_blocks), 7) { return 1; }
    if field == 2 && !wfb_equal_at(p, n, s, bufaddr(wfp_matched), 8) { return 1; }
    if field == 3 && !wfb_equal_at(p, n, s, bufaddr(wfp_bad), 4) { return 1; }
    if field == 4 && !wfb_equal_at(p, n, s, bufaddr(wfp_unavailable), 12) { return 1; }
    if field == 5 && !wfb_equal_at(p, n, s, bufaddr(wfp_noheader), 10) { return 1; }
    if wfb_decimal_at(p, n, s + width, s + len, out) != 0 { return 2; }
    return 0;
}

// Exactly one six-field state summary. The arithmetic order deliberately
// checks matched <= blocks before subtracting, preserving u64 semantics.
// values is five actual u64 outputs; record is the caller's 152-byte scratch.
@span(p, n, record, 152, values, 40) @pre(n <= WFB_CAP)
fn wfp_summary(p: u64, n: u64, record: u64, values: u64) -> u64 {
    if wfb_line(p, n, 0, record) != n { return 1; }
    if load64(record + 16) != 6 { return 1; }
    let s = load64(record + 24);
    let len = load64(record + 32);
    if s > n || len > n - s || len != 5 { return 1; }
    if !wfb_equal_at(p, n, s, bufaddr(wfp_state), 5) { return 1; }
    let i = 0;
    while i < 5 fuel 5 {
        let status = wfp_summary_number(p, n, record, i + 1, values + i * 8);
        if status != 0 { return status; }
        i = i + 1;
    }
    let blocks = load64(values);
    let matched = load64(values + 8);
    let bad = load64(values + 16);
    let unavailable = load64(values + 24);
    let noheader = load64(values + 32);
    if blocks == 0 || bad != 0 || noheader != 0 || matched > blocks { return 1; }
    if unavailable != blocks - matched { return 1; }
    return 0;
}

// Owned need records replace pointer-bearing parallel arrays. Layout (136
// bytes): block[0:8], prefix width[8:16], NUL-terminated address[16:59],
// NUL-terminated prefix[64:129]. Bytes 59:64 and 129:136 are zero padding.
// The complete table is an actual fixed byte array, never a span fabricated
// around a collection of individually allocated string pointers.
const WFP_NEED_STRIDE = 136;
const WFP_NEEDS = 4096;
const WFP_NEED_BYTES = 557056;

@span(out, 136, addr, an, prefix, pn) @pre(an <= WFB_CAP && pn <= WFB_CAP)
fn wfp_need_record(out: u64, block: u64, addr: u64, an: u64, prefix: u64, pn: u64) -> u64 {
    if an != 42 || pn == 0 || pn > 64 { return 1; }
    let i = 0;
    while i < 136 fuel 136 {
        store8(out + i, 0);
        i = i + 1;
    }
    store64(out, block);
    store64(out + 8, pn);
    i = 0;
    while i < 42 fuel 42 {
        store8(out + 16 + i, load8(addr + i));
        i = i + 1;
    }
    i = 0;
    while i < pn && i < 64 fuel 64 {
        store8(out + 64 + i, load8(prefix + i));
        i = i + 1;
    }
    return 0;
}

// Preserve the original short-prefix-first, then block/address/prefix order.
// Status 3 rejects a corrupted record; 0/1/2 retain compare's equal/less/more.
@span(a, 136, b, 136)
fn wfp_need_compare(a: u64, b: u64) -> u64 {
    let an = load64(a + 8);
    let bn = load64(b + 8);
    if an == 0 || an > 64 || bn == 0 || bn > 64 { return 3; }
    if an < bn { return 1; }
    if an > bn { return 2; }
    let ab = load64(a);
    let bb = load64(b);
    if ab < bb { return 1; }
    if ab > bb { return 2; }
    let order = wfp_compare(a + 16, 42, b + 16, 42);
    if order != 0 { return order; }
    return wfp_compare(a + 64, an, b + 64, bn);
}

// Return existing/new index, or U64_ALL for malformed state/full capacity.
// Duplicates must still succeed at the full count: search before append guard.
@span(table, cap, item, 136) @pre(cap <= WFP_NEED_BYTES && n <= WFP_NEEDS)
fn wfp_need_add(table: u64, cap: u64, n: u64, item: u64) -> u64 {
    if n > cap / 136 { return U64_ALL; }
    let width = load64(item + 8);
    if width == 0 || width > 64 { return U64_ALL; }
    let i = 0;
    while i < n && i < WFP_NEEDS fuel WFP_NEEDS {
        let off = i * 136;
        if cap < 136 || off > cap - 136 { return U64_ALL; }
        // The checker tracks off + K <= cap, not off <= cap - K.
        if off + 136 > cap { return U64_ALL; }
        let order = wfp_need_compare(table + off, item);
        if order == 3 { return U64_ALL; }
        if order == 0 { return i; }
        i = i + 1;
    }
    if n >= WFP_NEEDS { return U64_ALL; }
    let off = n * 136;
    if cap < 136 || off > cap - 136 { return U64_ALL; }
    i = 0;
    while i < 136 fuel 136 {
        let dst = off + i;
        if dst >= cap { return U64_ALL; }
        store8(table + dst, load8(item + i));
        i = i + 1;
    }
    return n;
}

@span(a, 136, b, 136)
fn wfp_need_swap(a: u64, b: u64) -> u64 {
    let k = 0;
    while k < 136 fuel 136 {
        let value = load8(a + k);
        store8(a + k, load8(b + k));
        store8(b + k, value);
        k = k + 1;
    }
    return 0;
}

// Stable insertion sort, exactly the previous policy, with table offsets
// checked against its actual capacity before either record span is passed.
@span(table, cap) @pre(cap <= WFP_NEED_BYTES && n <= WFP_NEEDS)
fn wfp_need_sort(table: u64, cap: u64, n: u64) -> u64 {
    if n > cap / 136 { return 1; }
    let i = 1;
    while i < n && i < WFP_NEEDS fuel WFP_NEEDS {
        let j = i;
        while j > 0 && j < WFP_NEEDS fuel WFP_NEEDS {
            let a = j * 136;
            let b = (j - 1) * 136;
            if cap < 136 || a > cap - 136 || b > cap - 136 { return 1; }
            if a + 136 > cap { return 1; }
            if b + 136 > cap { return 1; }
            let order = wfp_need_compare(table + a, table + b);
            if order == 3 { return 1; }
            if order != 1 { break; }
            wfp_need_swap(table + a, table + b);
            j = j - 1;
        }
        i = i + 1;
    }
    return 0;
}
