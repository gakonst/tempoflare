// cap.tl: bounded capacity primitives for tl0 (TL0 SAFETY SPEC v1,
// src-tl/tl0c/safety.tl checks the attributes).
//
// tl0 has u8/u64 scalars, fixed-size global arrays and structs, and no
// generics, so the metadata here is generic and the storage is the caller's
// fixed array: a Ring says which slot of the caller's [T; cap] array to
// write or read, a map index stores keys in the caller's [u64; n] array, and
// the RLP walker reads the library's fixed window rlp_in. Every loop is
// bounded by a capacity const, never by an input length, and failure is a
// return value, never a trap or an allocation:
//
//   CAP_FULL   an insert found no room (the caller sheds load);
//   CAP_EMPTY  a pop or lookup found nothing;
//   CAP_BAD    an argument is out of range (capacity 0 or too large);
//   RLP_ERR    the decoder refused its input (truncated, oversized or
//              non-canonical).
//
// Inserts are @must: dropping their result is error 64, so a full queue can
// never be ignored silently. Aggregates pass by address (a Ring global or
// struct field, a key array), read with load64/store64: a Ring's 24 bytes
// are a declared @span, and a key array's n words go through the two
// @trusted accessors cap_key_ld / cap_key_st, whose @pre keeps the slot
// below n. Every function here is checked.

const CAP_FULL = 18446744073709551615;
const CAP_EMPTY = 18446744073709551614;
const CAP_BAD = 18446744073709551613;
// The largest capacity of a ring.
const CAP_MAX = 4294967296;
// The largest map index (slots): its probe loop's fuel.
const MAP_MAX = 4096;
// map_insert and map_find's step bound: MAP_MAX probes of under 40 steps.
const MAP_STEPS = 160000;

// ---- ring: a bounded FIFO over the caller's [T; cap] array ----

struct Ring { head: u64, len: u64, cap: u64, }

// The slot after the last of a ring with head, len and cap, or CAP_FULL
// when it holds cap items (or the metadata is out of range).
@total priv fn cap_ring_tail(head: u64, len: u64, cap: u64) -> u64 {
    if cap < 1 {
        return CAP_FULL;
    }
    if cap > CAP_MAX {
        return CAP_FULL;
    }
    if len >= cap {
        return CAP_FULL;
    }
    if head >= cap {
        return CAP_FULL;
    }
    let t = head + len;
    return t % cap;
}

// The slot after s in a ring of capacity cap (s < cap).
@total priv fn cap_ring_next(s: u64, cap: u64) -> u64 {
    if cap < 1 {
        return 0;
    }
    if cap > CAP_MAX {
        return 0;
    }
    if s >= cap {
        return 0;
    }
    let t = s + 1;
    if t == cap {
        return 0;
    }
    return t;
}

// Empty ring r of capacity cap: 0, or CAP_BAD when cap is 0 or > CAP_MAX.
@span(r, 24) @run @bound(16) fn ring_init(r: u64, cap: u64) -> u64 {
    if cap < 1 {
        return CAP_BAD;
    }
    if cap > CAP_MAX {
        return CAP_BAD;
    }
    store64(r, 0);
    store64(r + 8, 0);
    store64(r + 16, cap);
    return 0;
}

// Reserve the slot after the last item: its index, for the caller to write
// its array at, or CAP_FULL (nothing changes).
@span(r, 24) @run @bound(32) @must fn ring_push(r: u64) -> u64 {
    let len = load64(r + 8);
    // cap_ring_tail is CAP_FULL here too (cap <= CAP_MAX): bounds len + 1
    if len >= CAP_MAX {
        return CAP_FULL;
    }
    let s = cap_ring_tail(load64(r), len, load64(r + 16));
    if s == CAP_FULL {
        return CAP_FULL;
    }
    store64(r + 8, len + 1);
    return s;
}

// Take the first item: its slot index (valid until the next push), or
// CAP_EMPTY.
@span(r, 24) @run @bound(32) @must fn ring_pop(r: u64) -> u64 {
    let len = load64(r + 8);
    if len == 0 {
        return CAP_EMPTY;
    }
    let s = load64(r);
    store64(r, cap_ring_next(s, load64(r + 16)));
    store64(r + 8, len - 1);
    return s;
}

@span(r, 24) @run @bound(8) fn ring_len(r: u64) -> u64 {
    return load64(r + 8);
}

@span(r, 24) @run @bound(8) fn ring_full(r: u64) -> u64 {
    return load64(r + 8) >= load64(r + 16);
}

// ---- map index: bounded open addressing over the caller's [u64; n] ----
//
// keys holds n slots (n <= MAP_MAX), 0 meaning empty, so key 0 is CAP_BAD.
// The slot an index returns addresses the caller's parallel value arrays.
// There is no delete (no tombstones): a full index stays full until the
// caller clears keys.

// A 64-bit mix (splitmix64's finalizer), wrapping.
@total priv fn cap_mix(x: u64) -> u64 {
    let z = wmul(x ^ (x >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

// Probe i (i < n) of key's sequence in an index of n slots.
@total priv fn cap_probe(key: u64, i: u64, n: u64) -> u64 {
    if n < 1 {
        return 0;
    }
    if n > MAP_MAX {
        return 0;
    }
    if i >= n {
        return 0;
    }
    let h = cap_mix(key) % n;
    let t = h + i;
    return t % n;
}

// Slot s of the caller's key array of n words (map_insert's contract).
@trusted("raw load of the caller's n-word key array; @pre keeps s below n") @pre(s < n)
priv fn cap_key_ld(keys: u64, n: u64, s: u64) -> u64 {
    return load64(keys + 8 * s);
}

@trusted("raw store into the caller's n-word key array; @pre keeps s below n") @pre(s < n)
priv fn cap_key_st(keys: u64, n: u64, s: u64, key: u64) -> u64 {
    store64(keys + 8 * s, key);
    return 0;
}

// Insert key: its slot (new or existing), CAP_FULL when all n slots hold
// other keys, CAP_BAD for key 0 or n out of range.
@run @bound(MAP_STEPS) @must fn map_insert(keys: u64, n: u64, key: u64) -> u64 {
    if key == 0 {
        return CAP_BAD;
    }
    if n < 1 {
        return CAP_BAD;
    }
    if n > MAP_MAX {
        return CAP_BAD;
    }
    let i = 0;
    while i < n fuel MAP_MAX {
        let s = cap_probe(key, i, n);
        // cap_probe is below n for 1 <= n <= MAP_MAX: never taken
        if s >= n {
            return CAP_BAD;
        }
        let k = cap_key_ld(keys, n, s);
        if k == key {
            return s;
        }
        if k == 0 {
            cap_key_st(keys, n, s, key);
            return s;
        }
        i = i + 1;
    }
    return CAP_FULL;
}

// key's slot, or CAP_EMPTY when it is absent (CAP_BAD as map_insert).
@run @bound(MAP_STEPS) fn map_find(keys: u64, n: u64, key: u64) -> u64 {
    if key == 0 {
        return CAP_BAD;
    }
    if n < 1 {
        return CAP_BAD;
    }
    if n > MAP_MAX {
        return CAP_BAD;
    }
    let i = 0;
    while i < n fuel MAP_MAX {
        let s = cap_probe(key, i, n);
        // cap_probe is below n for 1 <= n <= MAP_MAX: never taken
        if s >= n {
            return CAP_BAD;
        }
        let k = cap_key_ld(keys, n, s);
        if k == key {
            return s;
        }
        if k == 0 {
            return CAP_EMPTY;
        }
        i = i + 1;
    }
    return CAP_EMPTY;
}

// ---- RLP: a bounded, total item walker ----
//
// The input is copied into the fixed window rlp_in (at most RLP_CAP bytes;
// a longer input is refused, never truncated). rlp_next decodes one item
// header in [pos, end) and returns the position after the item, setting
// rlp_list (1 for a list), rlp_poff and rlp_plen (its payload); a list's
// payload is walked with rlp_next(rlp_poff, rlp_poff + rlp_plen). Nesting
// is the caller's loop with its own depth const, never recursion. Every
// function here is @total: no input traps or allocates.

const RLP_CAP = 4096;
const RLP_ERR = 18446744073709551612;
// The most items rlp_count walks in one list.
const RLP_MAX_ITEMS = 1024;

var rlp_in: [u8; RLP_CAP];
var rlp_list: u64;
var rlp_poff: u64;
var rlp_plen: u64;

// Record an item with payload [off, off + n) inside [.., end): the position
// after it, or RLP_ERR when it runs past end.
@total priv fn rlp_span(list: u64, off: u64, n: u64, end: u64) -> u64 {
    if end > RLP_CAP {
        return RLP_ERR;
    }
    if off > end {
        return RLP_ERR;
    }
    let room = end - off;
    if n > room {
        return RLP_ERR;
    }
    rlp_list = list;
    rlp_poff = off;
    rlp_plen = n;
    return off + n;
}

// The big-endian length in the ll (1..8) bytes at p, inside [.., end):
// RLP_ERR when truncated, with a leading zero byte, or longer than RLP_CAP.
@total priv fn rlp_be(p: u64, ll: u64, end: u64) -> u64 {
    if end > RLP_CAP {
        return RLP_ERR;
    }
    if ll < 1 {
        return RLP_ERR;
    }
    if ll > 8 {
        return RLP_ERR;
    }
    if p >= end {
        return RLP_ERR;
    }
    if rlp_in[p] == 0 {
        return RLP_ERR;
    }
    let v = 0;
    let i = 0;
    while i < ll fuel 8 {
        let q = p + i;
        if q >= end {
            return RLP_ERR;
        }
        if v > RLP_CAP {
            return RLP_ERR;
        }
        v = v * 256 + rlp_in[q];
        i = i + 1;
    }
    if v > RLP_CAP {
        return RLP_ERR;
    }
    return v;
}

// The item at pos in [pos, end), end <= RLP_CAP: the position after it, or
// RLP_ERR.
@consensus @bound(300) fn rlp_next(pos: u64, end: u64) -> u64 {
    if end > RLP_CAP {
        return RLP_ERR;
    }
    if pos >= end {
        return RLP_ERR;
    }
    let b = rlp_in[pos];
    let p = pos + 1;
    if b < 0x80 {
        return rlp_span(0, pos, 1, end);
    }
    if b < 0xb8 {
        let n = b - 0x80;
        if n == 1 {
            // a single byte below 0x80 must encode as itself
            if p >= end {
                return RLP_ERR;
            }
            if rlp_in[p] < 0x80 {
                return RLP_ERR;
            }
        }
        return rlp_span(0, p, n, end);
    }
    if b < 0xc0 {
        let ll = b - 0xb7;
        let n = rlp_be(p, ll, end);
        if n == RLP_ERR {
            return RLP_ERR;
        }
        if n < 56 {
            return RLP_ERR;
        }
        return rlp_span(0, p + ll, n, end);
    }
    if b < 0xf8 {
        let n = b - 0xc0;
        return rlp_span(1, p, n, end);
    }
    let ll = b - 0xf7;
    let n = rlp_be(p, ll, end);
    if n == RLP_ERR {
        return RLP_ERR;
    }
    if n < 56 {
        return RLP_ERR;
    }
    return rlp_span(1, p + ll, n, end);
}

// The number of items in [off, end) (a list's payload), or RLP_ERR when one
// is malformed or there are more than RLP_MAX_ITEMS.
@consensus @bound(300000) fn rlp_count(off: u64, end: u64) -> u64 {
    if end > RLP_CAP {
        return RLP_ERR;
    }
    let pos = off;
    let n = 0;
    while n < RLP_MAX_ITEMS fuel RLP_MAX_ITEMS {
        if pos >= end {
            return n;
        }
        let nx = rlp_next(pos, end);
        if nx == RLP_ERR {
            return RLP_ERR;
        }
        pos = nx;
        n = n + 1;
    }
    if pos >= end {
        return n;
    }
    return RLP_ERR;
}


// Functional test of src-tl/lib/cap.tl. tests/safety/cap_bundle.tl is
// cap.tl, a newline, the file separator byte 0x1c, a newline and this file;
// regenerate it after changing either:
//   (cat src-tl/lib/cap.tl; printf '\n\034\n'; cat tests/safety/cap_driver.tl) > tests/safety/cap_bundle.tl
// Runs: exit 0 (a failing check exits with its number).

var q: Ring;
var q_vals: [u64; 3];
var keys: [u64; 8];

// rlp_in[i..i + 4] = a, b, c, d: i + 4.
fn put4(i: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    rlp_in[i] = a;
    rlp_in[i + 1] = b;
    rlp_in[i + 2] = c;
    rlp_in[i + 3] = d;
    return i + 4;
}

fn test_ring() -> u64 {
    if ring_init(q, 0) != CAP_BAD { return 1; }
    if ring_init(q, 3) != 0 { return 2; }
    if ring_pop(q) != CAP_EMPTY { return 3; }
    let i = 0;
    while i < 3 fuel 3 {
        let s = ring_push(q);
        if s != i { return 4; }
        q_vals[s] = 10 + i;
        i = i + 1;
    }
    if ring_full(q) != 1 { return 5; }
    if ring_push(q) != CAP_FULL { return 6; }
    if ring_len(q) != 3 { return 7; }
    let s = ring_pop(q);
    if s != 0 || q_vals[s] != 10 { return 8; }
    s = ring_push(q);
    if s != 0 { return 9; }
    q_vals[s] = 13;
    // FIFO order across the wrap: 11, 12, 13
    i = 0;
    while i < 3 fuel 3 {
        s = ring_pop(q);
        if s == CAP_EMPTY || q_vals[s] != 11 + i { return 10; }
        i = i + 1;
    }
    if ring_pop(q) != CAP_EMPTY || ring_len(q) != 0 { return 11; }
    return 0;
}

fn test_map() -> u64 {
    if map_insert(keys, 8, 0) != CAP_BAD { return 20; }
    if map_insert(keys, 5000, 7) != CAP_BAD { return 21; }
    let k = 1;
    while k <= 8 fuel 8 {
        let s = map_insert(keys, 8, k * 1000003);
        if s >= 8 || keys[s] != k * 1000003 { return 22; }
        k = k + 1;
    }
    if map_insert(keys, 8, 99) != CAP_FULL { return 23; }
    if map_find(keys, 8, 99) != CAP_EMPTY { return 24; }
    k = 1;
    while k <= 8 fuel 8 {
        let s = map_find(keys, 8, k * 1000003);
        if s >= 8 || keys[s] != k * 1000003 { return 25; }
        if map_insert(keys, 8, k * 1000003) != s { return 26; }
        k = k + 1;
    }
    // a nearly empty index finds absent keys at an empty slot
    let j = 0;
    while j < 8 fuel 8 { keys[j] = 0; j = j + 1; }
    if map_insert(keys, 8, 5) >= 8 { return 27; }
    if map_find(keys, 8, 6) != CAP_EMPTY { return 28; }
    return 0;
}

fn test_rlp() -> u64 {
    // ["cat", "dog"] = c8 83 'c' 'a' 't' 83 'd' 'o' 'g'
    let n = put4(0, 0xc8, 0x83, 'c', 'a');
    n = put4(n, 't', 0x83, 'd', 'o');
    rlp_in[n] = 'g';
    n = n + 1;
    if rlp_next(0, n) != 9 || rlp_list != 1 || rlp_poff != 1 || rlp_plen != 8 { return 40; }
    if rlp_count(1, 9) != 2 { return 41; }
    if rlp_next(1, 9) != 5 || rlp_list != 0 || rlp_poff != 2 || rlp_plen != 3 { return 42; }
    if rlp_next(0, 8) != RLP_ERR { return 43; }
    if rlp_count(1, 8) != RLP_ERR { return 44; }
    // 81 05: a byte below 0x80 must encode as itself
    put4(0, 0x81, 0x05, 0, 0);
    if rlp_next(0, 2) != RLP_ERR { return 45; }
    // nested lists walked iteratively: c3 [c2 [c1 [c0 []]]]
    put4(0, 0xc3, 0xc2, 0xc1, 0xc0);
    let pos = 0;
    let end = 4;
    let depth = 0;
    while depth < 8 fuel 8 {
        let nx = rlp_next(pos, end);
        if nx == RLP_ERR || rlp_list != 1 { return 46; }
        if rlp_plen == 0 { break; }
        pos = rlp_poff;
        end = rlp_poff + rlp_plen;
        depth = depth + 1;
    }
    if depth != 3 { return 47; }
    // b9 00 40: a length with a leading zero byte
    put4(0, 0xb9, 0x00, 0x40, 0);
    if rlp_next(0, 4) != RLP_ERR { return 48; }
    // bf ff..ff: an 8-byte length of 2^64 - 1
    n = put4(0, 0xbf, 0xff, 0xff, 0xff);
    n = put4(n, 0xff, 0xff, 0xff, 0xff);
    rlp_in[n] = 0xff;
    if rlp_next(0, 9) != RLP_ERR { return 49; }
    // a 56-byte string in long form; 55 bytes in long form is non-canonical
    put4(0, 0xb8, 56, 0, 0);
    if rlp_next(0, 58) != 58 || rlp_poff != 2 || rlp_plen != 56 { return 50; }
    if rlp_next(0, 57) != RLP_ERR { return 51; }
    rlp_in[1] = 55;
    if rlp_next(0, 57) != RLP_ERR { return 52; }
    // a long list header claiming RLP_CAP + 1 bytes; an end past the window
    put4(0, 0xf9, 0x10, 0x01, 0);
    if rlp_next(0, RLP_CAP) != RLP_ERR { return 53; }
    if rlp_next(0, RLP_CAP + 1) != RLP_ERR { return 54; }
    // a list of 1025 single bytes is more than rlp_count walks
    if rlp_count(3000, 4025) != RLP_ERR { return 55; }
    if rlp_count(3000, 4024) != 1024 { return 56; }
    return 0;
}

// A run-phase handler built from the library: dedupe message ids in a
// bounded index, queue new ones, shed load when either is full.
var seen: [u64; 8];
var inq: Ring;
var inq_ids: [u64; 4];
var n_shed: u64;

@run @bound(2 * MAP_STEPS) fn admit(id: u64) -> u64 {
    let k = map_find(seen, 8, id);
    if k != CAP_EMPTY {
        return 0;
    }
    if map_insert(seen, 8, id) >= 8 {
        n_shed = n_shed + 1;
        return 0;
    }
    let s = ring_push(inq);
    if s == CAP_FULL {
        n_shed = n_shed + 1;
        return 0;
    }
    inq_ids[s] = id;
    return 1;
}

fn test_admit() -> u64 {
    if ring_init(inq, 4) != 0 { return 60; }
    // 1 2 1 3 4 2 5 6 5: 1..4 queued, 5 and 6 shed (the queue is full),
    // and the repeats of 1, 2 and 5 ignored as already seen
    let ids = admit(1) + admit(2) + admit(1) + admit(3) + admit(4);
    ids = ids + admit(2) + admit(5) + admit(6) + admit(5);
    if ids != 4 || n_shed != 2 || inq_ids[3] != 4 { return 61; }
    return 0;
}

fn main() -> u64 {
    let r = test_ring();
    if r != 0 { return r; }
    r = test_map();
    if r != 0 { return r; }
    r = test_rlp();
    if r != 0 { return r; }
    return test_admit();
}
@legacy;
