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
