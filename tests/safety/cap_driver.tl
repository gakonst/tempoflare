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
