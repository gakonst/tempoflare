// Past bug class (b), fixed: the invalid-proposal cache is a fixed ring of
// the last INV_CAP ids, allocated once by the @init entry; the @run handler
// overwrites the oldest entry and never allocates.
// Runs: exit 64 (100 invalid proposals of 300 leave the last 64 cached).
const INV_CAP = 64;
var inv_buf: u64;
var inv_head: u64;
@capacity(INV_CAP, drop) var inv_n: u64;

@init fn setup() -> u64 {
    inv_buf = arena_alloc(8 * INV_CAP);
    return 0;
}

// Remember id among the last INV_CAP invalid proposals.
@run @bound(64) fn cache_invalid(id: u64) -> u64 {
    let s = (inv_head + inv_n) % INV_CAP;
    if inv_n == INV_CAP {
        inv_head = (inv_head + 1) % INV_CAP;
    } else {
        inv_n = inv_n + 1;
    }
    store64(inv_buf + 8 * s, id);
    return inv_n;
}

@run @bound(100) fn on_proposal(id: u64, valid: u64) -> u64 {
    if valid == 0 {
        return cache_invalid(id);
    }
    return 0;
}

fn main() -> u64 {
    setup();
    let i = 0;
    while i < 300 fuel 300 {
        on_proposal(i, i % 3);
        i = i + 1;
    }
    // invalid ids are 0, 3, ..., 297; the oldest kept is the 37th, 108
    if load64(inv_buf + 8 * inv_head) != 108 {
        return 1;
    }
    return inv_n;
}
@legacy;
