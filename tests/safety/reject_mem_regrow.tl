// tl0c/mem.tl's regrow rule (215): a high-water block that replaces an
// arena buffer must at least double its capacity. keep doubles through
// grow (node/voter.tl vt_grow's shape) and passes; keep_tip regrows to
// n + 64, so every outgrown copy stays in the arena (5143bacc): 215 on
// its allocation's line. tag_keep does the same under @mem_grow, the
// counted escape (trusted_grow 1).
var raw: [u64; 4];
var cap: [u64; 4];
var traw: u64;
var tcap: u64;
var graw: u64;
var gcap: u64;
@trusted("arena_alloc halts when the arena is full") fn nalloc(n: u64) -> u64 {
    return arena_alloc(n);
}
fn grow(old: u64, n: u64) -> u64 {
    let c = wadd(n, 64);
    if c < 65536 {
        c = 65536;
    }
    if old < 4611686018427387904 && c < 2 * old {
        c = 2 * old;
    }
    return c;
}
fn keep(s: u64, n: u64) -> u64 {
    if s >= 4 {
        return 0;
    }
    if cap[s] < n || raw[s] == 0 {
        let c = grow(cap[s], n);
        raw[s] = nalloc(c);
        cap[s] = c;
    }
    return raw[s];
}
fn keep_tip(n: u64) -> u64 {
    if tcap < n || traw == 0 {
        traw = nalloc(n + 64);
        tcap = n + 64;
    }
    return traw;
}
@mem_grow("a test of the escape") fn tag_keep(n: u64) -> u64 {
    if gcap < n || graw == 0 {
        graw = nalloc(n + 64);
        gcap = n + 64;
    }
    return graw;
}
fn main() -> u64 {
    let i = 0;
    while i < 100 fuel 100 {
        keep(i & 3, i * 1000);
        keep_tip(i * 1000);
        tag_keep(i);
        i = i + 1;
    }
    return 0;
}
@legacy;
