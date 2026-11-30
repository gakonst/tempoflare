// Reading past a parallel-execution record entry: px_end (exec/tempo.tl)
// used px_at(off), a raw address with no length; px_ent(off, sz) returns
// an sz-byte span (halting unless off + sz <= px_pos), and px_end reads it
// with span loads. A two-word load from an 8-byte entry is unproven.
// Expected: tl0c: error 65 line 18 (the load span_ld64(px_ent(0, 8), 2, 1))
var px_buf: u64;          // 64 bytes (set by an init this test leaves out)
var px_pos: u64;

@trusted("px_buf maps 64 bytes; halts unless off + sz <= px_pos <= 64") @span(return, sz) fn px_ent(off: u64, sz: u64) -> u64 {
    if px_pos > 64 || sz > px_pos || off > px_pos - sz { exit(70); return 0; }
    return px_buf + off;
}
@trusted("raw load; @pre keeps word i inside the n-word span") @span(base, n * 8) @pre(i < n) fn span_ld64(base: u64, n: u64, i: u64) -> u64 {
    return load64(base + 8 * i);
}

fn main() -> u64 { px_pos = 64; let ok = span_ld64(px_ent(0, 8), 1, 0);
    return span_ld64(px_ent(0, 8), 2, 1) + ok; }
