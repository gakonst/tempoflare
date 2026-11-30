// A raw value forged into a block span: the resolver's rlp payload reads
// (the old rv_rd(p, n), which returned p as an n-byte span) now slice the
// block's own span with sl(); a raw address cannot be sliced, so
// sl(1, 64, 0, 32) is an unproven site.
// Expected: tl0c: error 65 line 13 (the call sl(1, 64, 0, 32))
var blk: [u8; 64];

@trusted("p maps n bytes (its declared span); off <= n and k <= n - off are checked (halts otherwise)") @span(p, n, return, k) fn sl(p: u64, n: u64, off: u64, k: u64) -> u64 {
    if off > n || k > n - off { exit(70); return 0; }
    return p + off;
}

fn main() -> u64 { let ok = load8(sl(blk, 64, 0, 32)); return load8(sl(1, 64, 0, 32)) + ok; }
