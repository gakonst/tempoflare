// A @span0 parameter the body moves: the fact would go stale, so it is
// malformed (as a @span's, reject_span_moved).
// Expected: tl0c: error 60 line 4
@span0(p, 16) fn skip(p: u64) -> u64 {
    p = p + 1;
    return 0;
}

fn main() -> u64 { return skip(0) & 1; }
