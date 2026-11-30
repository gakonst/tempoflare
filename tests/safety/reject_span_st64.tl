// A raw address forged into st_st64: the statetest word store (exec/statetest.tl)
// used to be trusted on a word count alone; it now declares @span(p, n) in
// bytes and halts unless i < n / 8, so its callers prove p maps n bytes. A
// raw value is no 64-byte span, so st_st64(1, 64, 0, 0) is an unproven site.
// Expected: tl0c: error 65 line 14 (the call st_st64(1, 64, 0, 0))
var w: [u8; 64];

@trusted("p maps n bytes (its @span); i < n / 8 is checked (halts otherwise)") @span(p, n) fn st_st64(p: u64, n: u64, i: u64, v: u64) -> u64 {
    if i >= n / 8 { exit(70); return 0; }
    store64(p + i * 8, v);
    return 0;
}

fn main() -> u64 { st_st64(w, 64, 7, 1); return st_st64(1, 64, 0, 0); }
