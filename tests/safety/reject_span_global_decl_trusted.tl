// The store check runs in every function, @trusted ones too: a trusted
// setter cannot hand a declared span global a pointer it does not prove.
// tl0c: error 65 line 7.
@span(32) var g_key: u64;

@trusted("the caller passes 32 bytes") fn set_key(k: u64) -> u64 {
    g_key = k;
    return 0;
}

fn main() -> u64 {
    set_key(4096);
    if g_key == 0 { return 0; }
    return load8(g_key + 31) & 0;
}
