// @trusted("reason") is the only opt-out: a trusted function's sites are
// counted, not required, and checked code may call it; the module form
// @trusted("reason"); trusts every function of the file but is not used
// here. Runs: exit 0.
var a: [u64; 8];

@trusted("test: an unchecked index") fn raw_get(i: u64) -> u64 {
    return a[i];
}

fn main() -> u64 {
    return raw_get(3);
}
