// The validator glue's speculative build (node/val_glue.tl vg_spec_want)
// records the next view as v + 1, so node_propose, whose view comes from
// the voter unbounded, can call it only because it returns at once on
// v == U64_ALL. Without that guard the requirement reaches the caller.
// Expected: tl0c: error 65 line 25 (the call want_bad(sp_view))
const U64_ALL = 0xffffffffffffffff;
var sp_view: u64;
var sp_next: u64;

fn want(v: u64) -> u64 {
    if v == U64_ALL {
        return 0;
    }
    sp_next = v + 1;
    return 1;
}

fn want_bad(v: u64) -> u64 {
    sp_next = v + 1;
    return 1;
}

fn main() -> u64 {
    let a = want(sp_view);
    return a + want_bad(sp_view);
}
