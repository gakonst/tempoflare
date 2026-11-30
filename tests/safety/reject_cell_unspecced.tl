// A cell writer without a spec (tl0c/specs.tl): bump stores the nonce
// cell nonce, but carries neither an @ensures naming it nor an
// @unspecced("why") escape.
// Expected: tl0c: error 139 line 15: bump writes the nonce cell nonce with no @ensures naming nonce and no @unspecced(reason)
@cell(nonce) var nonce: u64;

@ensures(result == old(nonce))
fn get() -> u64 {
    return nonce;
}

// The store a new writer would add without stating its effect: it moves
// the nonce, so it owes a clause such as nonce == old(nonce) + 1.
@total
fn bump() -> u64 {
    if nonce < 1000 {
        nonce = nonce + 1;
    }
    return 0;
}

fn main() -> u64 {
    bump();
    return get();
}
