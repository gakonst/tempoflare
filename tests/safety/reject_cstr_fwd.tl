// Forwarding a C-string parameter to one with a smaller K: its 0 may be
// past the callee's K.
// Expected: tl0c: error 65 line 15 (the call len(k))
var key: [u8; 16] = "abcdefghij";

@total @cstr(s, 8) fn len(s: u64) -> u64 {
    let i = 0;
    while load8(s + i) != 0 fuel 8 {
        i = i + 1;
    }
    return i;
}

@total @cstr(k, 16) fn fwd(k: u64) -> u64 {
    return len(k);
}

fn main() -> u64 {
    return fwd(key);
}
