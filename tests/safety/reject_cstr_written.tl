// A C-string global some code writes: a store could take its 0 away, so
// it is no C-string argument.
// Expected: tl0c: error 65 line 16 (the call len(key))
var key: [u8; 8] = "abc";

@total @cstr(s, 64) fn len(s: u64) -> u64 {
    let i = 0;
    while load8(s + i) != 0 fuel 64 {
        i = i + 1;
    }
    return i;
}

fn main() -> u64 {
    key[3] = 65;
    return len(key);
}
